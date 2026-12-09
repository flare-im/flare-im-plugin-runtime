//! Each plugin's bucket on rustfs with a login limited to it, made through rustfs's admin API
//! (`/rustfs/admin/v3/*`: plain JSON, SigV4-signed like S3). Every step can be replayed. Secret
//! keys stay in owner-only files under the runner's data directory, so every version of a plugin
//! keeps its objects.
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

use super::kept_secret::kept_secret;
use crate::domain::PluginNames;
use crate::domain::ports::{ObjectStorage, PluginObjects};
use crate::error::{Result, RunnerError};

/// The pool's object storage as the runner reaches it, with an account that may make users.
pub struct RustfsAdmin {
    pub endpoint: String,
    pub region: String,
    pub access_key: String,
    pub secret_key: String,
}

pub struct RustfsStorage {
    admin: Option<RustfsAdmin>,
    client: reqwest::Client,
    secrets: PathBuf,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hmac(key: &[u8], data: &str) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC takes any key");
    mac.update(data.as_bytes());
    mac.finalize().into_bytes().to_vec()
}

/// RFC 3986 unreserved characters stay; everything else is `%XX`, as SigV4 wants.
fn encode(text: &str) -> String {
    text.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// `YYYYMMDDTHHMMSSZ` of a Unix time (days to civil date, Howard Hinnant's algorithm).
fn amz_date(unix: u64) -> String {
    let (days, rest) = ((unix / 86_400) as i64, unix % 86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}{month:02}{day:02}T{:02}{:02}{:02}Z",
        rest / 3600,
        rest / 60 % 60,
        rest % 60
    )
}

/// One request to sign.
struct Unsigned<'a> {
    method: &'a str,
    host: &'a str,
    path: &'a str,
    query: &'a [(&'a str, &'a str)],
    body: &'a [u8],
}

/// Headers that sign one request: `x-amz-date`, `x-amz-content-sha256` and `authorization`.
fn sign(
    request: &Unsigned<'_>,
    region: &str,
    (access_key, secret_key): (&str, &str),
    date: &str,
) -> [(&'static str, String); 3] {
    let Unsigned {
        method,
        host,
        path,
        query,
        body,
    } = request;
    let mut query: Vec<(String, String)> =
        query.iter().map(|(k, v)| (encode(k), encode(v))).collect();
    query.sort();
    let query = query
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");
    let payload = hex(&Sha256::digest(body));
    let canonical = format!(
        "{method}\n{path}\n{query}\nhost:{host}\nx-amz-content-sha256:{payload}\nx-amz-date:{date}\n\nhost;x-amz-content-sha256;x-amz-date\n{payload}"
    );
    let scope = format!("{}/{region}/s3/aws4_request", &date[..8]);
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{date}\n{scope}\n{}",
        hex(&Sha256::digest(canonical.as_bytes()))
    );
    let key = [region, "s3", "aws4_request"].iter().fold(
        hmac(format!("AWS4{secret_key}").as_bytes(), &date[..8]),
        |key, part| hmac(&key, part),
    );
    let signature = hex(&hmac(&key, &to_sign));
    [
        ("x-amz-date", date.to_owned()),
        ("x-amz-content-sha256", payload),
        (
            "authorization",
            format!(
                "AWS4-HMAC-SHA256 Credential={access_key}/{scope},SignedHeaders=host;x-amz-content-sha256;x-amz-date,Signature={signature}"
            ),
        ),
    ]
}

/// A plugin's bucket, which is also its login's access key: `flare-<key>-staging`, the name Edge
/// takes uploads for (`private_material_upstreams.<key>`).
pub fn bucket_of(names: &PluginNames) -> String {
    format!("flare-{}-staging", names.key.replace('_', "-"))
}

/// Everything in its own bucket, nothing else.
fn policy(bucket: &str) -> String {
    serde_json::json!({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:*"],
            "Resource": [format!("arn:aws:s3:::{bucket}"), format!("arn:aws:s3:::{bucket}/*")],
        }],
    })
    .to_string()
}

impl RustfsStorage {
    pub fn new(admin: Option<RustfsAdmin>, secrets: PathBuf) -> Result<Self> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|_| RunnerError::Files("object storage client".into()))?;
        Ok(Self {
            admin,
            client,
            secrets,
        })
    }

    /// Sends one signed PUT; `exists` lists error codes that also mean done.
    async fn put(
        &self,
        admin: &RustfsAdmin,
        path: &str,
        query: &[(&str, &str)],
        body: Vec<u8>,
        exists: &[&str],
    ) -> Result<()> {
        let base = reqwest::Url::parse(&admin.endpoint)
            .map_err(|_| RunnerError::Unsupported("object storage endpoint".into()))?;
        let host = match (base.host_str(), base.port()) {
            (Some(host), Some(port)) => format!("{host}:{port}"),
            (Some(host), None) => host.to_owned(),
            _ => return Err(RunnerError::Unsupported("object storage endpoint".into())),
        };
        let mut url = base.join(path).expect("a plain path joins");
        url.query_pairs_mut().extend_pairs(query);
        let unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_secs());
        let mut request = self.client.put(url).body(body.clone());
        let unsigned = Unsigned {
            method: "PUT",
            host: &host,
            path,
            query,
            body: &body,
        };
        for (name, value) in sign(
            &unsigned,
            &admin.region,
            (&admin.access_key, &admin.secret_key),
            &amz_date(unix),
        ) {
            request = request.header(name, value);
        }
        let response = request
            .send()
            .await
            .map_err(|_| RunnerError::Files(format!("object storage unreachable at {path}")))?;
        let status = response.status();
        if status.is_success() {
            return Ok(());
        }
        let text = response.text().await.unwrap_or_default();
        if exists
            .iter()
            .any(|code| text.contains(&format!("<Code>{code}</Code>")))
        {
            return Ok(());
        }
        Err(RunnerError::Files(format!(
            "object storage refused {path}: {status}"
        )))
    }
}

impl ObjectStorage for RustfsStorage {
    async fn ensure(&self, names: &PluginNames) -> Result<PluginObjects> {
        let admin = self
            .admin
            .as_ref()
            .ok_or_else(|| RunnerError::Unsupported("this pool has no object storage".into()))?;
        let bucket = bucket_of(names);
        let (secret_key, _) = kept_secret(&self.secrets, &bucket).await?;
        let bucket_path = format!("/{bucket}");
        self.put(
            admin,
            &bucket_path,
            &[],
            vec![],
            // RustFS answers BucketAlreadyExists even to the login that made it; the runner's
            // admin login owns every flare-*-staging name in this store.
            &["BucketAlreadyOwnedByYou", "BucketAlreadyExists"],
        )
        .await?;
        let user = serde_json::json!({"secretKey": secret_key, "status": "enabled"});
        self.put(
            admin,
            "/rustfs/admin/v3/add-user",
            &[("accessKey", &bucket)],
            user.to_string().into_bytes(),
            &[],
        )
        .await?;
        self.put(
            admin,
            "/rustfs/admin/v3/add-canned-policy",
            &[("name", &bucket)],
            policy(&bucket).into_bytes(),
            &[],
        )
        .await?;
        self.put(
            admin,
            "/rustfs/admin/v3/set-user-or-group-policy",
            &[
                ("policyName", &bucket),
                ("userOrGroup", &bucket),
                ("isGroup", "false"),
            ],
            vec![],
            &[],
        )
        .await?;
        Ok(PluginObjects {
            access_key: bucket.clone(),
            bucket,
            secret_key,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signs_like_the_aws_reference() {
        // AWS SigV4 S3 reference: "GET Bucket Lifecycle".
        let unsigned = Unsigned {
            method: "GET",
            host: "examplebucket.s3.amazonaws.com",
            path: "/",
            query: &[("lifecycle", "")],
            body: b"",
        };
        let headers = sign(
            &unsigned,
            "us-east-1",
            (
                "AKIAIOSFODNN7EXAMPLE",
                "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            ),
            "20130524T000000Z",
        );
        assert!(
            headers[2].1.ends_with(
                "Signature=fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543"
            ),
            "{}",
            headers[2].1
        );
        assert_eq!(amz_date(1_369_353_600), "20130524T000000Z");
        assert_eq!(amz_date(951_825_599), "20000229T115959Z");
    }

    #[test]
    fn a_plugin_gets_one_bucket_and_a_policy_for_it_alone() {
        let names = PluginNames::of("plugin.red_packet").unwrap();
        assert_eq!(bucket_of(&names), "flare-red-packet-staging");
        let policy: serde_json::Value =
            serde_json::from_str(&policy("flare-purse-staging")).unwrap();
        assert_eq!(
            policy["Statement"][0]["Resource"],
            serde_json::json!([
                "arn:aws:s3:::flare-purse-staging",
                "arn:aws:s3:::flare-purse-staging/*"
            ])
        );
    }

    /// `FLARE_RUNNER_TEST_RUSTFS=http://host:port` with `..._ACCESS_KEY` / `..._SECRET_KEY` of a
    /// throwaway rustfs.
    #[tokio::test]
    #[ignore = "requires a throwaway rustfs"]
    async fn a_plugin_login_reaches_its_bucket_only_and_ensure_replays() {
        let var = |name: &str| std::env::var(format!("FLARE_RUNNER_TEST_RUSTFS{name}")).unwrap();
        let admin = || RustfsAdmin {
            endpoint: var(""),
            region: "us-east-1".into(),
            access_key: var("_ACCESS_KEY"),
            secret_key: var("_SECRET_KEY"),
        };
        let dir = std::env::temp_dir().join(format!("flare-runner-objects-{}", std::process::id()));
        let storage = RustfsStorage::new(Some(admin()), dir.clone()).unwrap();
        let poll = storage
            .ensure(&PluginNames::of("plugin.poll").unwrap())
            .await
            .unwrap();
        let again = storage
            .ensure(&PluginNames::of("plugin.poll").unwrap())
            .await
            .unwrap();
        assert_eq!(poll.secret_key, again.secret_key, "the login is kept");
        storage
            .ensure(&PluginNames::of("plugin.other").unwrap())
            .await
            .unwrap();
        let as_poll = RustfsStorage::new(
            Some(RustfsAdmin {
                access_key: poll.access_key.clone(),
                secret_key: poll.secret_key.clone(),
                ..admin()
            }),
            dir.clone(),
        )
        .unwrap();
        let login = as_poll.admin.as_ref().unwrap();
        as_poll
            .put(
                login,
                "/flare-poll-staging/a.txt",
                &[],
                b"own".to_vec(),
                &[],
            )
            .await
            .unwrap();
        assert!(
            as_poll
                .put(login, "/flare-other-staging/a.txt", &[], b"x".to_vec(), &[])
                .await
                .is_err(),
            "another plugin's bucket is closed"
        );
        std::fs::remove_dir_all(dir).ok();
    }
}
