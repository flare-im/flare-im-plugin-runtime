//! Downloads a staged package from the short-lived address Core signed and accepts it only as the
//! exact release Core registered, signed by a publisher this runner trusts.
use std::collections::BTreeMap;
use std::time::Duration;

use base64::{Engine, engine::general_purpose::STANDARD};
use flare_im_plugin_sdk_protocol::manifest::PluginRuntime;
use flare_im_plugin_sdk_protocol::package::{MAX_PACKAGE_BYTES, PluginPackage};
use flare_im_plugin_sdk_protocol::runtime::digest_bytes;
use flare_im_plugin_sdk_protocol::signature::PublisherTrustStore;
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::domain::Assignment;
use crate::domain::ports::{PackageSource, Release};
use crate::error::{Result, RunnerError};

/// One trusted publisher key, as Core's `publisher_keys` lists them.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublisherKey {
    pub key_id: String,
    pub publisher_id: String,
    pub public_key_base64: String,
}

pub struct PackageHttp {
    http: reqwest::Client,
    trust: PublisherTrustStore,
    keys: BTreeMap<String, String>,
}

impl PackageHttp {
    pub fn new(publishers: &[PublisherKey]) -> Result<Self> {
        let invalid = || RunnerError::Package("invalid publisher keys".into());
        let mut trust = PublisherTrustStore::default();
        let mut keys = BTreeMap::new();
        for key in publishers.iter().cloned() {
            let raw: [u8; 32] = STANDARD
                .decode(&key.public_key_base64)
                .ok()
                .and_then(|raw| raw.try_into().ok())
                .ok_or_else(invalid)?;
            trust
                .insert(key.key_id.clone(), key.publisher_id, raw)
                .map_err(|_| invalid())?;
            keys.insert(key.key_id, key.public_key_base64);
        }
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(300))
            .build()
            .map_err(|_| RunnerError::Package("no HTTP client".into()))?;
        Ok(Self { http, trust, keys })
    }

    async fn download(&self, url: &str) -> Result<Vec<u8>> {
        let failed = |error: reqwest::Error| {
            RunnerError::Package(format!("download failed: {}", error.without_url()))
        };
        let mut response = self
            .http
            .get(url)
            .send()
            .await
            .map_err(failed)?
            .error_for_status()
            .map_err(failed)?;
        let limit = MAX_PACKAGE_BYTES as usize;
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(failed)? {
            if bytes.len() + chunk.len() > limit {
                return Err(RunnerError::Package(
                    "package is larger than allowed".into(),
                ));
            }
            bytes.extend_from_slice(&chunk);
        }
        Ok(bytes)
    }
}

impl PackageSource for PackageHttp {
    async fn fetch(&self, assignment: &Assignment) -> Result<Release> {
        let bytes = self.download(&assignment.package_url).await?;
        if format!("{:x}", Sha256::digest(&bytes)) != assignment.package_sha256 {
            return Err(RunnerError::Package(
                "package differs from the one Core registered".into(),
            ));
        }
        let package = PluginPackage::open(&bytes, &self.trust)
            .map_err(|error| RunnerError::Package(format!("package rejected: {error}")))?;
        verify(&package, assignment)?;
        let manifest = package.manifest().manifest();
        let key_id = package.signature().key_id.clone();
        Ok(Release {
            manifest_json: package.manifest_json().to_vec(),
            signature: package.signature().signature.clone(),
            publisher_id: manifest.publisher.publisher_id.clone(),
            publisher_key: self
                .keys
                .get(&key_id)
                .cloned()
                .ok_or_else(|| RunnerError::Package("untrusted publisher key".into()))?,
            key_id,
            program: package
                .server()
                .ok_or_else(|| RunnerError::Package("package has no server program".into()))?
                .to_vec(),
        })
    }
}

/// The opened package is the release the assignment names.
fn verify(package: &PluginPackage, assignment: &Assignment) -> Result<()> {
    let manifest = package.manifest().manifest();
    let mismatch = |what: &str| {
        Err(RunnerError::Package(format!(
            "package {what} differs from the deployment"
        )))
    };
    if manifest.plugin_id != assignment.plugin_id || manifest.version != assignment.plugin_version {
        return mismatch("release");
    }
    if digest_bytes(package.manifest_json()) != assignment.manifest_digest {
        return mismatch("manifest");
    }
    if manifest.artifact.as_ref().map(|a| a.digest.as_str())
        != Some(assignment.artifact_digest.as_str())
    {
        return mismatch("program");
    }
    match manifest.runtime {
        PluginRuntime::Grpc { .. } => Ok(()),
        // shortcut: wasm releases need the wasm host image; add it when a wasm plugin ships.
        _ => Err(RunnerError::Unsupported(
            "this runner runs gRPC plugin programs only".into(),
        )),
    }
}
