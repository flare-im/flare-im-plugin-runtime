//! The configuration a plugin program reads (`--config`), with every secret as a `file:`
//! reference into the same read-only mount, and the containers that read it.
use std::net::SocketAddr;

use base64::{Engine, engine::general_purpose::STANDARD};
use toml::{Table, Value};

use super::RunnerSettings;
use crate::domain::ports::{
    ContainerSpec, DeploymentPaths, Files, LoadedProfile, PluginDatabase, PluginObjects,
    PluginTlsIdentity, Release,
};
use crate::domain::profile::{PROFILE_DIR, Publish};
use crate::domain::{
    CONTAINER_PORT, Placement, PluginNames, container_name, migration_container_name,
};
use crate::error::{Result, RunnerError};

const PROGRAM: &str = "/plugin/plugin";
const CONFIG_DIR: &str = "/etc/flare";
const POOL_CA_FILE: &str = "pool_ca.pem";

fn secret(name: &str) -> Value {
    Value::String(format!("file:{CONFIG_DIR}/{name}"))
}

fn table(entries: impl IntoIterator<Item = (&'static str, Value)>) -> Value {
    Value::Table(
        entries
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v))
            .collect(),
    )
}

fn render(root: Table) -> Vec<u8> {
    toml::to_string(&root)
        .expect("a table of strings renders")
        .into_bytes()
}

fn listener_tls() -> Value {
    table([
        (
            "certificate_file",
            Value::String(format!("{CONFIG_DIR}/listener_certificate.pem")),
        ),
        ("private_key", secret("listener_key.pem")),
        (
            "ca_certificate_file",
            Value::String(format!("{CONFIG_DIR}/{POOL_CA_FILE}")),
        ),
    ])
}

/// A fresh runtime credential for one start: (base64 seed, base64 public key).
pub(super) fn runtime_key() -> Result<(String, String)> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|_| RunnerError::Files("no randomness".into()))?;
    let public = ed25519_dalek::SigningKey::from_bytes(&seed)
        .verifying_key()
        .to_bytes();
    Ok((STANDARD.encode(seed), STANDARD.encode(public)))
}

/// The plugin's own database login, bound to its schema for the host's application states.
fn state_url(runtime_url: &str, schema: &str) -> String {
    let joiner = if runtime_url.contains('?') { '&' } else { '?' };
    format!("{runtime_url}{joiner}options=-csearch_path%3D{schema}")
}

/// What a plugin gets besides its database: its pool profile and, when the profile asks, a bucket.
pub(super) struct Provided<'a> {
    pub profile: &'a LoadedProfile,
    pub objects: Option<&'a PluginObjects>,
    /// (host directory, container path).
    pub volume: Option<(std::path::PathBuf, String)>,
    pub publish_more: Vec<Publish>,
}

#[expect(
    clippy::too_many_arguments,
    reason = "render one deployment from its provisioned resources"
)]
pub(super) fn serve_files(
    settings: &RunnerSettings,
    names: &PluginNames,
    placement: &Placement,
    release: &Release,
    database: &PluginDatabase,
    signing_seed: String,
    provided: &Provided<'_>,
    tls: PluginTlsIdentity,
) -> Result<Files> {
    let mut product = vec![
        (
            "manifest_path",
            Value::String("/plugin/manifest.json".into()),
        ),
        ("manifest_signature", secret("manifest_signature")),
        (
            "deployment_id",
            Value::String(placement.deployment_id.clone()),
        ),
        (
            "grpc_authority",
            Value::String(placement.grpc_authority(&settings.advertise_host)),
        ),
        ("tls", listener_tls()),
        ("call_public_keys", secret("call_public_keys")),
        ("state_database_url", secret("state_database_url")),
        (
            "publisher",
            table([
                ("id", Value::String(release.publisher_id.clone())),
                ("key_id", Value::String(release.key_id.clone())),
                ("public_key", secret("publisher_public_key")),
            ]),
        ),
        (
            "runtime_credential",
            table([
                ("key_id", Value::String(placement.deployment_id.clone())),
                ("signing_key", secret("runtime_signing_key")),
            ]),
        ),
    ];
    if let Some(bridge) = &settings.bridge_url {
        product.push(("bridge_url", Value::String(bridge.clone())));
    }
    // The profile first; the runner's own keys after it, which `PluginProfile::check` keeps apart.
    let mut service = provided.profile.profile.config.clone();
    service.insert(
        "listen".into(),
        Value::String(format!("0.0.0.0:{CONTAINER_PORT}")),
    );
    service.insert("database_url".into(), secret("database_url"));
    let mut files = Vec::new();
    if let Some(objects) = provided.objects {
        let endpoints = settings
            .object_storage
            .as_ref()
            .ok_or_else(|| RunnerError::Unsupported("this pool has no object storage".into()))?;
        service.insert(
            "staging".into(),
            table([
                ("bucket", Value::String(objects.bucket.clone())),
                ("endpoint", Value::String(endpoints.endpoint.clone())),
                (
                    "public_endpoint",
                    Value::String(endpoints.public_endpoint.clone()),
                ),
                ("region", Value::String(endpoints.region.clone())),
                ("access_key", secret("staging_access_key")),
                ("secret_key", secret("staging_secret_key")),
            ]),
        );
        files.push((
            "staging_access_key",
            objects.access_key.clone().into_bytes(),
        ));
        files.push((
            "staging_secret_key",
            objects.secret_key.clone().into_bytes(),
        ));
    }
    let mut services = Table::new();
    services.insert(names.key.clone(), Value::Table(service));
    let mut root = Table::new();
    root.insert("product".into(), table(product));
    root.insert("services".into(), Value::Table(services));
    files.extend([
        ("config.toml", render(root)),
        ("listener_certificate.pem", tls.certificate),
        ("listener_key.pem", tls.private_key),
        (
            POOL_CA_FILE,
            settings.tls_ca_certificate.as_bytes().to_vec(),
        ),
        ("manifest_signature", release.signature.clone().into_bytes()),
        (
            "publisher_public_key",
            release.publisher_key.clone().into_bytes(),
        ),
        (
            "call_public_keys",
            settings.call_public_keys.clone().into_bytes(),
        ),
        (
            "state_database_url",
            state_url(&database.runtime_url, &names.schema).into_bytes(),
        ),
        ("database_url", database.runtime_url.clone().into_bytes()),
        ("runtime_signing_key", signing_seed.into_bytes()),
    ]);
    Ok(files)
}

pub(super) fn migrate_files(owner_url: &str) -> Files {
    let mut services = Table::new();
    services.insert(
        "migrator".into(),
        table([("database_url", secret("migrator_url"))]),
    );
    let mut root = Table::new();
    root.insert("services".into(), Value::Table(services));
    vec![
        ("config.toml", render(root)),
        ("migrator_url", owner_url.as_bytes().to_vec()),
    ]
}

fn config_args() -> Vec<String> {
    vec!["--config".into(), format!("{CONFIG_DIR}/config.toml")]
}

pub(super) fn migration_spec(
    settings: &RunnerSettings,
    deployment_id: &str,
    paths: &DeploymentPaths,
    names: &PluginNames,
) -> ContainerSpec {
    let mut args = config_args();
    args.extend(["migrate".into(), "apply".into(), names.runtime_role.clone()]);
    ContainerSpec {
        name: migration_container_name(deployment_id),
        image: settings.image.clone(),
        entrypoint: PROGRAM.into(),
        args,
        mounts: vec![
            (paths.release.clone(), "/plugin".into()),
            (paths.migrate.clone(), CONFIG_DIR.into()),
        ],
        volume: None,
        publish: None,
        publish_more: vec![],
        memory_mib: 256,
        pids: 64,
    }
}

pub(super) fn serve_spec(
    settings: &RunnerSettings,
    placement: &Placement,
    paths: &DeploymentPaths,
    provided: &Provided<'_>,
) -> ContainerSpec {
    let mut mounts = vec![
        (paths.release.clone(), "/plugin".into()),
        (paths.serve.clone(), CONFIG_DIR.into()),
    ];
    if let Some(secrets) = &provided.profile.secrets {
        mounts.push((secrets.clone(), PROFILE_DIR.into()));
    }
    ContainerSpec {
        name: container_name(&placement.deployment_id),
        image: settings.image.clone(),
        entrypoint: PROGRAM.into(),
        args: config_args(),
        mounts,
        volume: provided.volume.clone(),
        publish: Some((
            SocketAddr::new(settings.bind_host, placement.port),
            CONTAINER_PORT,
        )),
        publish_more: provided.publish_more.clone(),
        memory_mib: provided.profile.profile.memory_mib.unwrap_or(512),
        pids: 256,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn a_plugin_reads_every_secret_from_its_mount() {
        let settings = RunnerSettings {
            image: "base@sha256:1".into(),
            bind_host: "172.31.250.1".parse().unwrap(),
            advertise_host: "flare-plugin-relay".into(),
            ports: 17900..=17999,
            bridge_url: Some("http://172.31.250.2:50110".into()),
            call_public_keys: "[]".into(),
            tls_ca_certificate: "pool CA PEM\n".into(),
            retry_after: Duration::from_secs(60),
            object_storage: None,
        };
        let names = PluginNames::of("plugin.poll").unwrap();
        let profile = LoadedProfile::default();
        let provided = Provided {
            profile: &profile,
            objects: None,
            volume: None,
            publish_more: vec![],
        };
        let placement = Placement {
            deployment_id: "poll-1".into(),
            plugin_id: "plugin.poll".into(),
            plugin_version: "1.0.0".into(),
            port: 17901,
            runtime_public_key: "pub".into(),
            tls_renew_after_unix: i64::MAX,
            tls_host: None,
        };
        let release = Release {
            manifest_json: b"{}".to_vec(),
            signature: "sig".into(),
            key_id: "flare-1".into(),
            publisher_id: "flare".into(),
            publisher_key: "key".into(),
            program: vec![],
        };
        let database = PluginDatabase {
            runtime_url: "postgres://rt:pw@pg:5432/flare_plugin_poll".into(),
            owner_url: "postgres://owner:pw@pg:5432/flare_plugin_poll".into(),
        };
        let files = serve_files(
            &settings,
            &names,
            &placement,
            &release,
            &database,
            "seed".into(),
            &provided,
            PluginTlsIdentity {
                certificate: b"certificate".to_vec(),
                private_key: b"private".to_vec(),
                renew_after_unix: 1,
            },
        )
        .unwrap();
        let config: Table = toml::from_str(std::str::from_utf8(&files[0].1).unwrap()).unwrap();
        assert_eq!(
            config["product"]["grpc_authority"].as_str(),
            Some("https://flare-plugin-relay:17901")
        );
        assert_eq!(
            config["product"]["tls"]["private_key"].as_str(),
            Some("file:/etc/flare/listener_key.pem")
        );
        assert_eq!(
            config["product"]["tls"]["certificate_file"].as_str(),
            Some("/etc/flare/listener_certificate.pem")
        );
        assert_eq!(
            config["product"]["tls"]["ca_certificate_file"].as_str(),
            Some("/etc/flare/pool_ca.pem")
        );
        assert!(files.iter().any(|(name, bytes)| {
            *name == "pool_ca.pem" && bytes == settings.tls_ca_certificate.as_bytes()
        }));
        assert_eq!(
            config["product"]["runtime_credential"]["key_id"].as_str(),
            Some("poll-1")
        );
        assert_eq!(
            config["services"]["poll"]["database_url"].as_str(),
            Some("file:/etc/flare/database_url")
        );
        let text = String::from_utf8(files[0].1.clone()).unwrap();
        assert!(!text.contains("pw@"), "no credential inside config.toml");
        let state = files.iter().find(|(name, _)| *name == "state_database_url");
        assert_eq!(
            state.unwrap().1,
            b"postgres://rt:pw@pg:5432/flare_plugin_poll?options=-csearch_path%3Dplugin_poll"
        );
        assert!(
            files.iter().all(|(name, _)| *name != "migrator_url"),
            "the serving container never sees the owner login"
        );
        let paths = DeploymentPaths {
            release: "/d/release".into(),
            serve: "/d/serve".into(),
            migrate: "/d/migrate".into(),
        };
        let migration = migration_spec(&settings, "poll-1", &paths, &names);
        assert_eq!(
            migration.args,
            [
                "--config",
                "/etc/flare/config.toml",
                "migrate",
                "apply",
                "plugin_poll_rt"
            ]
        );
        assert!(
            migration
                .mounts
                .contains(&("/d/migrate".into(), "/etc/flare".into()))
        );
        let serve = serve_spec(&settings, &placement, &paths, &provided);
        assert_eq!(
            serve.publish,
            Some(("172.31.250.1:17901".parse().unwrap(), CONTAINER_PORT))
        );
        assert!(
            serve
                .mounts
                .contains(&("/d/serve".into(), "/etc/flare".into()))
        );
    }
}
