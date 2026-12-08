//! The configuration a plugin program reads (`--config`), with every secret as a `file:`
//! reference into the same read-only mount, and the containers that read it.
use std::net::SocketAddr;

use base64::{Engine, engine::general_purpose::STANDARD};
use toml::{Table, Value};

use super::RunnerSettings;
use crate::domain::ports::{ContainerSpec, DeploymentPaths, Files, PluginDatabase, Release};
use crate::domain::{
    CONTAINER_PORT, Placement, PluginNames, container_name, migration_container_name,
};
use crate::error::{Result, RunnerError};

const PROGRAM: &str = "/plugin/plugin";
const CONFIG_DIR: &str = "/etc/flare";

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

pub(super) fn serve_files(
    settings: &RunnerSettings,
    names: &PluginNames,
    placement: &Placement,
    release: &Release,
    database: &PluginDatabase,
    signing_seed: String,
) -> Files {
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
    let service = table([
        ("listen", Value::String(format!("0.0.0.0:{CONTAINER_PORT}"))),
        ("database_url", secret("database_url")),
    ]);
    let mut services = Table::new();
    services.insert(names.key.clone(), service);
    let mut root = Table::new();
    root.insert("product".into(), table(product));
    root.insert("services".into(), Value::Table(services));
    vec![
        ("config.toml", render(root)),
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
    ]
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
        publish: None,
        memory_mib: 256,
        pids: 64,
    }
}

pub(super) fn serve_spec(
    settings: &RunnerSettings,
    placement: &Placement,
    paths: &DeploymentPaths,
) -> ContainerSpec {
    ContainerSpec {
        name: container_name(&placement.deployment_id),
        image: settings.image.clone(),
        entrypoint: PROGRAM.into(),
        args: config_args(),
        mounts: vec![
            (paths.release.clone(), "/plugin".into()),
            (paths.serve.clone(), CONFIG_DIR.into()),
        ],
        publish: Some((
            SocketAddr::new(settings.bind_host, placement.port),
            CONTAINER_PORT,
        )),
        memory_mib: 512,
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
            retry_after: Duration::from_secs(60),
        };
        let names = PluginNames::of("plugin.poll").unwrap();
        let placement = Placement {
            deployment_id: "poll-1".into(),
            plugin_id: "plugin.poll".into(),
            plugin_version: "1.0.0".into(),
            port: 17901,
            runtime_public_key: "pub".into(),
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
        );
        let config: Table = toml::from_str(std::str::from_utf8(&files[0].1).unwrap()).unwrap();
        assert_eq!(
            config["product"]["grpc_authority"].as_str(),
            Some("http://flare-plugin-relay:17901")
        );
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
        let serve = serve_spec(&settings, &placement, &paths);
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
