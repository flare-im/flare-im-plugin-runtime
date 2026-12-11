//! `services.plugin_runner`: who this runner is to Core, what it trusts and where it places
//! plugins.
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

use flare_im_server_runtime::config::{
    ConfigError, ConfigTree, Problems, Secret, ServiceSection, Validate, ValidateContext,
};
use serde::Deserialize;

use crate::application::{ObjectEndpoints, RunnerSettings};
use crate::infrastructure::adapters::package_http::PublisherKey;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginRunnerConfig {
    /// The pool Core places deployments on; this runner claims them.
    pub pool: String,
    /// This runner's name in the pool; its identity is `runner:<pool>:<name>`.
    pub name: String,
    /// Core's capability gRPC address.
    pub core_url: String,
    /// The issuer Core's control grants know this runner by.
    pub issuer: String,
    /// The issuer's Ed25519 private key (PKCS#8 PEM).
    pub signing_key: Secret,
    pub publishers: Vec<PublisherKey>,
    /// The public keys of the call tickets Core signs (JSON), handed to every plugin.
    pub call_public_keys: String,
    /// A PostgreSQL login that may create roles and databases, and nothing more.
    pub database_url: Secret,
    /// `host:port` of PostgreSQL as plugin containers reach it.
    pub plugin_database_host: String,
    /// Core's resource bridge as plugin containers reach it.
    #[serde(default)]
    pub bridge_url: Option<String>,
    pub data_dir: PathBuf,
    /// The base image every plugin runs in, pinned by image ID (`sha256:<64 hex>`).
    pub image: String,
    #[serde(default = "default_podman")]
    pub podman: String,
    pub bind_host: IpAddr,
    pub advertise_host: String,
    /// Pool CA certificate and PKCS#8 signing key, accessible only to the runner.
    pub tls_ca_certificate_file: PathBuf,
    pub tls_ca_private_key: Secret,
    /// First and last host port plugins are published on.
    pub port_range: [u16; 2],
    #[serde(default = "default_poll_seconds")]
    pub poll_seconds: u64,
    #[serde(default = "default_retry_seconds")]
    pub retry_seconds: u64,
    /// The pool's object storage, when it has one: plugins whose profile asks get a bucket each.
    #[serde(default)]
    pub object_storage: Option<ObjectStorageConfig>,
    /// The operator's plugin profiles: `<dir>/<key>/profile.toml` and `secrets/`.
    #[serde(default)]
    pub profiles_dir: Option<PathBuf>,
}

/// rustfs, where the runner makes a bucket and a login limited to it per plugin.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObjectStorageConfig {
    /// As the runner reaches it.
    pub endpoint: String,
    /// As plugin containers reach it.
    pub plugin_endpoint: String,
    /// As clients reach it, for the addresses plugins sign.
    pub public_endpoint: String,
    #[serde(default = "default_region")]
    pub region: String,
    /// An account that may make `flare-*-staging` buckets, users and policies.
    pub access_key: String,
    pub secret_key: Secret,
}

fn default_region() -> String {
    "us-east-1".into()
}

fn default_podman() -> String {
    "podman".into()
}

fn default_poll_seconds() -> u64 {
    5
}

fn default_retry_seconds() -> u64 {
    60
}

fn plain_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

/// Core's pool rule: a lowercase letter or digit first, then lowercase letters, digits and `-`.
fn pool_name(value: &str) -> bool {
    plain_name(value) && !value.starts_with('-') && !value.contains('_')
}

impl ServiceSection for PluginRunnerConfig {
    const KEY: &'static str = "plugin_runner";
}

fn validate_advertise_host(advertise_host: &str, bind_host: IpAddr, out: &mut Problems) {
    if advertise_host.parse::<IpAddr>().is_ok() {
        return;
    }
    if !advertise_host.split('.').all(|part| {
        !part.is_empty()
            && part.len() <= 63
            && !part.starts_with('-')
            && !part.ends_with('-')
            && part.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
    }) {
        out.push("advertise_host", "must be a DNS name or an IP address");
    } else {
        let bind_host = bind_host.to_canonical();
        if bind_host.is_unspecified() || bind_host.is_loopback() {
            out.push(
                "bind_host",
                "a DNS advertise_host requires a reachable bind address, not loopback or unspecified",
            );
        }
    }
}

impl Validate for PluginRunnerConfig {
    fn validate(&self, _: &ValidateContext<'_>, out: &mut Problems) {
        if !pool_name(&self.pool) {
            out.push(
                "pool",
                "a lowercase letter or digit, then lowercase letters, digits and `-`, at most 64",
            );
        }
        if !plain_name(&self.name) {
            out.push("name", "lowercase letters, digits, `-` and `_`, at most 64");
        }
        if self.port_range[0] == 0 || self.port_range[0] > self.port_range[1] {
            out.push("port_range", "[first, last] with 0 < first <= last");
        }
        if self.poll_seconds == 0 {
            out.push("poll_seconds", "at least 1");
        }
        if self.publishers.is_empty() {
            out.push("publishers", "at least one trusted publisher key");
        }
        if !self.tls_ca_certificate_file.is_absolute() {
            out.push("tls_ca_certificate_file", "an absolute path");
        }
        if !self.tls_ca_private_key.reference().starts_with("file:/") {
            out.push("tls_ca_private_key", "must reference an absolute file");
        }
        validate_advertise_host(&self.advertise_host, self.bind_host, out);
        if !self.data_dir.is_absolute() {
            out.push("data_dir", "an absolute path");
        }
        if self
            .profiles_dir
            .as_ref()
            .is_some_and(|dir| !dir.is_absolute())
        {
            out.push("profiles_dir", "an absolute path");
        }
    }
}

impl PluginRunnerConfig {
    pub fn load(tree: &ConfigTree) -> Result<Self, ConfigError> {
        tree.service()
    }

    /// The subject of this runner's control tickets, as Core's grant names it.
    pub fn subject(&self) -> String {
        format!("runner:{}:{}", self.pool, self.name)
    }

    pub fn poll(&self) -> Duration {
        Duration::from_secs(self.poll_seconds)
    }

    pub fn settings(&self, tls_ca_certificate: String) -> RunnerSettings {
        RunnerSettings {
            image: self.image.clone(),
            bind_host: self.bind_host,
            advertise_host: self.advertise_host.clone(),
            ports: self.port_range[0]..=self.port_range[1],
            bridge_url: self.bridge_url.clone(),
            call_public_keys: self.call_public_keys.clone(),
            tls_ca_certificate,
            retry_after: Duration::from_secs(self.retry_seconds),
            object_storage: self.object_storage.as_ref().map(|store| ObjectEndpoints {
                endpoint: store.plugin_endpoint.clone(),
                public_endpoint: store.public_endpoint.clone(),
                region: store.region.clone(),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn dns_advertise_host_requires_a_reachable_bind_address() {
        for bind in ["127.0.0.1", "::1", "0.0.0.0", "::", "::ffff:127.0.0.1"] {
            let mut problems = super::Problems::default();
            super::validate_advertise_host("plugin-relay", bind.parse().unwrap(), &mut problems);
            assert!(!problems.is_empty(), "{bind}");
        }
        for (advertise, bind) in [
            ("plugin-relay", "172.29.226.1"),
            ("plugin-relay", "2001:db8::1"),
            ("127.0.0.1", "127.0.0.1"),
            ("::1", "::"),
        ] {
            let mut problems = super::Problems::default();
            super::validate_advertise_host(advertise, bind.parse().unwrap(), &mut problems);
            assert!(problems.is_empty(), "{advertise} on {bind}");
        }
    }

    #[test]
    fn pools_follow_cores_rule() {
        for pool in ["main", "0", "edge-1"] {
            assert!(super::pool_name(pool), "{pool}");
        }
        for pool in ["", "-main", "main_pool", "Main", &"a".repeat(65)] {
            assert!(!super::pool_name(pool), "{pool}");
        }
    }
}
