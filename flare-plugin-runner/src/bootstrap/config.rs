//! `services.plugin_runner`: who this runner is to Core, what it trusts and where it places
//! plugins.
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

use flare_im_server_runtime::config::{
    ConfigError, ConfigTree, Problems, Secret, ServiceSection, Validate, ValidateContext,
};
use serde::Deserialize;

use crate::application::RunnerSettings;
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
    /// First and last host port plugins are published on.
    pub port_range: [u16; 2],
    #[serde(default = "default_poll_seconds")]
    pub poll_seconds: u64,
    #[serde(default = "default_retry_seconds")]
    pub retry_seconds: u64,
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
        if !self.data_dir.is_absolute() {
            out.push("data_dir", "an absolute path");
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

    pub fn settings(&self) -> RunnerSettings {
        RunnerSettings {
            image: self.image.clone(),
            bind_host: self.bind_host,
            advertise_host: self.advertise_host.clone(),
            ports: self.port_range[0]..=self.port_range[1],
            bridge_url: self.bridge_url.clone(),
            call_public_keys: self.call_public_keys.clone(),
            retry_after: Duration::from_secs(self.retry_seconds),
        }
    }
}

#[cfg(test)]
mod tests {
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
