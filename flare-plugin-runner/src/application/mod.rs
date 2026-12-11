use std::net::IpAddr;
use std::ops::RangeInclusive;
use std::time::Duration;

pub mod handlers;
mod plugin_files;

/// How this runner places what it runs.
#[derive(Debug, Clone)]
pub struct RunnerSettings {
    /// The base image every plugin runs in, pinned by image ID (`sha256:<64 hex>`).
    pub image: String,
    /// Where plugin ports are published on this host.
    pub bind_host: IpAddr,
    /// The host Core dials, in front of `bind_host`.
    pub advertise_host: String,
    pub ports: RangeInclusive<u16>,
    /// Core's resource bridge, as plugins reach it.
    pub bridge_url: Option<String>,
    /// The public keys of the call tickets Core signs (JSON), given to every plugin.
    pub call_public_keys: String,
    /// The public pool CA PEM shipped to every plugin for peer connections.
    pub tls_ca_certificate: String,
    /// How long a failed deployment waits before the next attempt.
    pub retry_after: Duration,
    /// Object storage as plugins reach it, when this pool has one.
    pub object_storage: Option<ObjectEndpoints>,
}

/// Where a plugin's bucket is: from its container, from clients, and the region it signs for.
#[derive(Debug, Clone)]
pub struct ObjectEndpoints {
    pub endpoint: String,
    pub public_endpoint: String,
    pub region: String,
}
