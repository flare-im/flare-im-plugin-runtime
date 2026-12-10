//! What the runner needs from the outside: Core, the package staging, PostgreSQL, object storage,
//! the container engine and its own data directory.
use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;

use super::profile::{PluginProfile, Publish};
use super::{Assignment, Placement, PluginNames, Report};
use crate::error::Result;

pub struct AssignmentPage {
    pub items: Vec<Assignment>,
    pub cursor: Option<String>,
}

/// Core's runner operations, as this runner's identity.
pub trait CoreRunner: Send + Sync {
    fn assignments(
        &self,
        cursor: Option<String>,
    ) -> impl Future<Output = Result<AssignmentPage>> + Send;
    fn report(&self, report: &Report) -> impl Future<Output = Result<()>> + Send;
}

/// A release read from its signed package: the bytes Core registered, signed by a publisher this
/// runner trusts, naming the program it carries.
pub struct Release {
    pub manifest_json: Vec<u8>,
    pub signature: String,
    pub key_id: String,
    pub publisher_id: String,
    /// Base64 of the publisher's raw Ed25519 public key.
    pub publisher_key: String,
    pub program: Vec<u8>,
}

pub trait PackageSource: Send + Sync {
    /// Fails unless the package is the one the assignment names, down to its digests.
    fn fetch(&self, assignment: &Assignment) -> impl Future<Output = Result<Release>> + Send;
}

/// Connection strings of a plugin's database; they carry passwords.
pub struct PluginDatabase {
    pub runtime_url: String,
    pub owner_url: String,
}

pub trait DatabaseProvisioner: Send + Sync {
    /// The plugin's database and its two logins, created on first use and kept for every version.
    fn ensure(&self, names: &PluginNames) -> impl Future<Output = Result<PluginDatabase>> + Send;
}

/// A plugin's bucket and the login limited to it; the secret key is a credential.
pub struct PluginObjects {
    pub bucket: String,
    pub access_key: String,
    pub secret_key: String,
}

pub trait ObjectStorage: Send + Sync {
    /// The plugin's bucket and its login, created on first use and kept for every version; fails
    /// when this pool has no object storage.
    fn ensure(&self, names: &PluginNames) -> impl Future<Output = Result<PluginObjects>> + Send;
}

/// A plugin's profile on this pool and the directory of the secret files it names.
#[derive(Debug, Clone, Default)]
pub struct LoadedProfile {
    pub profile: PluginProfile,
    /// Mounted read-only at `/etc/flare/profile` when present.
    pub secrets: Option<PathBuf>,
}

/// A container the runner starts: its program and configuration come in read-only mounts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerSpec {
    pub name: String,
    pub image: String,
    pub entrypoint: String,
    pub args: Vec<String>,
    /// (host path, container path), mounted read-only.
    pub mounts: Vec<(PathBuf, String)>,
    /// (host path, container path) of the one writable mount, kept across versions.
    pub volume: Option<(PathBuf, String)>,
    /// (host address, container port) to publish.
    pub publish: Option<(SocketAddr, u16)>,
    /// The profile's further ports.
    pub publish_more: Vec<Publish>,
    pub memory_mib: u32,
    pub pids: u32,
}

/// How a one-off container ended.
pub struct Exit {
    pub code: i64,
    /// The last lines it wrote, for the failure report.
    pub output: String,
}

pub trait ContainerEngine: Send + Sync {
    /// Runs it to the end and removes it.
    fn run(&self, spec: &ContainerSpec) -> impl Future<Output = Result<Exit>> + Send;
    /// Starts it and returns once `ready` accepts connections.
    fn start(
        &self,
        spec: &ContainerSpec,
        ready: SocketAddr,
    ) -> impl Future<Output = Result<()>> + Send;
    fn running(&self, name: &str) -> impl Future<Output = Result<bool>> + Send;
    /// Stops it, letting it drain, and removes it; nothing to do when it is gone.
    fn remove(&self, name: &str) -> impl Future<Output = Result<()>> + Send;
}

/// Where a deployment's files live on the runner's host.
pub struct DeploymentPaths {
    /// `plugin` and `manifest.json`, mounted at `/plugin`.
    pub release: PathBuf,
    /// The serving `config.toml` and its secrets, mounted at `/etc/flare`.
    pub serve: PathBuf,
    /// The migration `config.toml` and the owner login, mounted at `/etc/flare` of the one-off
    /// migration container and deleted right after it.
    pub migrate: PathBuf,
}

/// Files the runner writes into one of a deployment's directories, by name; written owner-only.
pub type Files = Vec<(&'static str, Vec<u8>)>;

/// A fresh listener identity for one start. The CA's key stays with the issuer.
pub struct PluginTlsIdentity {
    pub certificate: Vec<u8>,
    pub private_key: Vec<u8>,
    pub renew_after_unix: i64,
}

pub trait PluginTlsIssuer: Send + Sync {
    fn issue(&self, host: &str) -> Result<PluginTlsIdentity>;
}

pub trait DeploymentStore: Send + Sync {
    fn paths(&self, deployment_id: &str) -> DeploymentPaths;
    fn placements(&self) -> impl Future<Output = Result<Vec<Placement>>> + Send;
    fn write_release(
        &self,
        deployment_id: &str,
        release: &Release,
    ) -> impl Future<Output = Result<()>> + Send;
    /// Replaces the directory's files.
    fn write(&self, dir: PathBuf, files: Files) -> impl Future<Output = Result<()>> + Send;
    fn forget_migration(&self, deployment_id: &str) -> impl Future<Output = Result<()>> + Send;
    /// The plugin's profile on this pool; the default one when the operator wrote none.
    fn profile(&self, names: &PluginNames) -> impl Future<Output = Result<LoadedProfile>> + Send;
    /// The plugin's writable directory, made owner-only on first use.
    fn volume(&self, names: &PluginNames) -> impl Future<Output = Result<PathBuf>> + Send;
    fn save(&self, placement: &Placement) -> impl Future<Output = Result<()>> + Send;
    fn remove(&self, deployment_id: &str) -> impl Future<Output = Result<()>> + Send;
}
