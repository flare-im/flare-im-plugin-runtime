//! What a runner converges: the deployments Core placed on its pool, and the few local facts it
//! keeps about each (its port and runtime key). Rules only; no IO.
use std::collections::{BTreeMap, BTreeSet};
use std::ops::RangeInclusive;

use serde::{Deserialize, Serialize};

use crate::error::{Result, RunnerError};

pub mod ports;
pub mod profile;

/// The port a plugin listens on inside its container.
pub const CONTAINER_PORT: u16 = 7900;
/// The longest failure text Core keeps.
const MAX_FAILURE: usize = 2048;

/// One deployment Core wants this runner to converge, as `plugin_runner.list_assignments` lists it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Assignment {
    pub deployment_id: String,
    pub plugin_id: String,
    pub plugin_version: String,
    pub manifest_digest: String,
    pub artifact_digest: String,
    pub desired: Desired,
    pub package_sha256: String,
    pub package_url: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Desired {
    Running,
    Stopped,
}

/// A deployment's phase as the runner reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Fetching,
    Provisioning,
    Migrating,
    Starting,
    Running,
    Draining,
    Stopped,
    Failed,
}

/// `plugin_runner.report_deployment`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub deployment_id: String,
    pub phase: Phase,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grpc_authority: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runtime_public_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure: Option<String>,
}

impl Report {
    pub fn phase(deployment_id: &str, phase: Phase) -> Self {
        Self {
            deployment_id: deployment_id.to_owned(),
            phase,
            grpc_authority: None,
            runtime_public_key: None,
            failure: None,
        }
    }

    pub fn failed(deployment_id: &str, failure: &str) -> Self {
        let mut end = failure.len().min(MAX_FAILURE);
        while !failure.is_char_boundary(end) {
            end -= 1;
        }
        Self {
            failure: Some(failure[..end].to_owned()),
            ..Self::phase(deployment_id, Phase::Failed)
        }
    }
}

/// What the runner keeps about a deployment it started, across its own restarts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Placement {
    pub deployment_id: String,
    pub plugin_id: String,
    pub plugin_version: String,
    pub port: u16,
    pub runtime_public_key: String,
    #[serde(default)]
    pub tls_renew_after_unix: i64,
    #[serde(default)]
    pub tls_host: Option<String>,
}

impl Placement {
    pub fn grpc_authority(&self, advertise_host: &str) -> String {
        match advertise_host.parse::<std::net::Ipv6Addr>() {
            Ok(ip) => format!("https://[{ip}]:{}", self.port),
            Err(_) => format!("https://{advertise_host}:{}", self.port),
        }
    }

    pub fn running(&self, advertise_host: &str) -> Report {
        Report {
            grpc_authority: Some(self.grpc_authority(advertise_host)),
            runtime_public_key: Some(self.runtime_public_key.clone()),
            ..Report::phase(&self.deployment_id, Phase::Running)
        }
    }
}

/// A deployment id names directories, containers and its runtime key: letters, digits, `.`, `-`
/// and `_`, not starting with `.`.
pub fn valid_deployment_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && !id.starts_with('.')
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

pub fn container_name(deployment_id: &str) -> String {
    format!("flare-plugin-{deployment_id}")
}

pub fn migration_container_name(deployment_id: &str) -> String {
    format!("flare-plugin-migrate-{deployment_id}")
}

/// The names a plugin's data lives under, the same for every version: plugin `plugin.<key>` keeps
/// schema `plugin_<key>` in database `flare_plugin_<key>`, owned by `plugin_<key>_owner` and used
/// by `plugin_<key>_rt`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginNames {
    /// `services.<key>` of the plugin's configuration.
    pub key: String,
    pub schema: String,
    pub database: String,
    pub owner_role: String,
    pub runtime_role: String,
}

impl PluginNames {
    pub fn of(plugin_id: &str) -> Result<Self> {
        let key = plugin_id
            .strip_prefix("plugin.")
            .filter(|key| {
                key.len() <= 40
                    && key.starts_with(|c: char| c.is_ascii_lowercase())
                    && key
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            })
            .ok_or_else(|| {
                RunnerError::Unsupported(format!(
                    "plugin id {plugin_id} is not plugin.<lowercase key>"
                ))
            })?;
        Ok(Self {
            key: key.to_owned(),
            schema: format!("plugin_{key}"),
            database: format!("flare_plugin_{key}"),
            owner_role: format!("plugin_{key}_owner"),
            runtime_role: format!("plugin_{key}_rt"),
        })
    }
}

/// The lowest port of `range` no placement uses.
pub fn free_port(range: RangeInclusive<u16>, used: &BTreeSet<u16>) -> Option<u16> {
    range.into_iter().find(|port| !used.contains(port))
}

/// A new deployment's port: the profile's pinned one, which other services dial, or else the
/// lowest free one.
pub fn place_port(
    range: RangeInclusive<u16>,
    used: &BTreeSet<u16>,
    pinned: Option<u16>,
) -> Result<u16> {
    match pinned {
        Some(port) if range.contains(&port) && !used.contains(&port) => Ok(port),
        Some(port) => Err(RunnerError::Unsupported(format!(
            "plugin profile: port {port} is taken or outside the runner's range"
        ))),
        None => free_port(range, used)
            .ok_or_else(|| RunnerError::Unsupported("no free plugin port".into())),
    }
}

/// What to do with one deployment this round.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Core wants it running.
    Run(Assignment),
    /// Core wants it stopped; `placed` says whether this runner still has it.
    Stop { deployment_id: String, placed: bool },
    /// This runner has it but Core no longer lists it.
    Forget(String),
}

/// Every assignment, then what is placed here and no longer assigned.
pub fn plan(assignments: Vec<Assignment>, placed: &BTreeMap<String, Placement>) -> Vec<Step> {
    let assigned: BTreeSet<String> = assignments
        .iter()
        .map(|a| a.deployment_id.clone())
        .collect();
    let mut steps: Vec<Step> = assignments
        .into_iter()
        .map(|assignment| match assignment.desired {
            Desired::Running => Step::Run(assignment),
            Desired::Stopped => Step::Stop {
                placed: placed.contains_key(&assignment.deployment_id),
                deployment_id: assignment.deployment_id,
            },
        })
        .collect();
    steps.extend(
        placed
            .keys()
            .filter(|id| !assigned.contains(*id))
            .map(|id| Step::Forget(id.clone())),
    );
    steps
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assignment(id: &str, desired: Desired) -> Assignment {
        Assignment {
            deployment_id: id.into(),
            plugin_id: "plugin.poll".into(),
            plugin_version: "1.0.0".into(),
            manifest_digest: "sha256:m".into(),
            artifact_digest: "sha256:a".into(),
            desired,
            package_sha256: "p".into(),
            package_url: "https://s3/p".into(),
        }
    }

    fn placement(id: &str, port: u16) -> Placement {
        Placement {
            deployment_id: id.into(),
            plugin_id: "plugin.poll".into(),
            plugin_version: "1.0.0".into(),
            port,
            runtime_public_key: "k".into(),
            tls_renew_after_unix: i64::MAX,
            tls_host: None,
        }
    }

    #[test]
    fn a_plugin_keeps_its_data_under_its_key() {
        let names = PluginNames::of("plugin.announcement").unwrap();
        assert_eq!(names.key, "announcement");
        assert_eq!(names.schema, "plugin_announcement");
        assert_eq!(names.database, "flare_plugin_announcement");
        assert_eq!(names.owner_role, "plugin_announcement_owner");
        assert_eq!(names.runtime_role, "plugin_announcement_rt");
        for id in [
            "announcement",
            "plugin.",
            "plugin.Poll",
            "plugin.a-b",
            "plugin.1x",
            "plugin.a;b",
        ] {
            assert!(PluginNames::of(id).is_err(), "{id}");
        }
    }

    #[test]
    fn the_plan_runs_stops_and_forgets() {
        let placed: BTreeMap<_, _> = [("b", 17901), ("c", 17902)]
            .into_iter()
            .map(|(id, port)| (id.to_owned(), placement(id, port)))
            .collect();
        let steps = plan(
            vec![
                assignment("a", Desired::Running),
                assignment("b", Desired::Stopped),
            ],
            &placed,
        );
        assert_eq!(
            steps,
            [
                Step::Run(assignment("a", Desired::Running)),
                Step::Stop {
                    deployment_id: "b".into(),
                    placed: true
                },
                Step::Forget("c".into()),
            ]
        );
    }

    #[test]
    fn ports_are_reused_lowest_first() {
        let used = BTreeSet::from([17900, 17902]);
        assert_eq!(free_port(17900..=17902, &used), Some(17901));
        assert_eq!(free_port(17900..=17900, &used), None);
    }

    #[test]
    fn deployment_ids_are_safe_names() {
        assert!(valid_deployment_id("poll-1.0.0_a"));
        for id in ["", ".hidden", "a/b", "a:b", "a b", "../x"] {
            assert!(!valid_deployment_id(id), "{id}");
        }
    }

    #[test]
    fn a_failure_fits_what_core_keeps() {
        let long = "é".repeat(MAX_FAILURE);
        let report = Report::failed("a", &long);
        assert!(report.failure.as_ref().unwrap().len() <= MAX_FAILURE);
        assert_eq!(report.phase, Phase::Failed);
        assert_eq!(
            serde_json::to_value(placement("a", 17901).running("relay")).unwrap(),
            serde_json::json!({
                "deploymentId": "a",
                "phase": "running",
                "grpcAuthority": "https://relay:17901",
                "runtimePublicKey": "k"
            })
        );
    }
}
