//! A plugin's profile on this pool: what the host gives it besides its database. The operator
//! writes `<profiles>/<key>/profile.toml` and, beside it, `secrets/`, mounted read-only at
//! [`PROFILE_DIR`]; every version of the plugin that runs here gets the same.
use std::net::IpAddr;
use std::ops::RangeInclusive;

use serde::Deserialize;
use toml::Table;

use crate::error::{Result, RunnerError};

/// Where the profile's `secrets/` appear in the container.
pub const PROFILE_DIR: &str = "/etc/flare-profile";
/// Keys of `services.<key>` the runner itself writes; a profile cannot replace them.
pub const RUNNER_KEYS: [&str; 3] = ["listen", "database_url", "staging"];
/// Container paths the runner mounts; a profile volume cannot sit on them.
const RESERVED_PATHS: [&str; 5] = ["/plugin", "/etc/flare", PROFILE_DIR, "/tmp", "/"];

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginProfile {
    /// Merged into `services.<key>`. Secrets in it are `file:/etc/flare-profile/<name>`
    /// references to files in the profile's `secrets/` directory.
    #[serde(default)]
    pub config: Table,
    /// A bucket and a login limited to it, given as `services.<key>.staging`.
    #[serde(default)]
    pub object_storage: bool,
    /// A writable directory kept across versions, mounted at this container path.
    #[serde(default)]
    pub volume: Option<String>,
    /// More ports to publish, `ip:port[-port]:port[-port]/tcp|udp`, outside the runner's range.
    #[serde(default)]
    pub publish: Vec<String>,
    /// The gRPC port, in the runner's range, for a plugin other services dial at a fixed address
    /// (one deployment of it at a time).
    #[serde(default)]
    pub port: Option<u16>,
    /// The serving container's memory limit; 512 MiB when absent.
    #[serde(default)]
    pub memory_mib: Option<u32>,
}

/// One more published port range.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Publish {
    pub host_ip: IpAddr,
    pub host_ports: RangeInclusive<u16>,
    pub container_ports: RangeInclusive<u16>,
    pub udp: bool,
}

impl Publish {
    pub fn podman(&self) -> String {
        let range = |r: &RangeInclusive<u16>| {
            if r.start() == r.end() {
                r.start().to_string()
            } else {
                format!("{}-{}", r.start(), r.end())
            }
        };
        let host = match self.host_ip {
            IpAddr::V6(ip) => format!("[{ip}]"),
            IpAddr::V4(ip) => ip.to_string(),
        };
        format!(
            "{host}:{}:{}/{}",
            range(&self.host_ports),
            range(&self.container_ports),
            if self.udp { "udp" } else { "tcp" }
        )
    }
}

fn ports(text: &str) -> Option<RangeInclusive<u16>> {
    let (first, last) = text.split_once('-').unwrap_or((text, text));
    let (first, last): (u16, u16) = (first.parse().ok()?, last.parse().ok()?);
    (first > 0 && first <= last).then_some(first..=last)
}

fn parse_publish(text: &str) -> Option<Publish> {
    let (address, protocol) = text.rsplit_once('/')?;
    let udp = match protocol {
        "tcp" => false,
        "udp" => true,
        _ => return None,
    };
    let (rest, container) = address.rsplit_once(':')?;
    let (host_ip, host) = rest.rsplit_once(':')?;
    let host_ip = host_ip.trim_start_matches('[').trim_end_matches(']');
    let publish = Publish {
        host_ip: host_ip.parse().ok()?,
        host_ports: ports(host)?,
        container_ports: ports(container)?,
        udp,
    };
    let len = |r: &RangeInclusive<u16>| r.end() - r.start();
    (len(&publish.host_ports) == len(&publish.container_ports)).then_some(publish)
}

impl PluginProfile {
    pub fn parse(text: &str) -> Result<Self> {
        toml::from_str(text).map_err(|error| {
            RunnerError::Unsupported(format!("plugin profile: {}", error.message()))
        })
    }

    /// Its extra ports, refused when one is malformed or falls in `runner_ports`, which belong to
    /// the deployments' gRPC listeners.
    pub fn publishes(
        &self,
        runner_ports: &RangeInclusive<u16>,
        listener: u16,
    ) -> Result<Vec<Publish>> {
        self.publish
            .iter()
            .map(|text| {
                let publish = parse_publish(text).ok_or_else(|| {
                    RunnerError::Unsupported(format!("plugin profile: publish {text}"))
                })?;
                let overlaps = |a: &RangeInclusive<u16>, b: &RangeInclusive<u16>| {
                    a.start() <= b.end() && b.start() <= a.end()
                };
                if (!publish.udp && overlaps(&publish.host_ports, runner_ports))
                    || (!publish.udp && publish.container_ports.contains(&listener))
                {
                    return Err(RunnerError::Unsupported(format!(
                        "plugin profile: publish {text} takes a runner port"
                    )));
                }
                Ok(publish)
            })
            .collect()
    }

    /// Refuses a profile that would replace what the runner writes or mounts.
    pub fn check(&self) -> Result<()> {
        if let Some(key) = RUNNER_KEYS
            .iter()
            .find(|key| self.config.contains_key(**key))
        {
            return Err(RunnerError::Unsupported(format!(
                "plugin profile: config.{key} is the runner's"
            )));
        }
        if let Some(volume) = &self.volume {
            let normal = volume.starts_with('/')
                && !volume.ends_with('/')
                && volume
                    .split('/')
                    .skip(1)
                    .all(|part| !part.is_empty() && part != "." && part != "..");
            let reserved = RESERVED_PATHS
                .iter()
                .any(|path| volume == path || volume.starts_with(&format!("{path}/")));
            if !normal || reserved {
                return Err(RunnerError::Unsupported(format!(
                    "plugin profile: volume {volume}"
                )));
            }
        }
        if self
            .memory_mib
            .is_some_and(|mib| !(128..=8192).contains(&mib))
        {
            return Err(RunnerError::Unsupported(
                "plugin profile: memory_mib between 128 and 8192".into(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_media_profile_publishes_its_ranges() {
        let profile = PluginProfile::parse(
            r#"
            publish = ["127.0.0.1:18090:8090/tcp", "0.0.0.0:40000-40100:40000-40100/udp"]
            memory_mib = 1024
            [config]
            media_listen = "0.0.0.0:8090"
            [config.media.udp]
            port_range = [40000, 40100]
            "#,
        )
        .unwrap();
        profile.check().unwrap();
        let publishes = profile.publishes(&(17900..=17999), 7900).unwrap();
        assert_eq!(
            publishes.iter().map(Publish::podman).collect::<Vec<_>>(),
            [
                "127.0.0.1:18090:8090/tcp",
                "0.0.0.0:40000-40100:40000-40100/udp"
            ]
        );
    }

    #[test]
    fn a_profile_cannot_take_what_the_runner_owns() {
        for text in [
            "[config]\ndatabase_url = \"postgres://x\"",
            "[config]\nlisten = \"0.0.0.0:1\"",
            "object_storage = true\n[config.staging]\nbucket = \"other\"",
            "volume = \"/etc/flare/x\"",
            "volume = \"/var/lib/../etc\"",
            "volume = \"relative\"",
            "memory_mib = 64",
        ] {
            let profile = PluginProfile::parse(text).unwrap();
            assert!(profile.check().is_err(), "{text}");
        }
        assert!(PluginProfile::parse("unknown = 1").is_err());
        for publish in [
            "127.0.0.1:17950:8090/tcp",
            "127.0.0.1:18090:7900/tcp",
            "127.0.0.1:1-3:1-2/udp",
            "127.0.0.1:18090:8090/sctp",
            "nowhere:18090:8090/tcp",
        ] {
            let profile = PluginProfile {
                publish: vec![publish.into()],
                ..PluginProfile::default()
            };
            assert!(
                profile.publishes(&(17900..=17999), 7900).is_err(),
                "{publish}"
            );
        }
    }
}
