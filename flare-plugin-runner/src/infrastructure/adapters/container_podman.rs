//! The container engine as the `podman` command of the runner's own rootless user: no socket, no
//! daemon, and every container hardened the same way.
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::process::{Output, Stdio};
use std::time::Duration;

use tokio::process::Command;
use tokio::time::{Instant, sleep, timeout};
use tonic::transport::{Certificate, ClientTlsConfig, Endpoint};

use flare_im_core_protocol_grpc::capability::{
    PluginRuntimeInspectRequest, plugin_runtime_service_client::PluginRuntimeServiceClient,
};

use crate::domain::ports::{ContainerEngine, ContainerSpec, Exit};
use crate::error::{Result, RunnerError};

/// Plugin programs run as this user in their containers; the runner's own user maps onto it, so
/// the owner-only files it writes are readable there and by no one else.
const PLUGIN_UID: u32 = 10001;
const MIGRATION_LIMIT: Duration = Duration::from_secs(300);
const COMMAND_LIMIT: Duration = Duration::from_secs(90);
const READY_LIMIT: Duration = Duration::from_secs(60);
const STOP_GRACE_SECONDS: u32 = 40;
const OUTPUT_TAIL: usize = 1500;
pub struct PodmanEngine {
    program: String,
    tls: ClientTlsConfig,
    advertise_host: String,
    bind_host: IpAddr,
}

impl PodmanEngine {
    pub fn new(program: String, ca_pem: String, advertise_host: String, bind_host: IpAddr) -> Self {
        // Feature unification can enable more than one rustls provider in this process.
        if rustls::crypto::CryptoProvider::get_default().is_none() {
            #[allow(deprecated, reason = "uses tonic’s configured ring TLS backend")]
            let _ = rustls::crypto::ring::default_provider().install_default();
        }
        Self {
            program,
            tls: ClientTlsConfig::new()
                .ca_certificate(Certificate::from_pem(ca_pem))
                .domain_name(advertise_host.clone()),
            advertise_host,
            bind_host,
        }
    }

    async fn serves_plugin(&self, address: SocketAddr) -> bool {
        let probe_ip = match address.ip() {
            IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(ip) if ip.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
            ip => ip,
        };
        let address = SocketAddr::new(probe_ip, address.port());
        let probe = async {
            let endpoint = Endpoint::from_shared(format!("https://{address}")).ok()?;
            let channel = endpoint
                .tls_config(self.tls.clone())
                .ok()?
                .connect()
                .await
                .ok()?;
            PluginRuntimeServiceClient::new(channel)
                .inspect(PluginRuntimeInspectRequest {})
                .await
                .ok()
        };
        matches!(timeout(Duration::from_secs(2), probe).await, Ok(Some(_)))
    }

    async fn podman(&self, args: &[String], limit: Duration) -> Result<Output> {
        let child = Command::new(&self.program)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|error| RunnerError::Container(format!("podman not started: {error}")))?;
        timeout(limit, child.wait_with_output())
            .await
            .map_err(|_| RunnerError::Container(format!("podman {} timed out", args[0])))?
            .map_err(|error| RunnerError::Container(format!("podman {}: {error}", args[0])))
    }

    /// Runs a podman command that must succeed and returns what it printed.
    async fn checked(&self, args: &[String]) -> Result<String> {
        let output = self.podman(args, COMMAND_LIMIT).await?;
        if !output.status.success() {
            return Err(RunnerError::Container(format!(
                "podman {} failed: {}",
                args[0],
                tail(&output)
            )));
        }
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
    }

    async fn logs(&self, name: &str) -> String {
        match self
            .podman(&strings(["logs", "--tail", "20", name]), COMMAND_LIMIT)
            .await
        {
            Ok(output) => tail(&output),
            Err(error) => error.to_string(),
        }
    }
}

fn strings<const N: usize>(items: [&str; N]) -> Vec<String> {
    items.into_iter().map(String::from).collect()
}

/// The last lines a command wrote, short enough for a failure report.
fn tail(output: &Output) -> String {
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let text = text.trim();
    let mut start = text.len().saturating_sub(OUTPUT_TAIL);
    while !text.is_char_boundary(start) {
        start += 1;
    }
    text[start..].to_owned()
}

/// `podman run` for a one-off (`--rm`) or a serving (`--detach`) container.
fn run_args(
    spec: &ContainerSpec,
    detach: bool,
    advertise_host: &str,
    bind_host: IpAddr,
) -> Vec<String> {
    let mut args = strings(["run", if detach { "--detach" } else { "--rm" }]);
    args.extend([
        "--name".into(),
        spec.name.clone(),
        "--pull".into(),
        "never".into(),
        "--userns".into(),
        format!("keep-id:uid={PLUGIN_UID},gid={PLUGIN_UID}"),
        "--user".into(),
        format!("{PLUGIN_UID}:{PLUGIN_UID}"),
        "--read-only".into(),
        "--tmpfs".into(),
        "/tmp:rw,size=64m,mode=1777".into(),
        "--cap-drop".into(),
        "all".into(),
        "--security-opt".into(),
        "no-new-privileges".into(),
        "--pids-limit".into(),
        spec.pids.to_string(),
        "--memory".into(),
        format!("{}m", spec.memory_mib),
        "--restart".into(),
        "no".into(),
        "--entrypoint".into(),
        spec.entrypoint.clone(),
    ]);
    if advertise_host.parse::<IpAddr>().is_err() {
        args.push("--add-host".into());
        args.push(format!("{advertise_host}:{bind_host}"));
    }
    for (host, container) in &spec.mounts {
        args.push("--volume".into());
        args.push(format!("{}:{container}:ro", host.display()));
    }
    if let Some((host, container)) = &spec.volume {
        args.push("--volume".into());
        args.push(format!("{}:{container}:rw", host.display()));
    }
    if let Some((address, port)) = spec.publish {
        args.push("--publish".into());
        args.push(format!("{address}:{port}/tcp"));
    }
    for publish in &spec.publish_more {
        args.push("--publish".into());
        args.push(publish.podman());
    }
    args.push(spec.image.clone());
    args.extend(spec.args.iter().cloned());
    args
}

impl ContainerEngine for PodmanEngine {
    async fn run(&self, spec: &ContainerSpec) -> Result<Exit> {
        let args = run_args(spec, false, &self.advertise_host, self.bind_host);
        let finished = self.podman(&args, MIGRATION_LIMIT).await;
        let output = match finished {
            Ok(output) => output,
            Err(error) => {
                // The client was killed; the container may still be running.
                self.remove(&spec.name).await.ok();
                return Err(error);
            }
        };
        Ok(Exit {
            code: output.status.code().map_or(-1, i64::from),
            output: tail(&output),
        })
    }

    async fn start(&self, spec: &ContainerSpec, ready: SocketAddr) -> Result<()> {
        let args = run_args(spec, true, &self.advertise_host, self.bind_host);
        self.checked(&args).await?;
        let deadline = Instant::now() + READY_LIMIT;
        loop {
            if self.serves_plugin(ready).await {
                return Ok(());
            }
            if !self.running(&spec.name).await? {
                return Err(RunnerError::Container(format!(
                    "plugin exited while starting: {}",
                    self.logs(&spec.name).await
                )));
            }
            if Instant::now() >= deadline {
                return Err(RunnerError::Container(format!(
                    "plugin did not serve within {}s: {}",
                    READY_LIMIT.as_secs(),
                    self.logs(&spec.name).await
                )));
            }
            sleep(Duration::from_millis(500)).await;
        }
    }

    async fn running(&self, name: &str) -> Result<bool> {
        let filter = format!("name=^{name}$");
        let names = self
            .checked(&strings([
                "ps",
                "--filter",
                &filter,
                "--filter",
                "status=running",
                "--format",
                "{{.Names}}",
            ]))
            .await?;
        Ok(names.lines().any(|line| line == name))
    }

    async fn remove(&self, name: &str) -> Result<()> {
        let grace = STOP_GRACE_SECONDS.to_string();
        self.checked(&strings([
            "rm", "--force", "--ignore", "--time", &grace, name,
        ]))
        .await
        .map(drop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn a_serving_container_is_hardened_and_published_on_its_host_port() {
        let spec = ContainerSpec {
            name: "flare-plugin-poll-1".into(),
            image: "base@sha256:1".into(),
            entrypoint: "/plugin/plugin".into(),
            args: strings(["--config", "/etc/flare/config.toml"]),
            mounts: vec![("/d/release".into(), "/plugin".into())],
            volume: Some(("/d/volumes/poll".into(), "/var/lib/poll".into())),
            publish: Some(("172.31.250.1:17900".parse().unwrap(), 7900)),
            publish_more: crate::domain::profile::PluginProfile {
                publish: vec!["0.0.0.0:40000-40001:40000-40001/udp".into()],
                ..Default::default()
            }
            .publishes(&(17900..=17999), 7900)
            .unwrap(),
            memory_mib: 512,
            pids: 256,
        };
        let bind_host = "172.31.250.1".parse().unwrap();
        let args = run_args(&spec, true, "172.31.250.1", bind_host).join(" ");
        for expected in [
            "run --detach --name flare-plugin-poll-1 --pull never",
            "--userns keep-id:uid=10001,gid=10001 --user 10001:10001 --read-only",
            "--cap-drop all --security-opt no-new-privileges --pids-limit 256 --memory 512m",
            "--entrypoint /plugin/plugin --volume /d/release:/plugin:ro",
            "--volume /d/volumes/poll:/var/lib/poll:rw --publish 172.31.250.1:17900:7900/tcp",
            "--publish 0.0.0.0:40000-40001:40000-40001/udp base@sha256:1",
        ] {
            assert!(args.contains(expected), "{expected} missing from {args}");
        }
        assert!(args.ends_with("--config /etc/flare/config.toml"));
        for detach in [true, false] {
            let args = run_args(&spec, detach, "plugin-relay", bind_host);
            assert!(
                args.windows(2)
                    .any(|pair| pair == ["--add-host", "plugin-relay:172.31.250.1"])
            );
            for ip in ["172.31.250.1", "2001:db8::1"] {
                assert!(
                    !run_args(&spec, detach, ip, bind_host)
                        .iter()
                        .any(|arg| arg == "--add-host")
                );
            }
        }
    }

    #[tokio::test]
    async fn a_bare_tcp_listener_is_not_ready() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let mut params = rcgen::CertificateParams::default();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let key = rcgen::KeyPair::generate().unwrap();
        let ca = params.self_signed(&key).unwrap();
        let engine = PodmanEngine::new("podman".into(), ca.pem(), "127.0.0.1".into(), address.ip());
        let closing = tokio::spawn(async move {
            let (socket, _) = timeout(Duration::from_secs(3), listener.accept())
                .await
                .unwrap()
                .unwrap();
            drop(socket);
        });
        assert!(!engine.serves_plugin(address).await);
        closing.await.unwrap();
    }
}
