//! The container engine as the `podman` command of the runner's own rootless user: no socket, no
//! daemon, and every container hardened the same way.
use std::net::SocketAddr;
use std::process::{Output, Stdio};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::process::Command;
use tokio::time::{Instant, sleep, timeout};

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
/// The HTTP/2 client preface and an empty SETTINGS frame.
const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00";

pub struct PodmanEngine {
    program: String,
}

impl PodmanEngine {
    pub fn new(program: String) -> Self {
        Self { program }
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
fn run_args(spec: &ContainerSpec, detach: bool) -> Vec<String> {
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

/// True once a gRPC server answers the HTTP/2 preface behind `address`. A bare connect is not
/// enough: rootless port forwarding accepts before the program inside listens.
async fn serves_http2(address: SocketAddr) -> bool {
    let attempt = async {
        let mut stream = TcpStream::connect(address).await.ok()?;
        stream.write_all(H2_PREFACE).await.ok()?;
        let mut header = [0u8; 9];
        stream.read_exact(&mut header).await.ok()?;
        (header[3] == 0x04).then_some(())
    };
    matches!(timeout(Duration::from_secs(2), attempt).await, Ok(Some(())))
}

impl ContainerEngine for PodmanEngine {
    async fn run(&self, spec: &ContainerSpec) -> Result<Exit> {
        let finished = self.podman(&run_args(spec, false), MIGRATION_LIMIT).await;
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
        self.checked(&run_args(spec, true)).await?;
        let deadline = Instant::now() + READY_LIMIT;
        loop {
            if serves_http2(ready).await {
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
        let args = run_args(&spec, true).join(" ");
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
    }

    #[tokio::test]
    async fn ready_means_the_program_answers_http2() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut answering, _) = listener.accept().await.unwrap();
            let mut preface = [0u8; H2_PREFACE.len()];
            answering.read_exact(&mut preface).await.unwrap();
            answering
                .write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            // A forwarder with nothing behind it accepts and closes.
            let (closing, _) = listener.accept().await.unwrap();
            drop(closing);
        });
        assert!(serves_http2(address).await);
        assert!(!serves_http2(address).await);
    }
}
