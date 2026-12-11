use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::command::RunnerCommandHandler;
use crate::application::{ObjectEndpoints, RunnerSettings};
use crate::domain::ports::{
    AssignmentPage, ContainerEngine, ContainerSpec, CoreRunner, DatabaseProvisioner,
    DeploymentPaths, DeploymentStore, Exit, Files, LoadedProfile, ObjectStorage, PackageSource,
    PluginDatabase, PluginObjects, Release,
};
use crate::domain::profile::PluginProfile;
use crate::domain::{Assignment, Desired, Phase, Placement, PluginNames, Report};
use crate::error::{Result, RunnerError};

#[derive(Clone, Default)]
struct World {
    assignments: Arc<Mutex<Vec<Assignment>>>,
    reports: Arc<Mutex<Vec<Report>>>,
    engine: Arc<Mutex<Vec<String>>>,
    running: Arc<Mutex<BTreeSet<String>>>,
    migration_code: Arc<Mutex<i64>>,
    placements: Arc<Mutex<BTreeMap<String, Placement>>>,
    dirs: Arc<Mutex<BTreeMap<PathBuf, Files>>>,
    profile: Arc<Mutex<LoadedProfile>>,
    started: Arc<Mutex<Vec<ContainerSpec>>>,
}

impl ObjectStorage for World {
    async fn ensure(&self, names: &PluginNames) -> Result<PluginObjects> {
        Ok(PluginObjects {
            bucket: format!("flare-plugin-{}", names.key),
            access_key: format!("flare-plugin-{}", names.key),
            secret_key: "objects-secret".into(),
        })
    }
}

impl CoreRunner for World {
    async fn assignments(&self, cursor: Option<String>) -> Result<AssignmentPage> {
        assert!(cursor.is_none());
        Ok(AssignmentPage {
            items: self.assignments.lock().unwrap().clone(),
            cursor: None,
        })
    }
    async fn report(&self, report: &Report) -> Result<()> {
        self.reports.lock().unwrap().push(report.clone());
        Ok(())
    }
}

impl PackageSource for World {
    async fn fetch(&self, _: &Assignment) -> Result<Release> {
        Ok(Release {
            manifest_json: b"{}".to_vec(),
            signature: "sig".into(),
            key_id: "k".into(),
            publisher_id: "flare".into(),
            publisher_key: "pk".into(),
            program: b"\x7fELF".to_vec(),
        })
    }
}

impl DatabaseProvisioner for World {
    async fn ensure(&self, names: &PluginNames) -> Result<PluginDatabase> {
        Ok(PluginDatabase {
            runtime_url: format!("postgres://{}:pw@pg/{}", names.runtime_role, names.database),
            owner_url: format!("postgres://{}:pw@pg/{}", names.owner_role, names.database),
        })
    }
}

impl ContainerEngine for World {
    async fn run(&self, spec: &ContainerSpec) -> Result<Exit> {
        self.engine
            .lock()
            .unwrap()
            .push(format!("run {}", spec.name));
        Ok(Exit {
            code: *self.migration_code.lock().unwrap(),
            output: "schema locked".into(),
        })
    }
    async fn start(&self, spec: &ContainerSpec, ready: SocketAddr) -> Result<()> {
        self.engine
            .lock()
            .unwrap()
            .push(format!("start {} {ready}", spec.name));
        self.started.lock().unwrap().push(spec.clone());
        self.running.lock().unwrap().insert(spec.name.clone());
        Ok(())
    }
    async fn running(&self, name: &str) -> Result<bool> {
        Ok(self.running.lock().unwrap().contains(name))
    }
    async fn remove(&self, name: &str) -> Result<()> {
        self.engine.lock().unwrap().push(format!("remove {name}"));
        self.running.lock().unwrap().remove(name);
        Ok(())
    }
}

impl DeploymentStore for World {
    fn paths(&self, id: &str) -> DeploymentPaths {
        DeploymentPaths {
            release: format!("/d/{id}/release").into(),
            serve: format!("/d/{id}/serve").into(),
            migrate: format!("/d/{id}/migrate").into(),
        }
    }
    async fn placements(&self) -> Result<Vec<Placement>> {
        Ok(self.placements.lock().unwrap().values().cloned().collect())
    }
    async fn write_release(&self, id: &str, _: &Release) -> Result<()> {
        self.dirs
            .lock()
            .unwrap()
            .insert(self.paths(id).release, vec![]);
        Ok(())
    }
    async fn write(&self, dir: PathBuf, files: Files) -> Result<()> {
        self.dirs.lock().unwrap().insert(dir, files);
        Ok(())
    }
    async fn forget_migration(&self, id: &str) -> Result<()> {
        self.dirs.lock().unwrap().remove(&self.paths(id).migrate);
        Ok(())
    }
    async fn save(&self, placement: &Placement) -> Result<()> {
        self.placements
            .lock()
            .unwrap()
            .insert(placement.deployment_id.clone(), placement.clone());
        Ok(())
    }
    async fn remove(&self, id: &str) -> Result<()> {
        if self.placements.lock().unwrap().remove(id).is_none() {
            return Err(RunnerError::Files("not placed".into()));
        }
        Ok(())
    }
    async fn profile(&self, _: &PluginNames) -> Result<LoadedProfile> {
        Ok(self.profile.lock().unwrap().clone())
    }
    async fn volume(&self, names: &PluginNames) -> Result<PathBuf> {
        Ok(format!("/v/{}", names.key).into())
    }
}

fn assignment(id: &str, desired: Desired) -> Assignment {
    Assignment {
        deployment_id: id.into(),
        plugin_id: "plugin.poll".into(),
        plugin_version: "1.0.0".into(),
        manifest_digest: "sha256:m".into(),
        artifact_digest: "sha256:a".into(),
        desired,
        package_sha256: "p".into(),
        package_url: "https://staging/p".into(),
    }
}

struct TestTlsIssuer;

impl crate::domain::ports::PluginTlsIssuer for TestTlsIssuer {
    fn issue(&self, _: &str) -> Result<crate::domain::ports::PluginTlsIdentity> {
        Ok(crate::domain::ports::PluginTlsIdentity {
            certificate: vec![],
            private_key: vec![],
            renew_after_unix: i64::MAX,
        })
    }
}

fn runner(world: &World) -> RunnerCommandHandler<World, World, World, World, World, World> {
    RunnerCommandHandler::new(
        world.clone(),
        world.clone(),
        world.clone(),
        world.clone(),
        world.clone(),
        world.clone(),
        RunnerSettings {
            image: "base@sha256:1".into(),
            bind_host: "172.31.250.1".parse().unwrap(),
            advertise_host: "relay".into(),
            ports: 17900..=17901,
            bridge_url: None,
            call_public_keys: "[]".into(),
            tls_ca_certificate: "pool CA PEM\n".into(),
            retry_after: Duration::from_secs(60),
            object_storage: Some(ObjectEndpoints {
                endpoint: "http://relay:9000".into(),
                public_endpoint: "https://im.example".into(),
                region: "us-east-1".into(),
            }),
        },
        std::sync::Arc::new(TestTlsIssuer),
    )
}

fn phases(world: &World) -> Vec<Phase> {
    world
        .reports
        .lock()
        .unwrap()
        .iter()
        .map(|r| r.phase)
        .collect()
}

#[tokio::test]
async fn an_assigned_deployment_is_migrated_started_and_reported_once() {
    let world = World::default();
    world
        .assignments
        .lock()
        .unwrap()
        .push(assignment("poll-1", Desired::Running));
    let mut runner = runner(&world);
    runner.converge().await.unwrap();

    assert_eq!(
        phases(&world),
        [
            Phase::Fetching,
            Phase::Provisioning,
            Phase::Migrating,
            Phase::Starting,
            Phase::Running
        ]
    );
    let running = world.reports.lock().unwrap().last().cloned().unwrap();
    assert_eq!(
        running.grpc_authority.as_deref(),
        Some("https://relay:17900")
    );
    assert!(running.runtime_public_key.is_some());
    assert_eq!(
        *world.engine.lock().unwrap(),
        [
            "run flare-plugin-migrate-poll-1",
            "remove flare-plugin-poll-1",
            "start flare-plugin-poll-1 172.31.250.1:17900"
        ]
    );
    {
        let dirs = world.dirs.lock().unwrap();
        assert!(!dirs.contains_key(&PathBuf::from("/d/poll-1/migrate")));
        let files = &dirs[&PathBuf::from("/d/poll-1/serve")];
        assert!(
            files
                .iter()
                .any(|(name, bytes)| { *name == "pool_ca.pem" && bytes == b"pool CA PEM\n" })
        );
    }

    runner.converge().await.unwrap();
    assert_eq!(world.reports.lock().unwrap().len(), 5, "nothing new to say");
    assert_eq!(world.engine.lock().unwrap().len(), 3, "nothing to redo");
}

#[tokio::test]
async fn a_failed_migration_is_reported_and_waits_before_the_next_attempt() {
    let world = World::default();
    *world.migration_code.lock().unwrap() = 1;
    world
        .assignments
        .lock()
        .unwrap()
        .push(assignment("poll-1", Desired::Running));
    let mut runner = runner(&world);
    runner.converge().await.unwrap();

    let failed = world.reports.lock().unwrap().last().cloned().unwrap();
    assert_eq!(failed.phase, Phase::Failed);
    assert!(
        failed
            .failure
            .unwrap()
            .contains("migration exited with 1: schema locked")
    );
    assert!(
        !world
            .dirs
            .lock()
            .unwrap()
            .contains_key(&PathBuf::from("/d/poll-1/migrate")),
        "the owner login is gone after a failed migration too"
    );
    assert!(world.placements.lock().unwrap().is_empty());

    runner.converge().await.unwrap();
    assert_eq!(
        world.engine.lock().unwrap().len(),
        1,
        "no attempt before the retry delay"
    );
}

#[tokio::test]
async fn a_stopped_deployment_drains_and_an_unassigned_one_is_dropped() {
    let world = World::default();
    {
        let mut assignments = world.assignments.lock().unwrap();
        assignments.push(assignment("a", Desired::Running));
        assignments.push(assignment("b", Desired::Running));
    }
    let mut runner = runner(&world);
    runner.converge().await.unwrap();
    let ports: Vec<u16> = world
        .placements
        .lock()
        .unwrap()
        .values()
        .map(|p| p.port)
        .collect();
    assert_eq!(ports, [17900, 17901], "each deployment gets its own port");

    *world.assignments.lock().unwrap() = vec![assignment("a", Desired::Stopped)];
    world.reports.lock().unwrap().clear();
    world.engine.lock().unwrap().clear();
    runner.converge().await.unwrap();

    assert_eq!(phases(&world), [Phase::Draining, Phase::Stopped]);
    assert_eq!(
        *world.engine.lock().unwrap(),
        ["remove flare-plugin-a", "remove flare-plugin-b"]
    );
    assert!(world.placements.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_profile_brings_its_bucket_volume_secrets_and_ports() {
    let world = World::default();
    *world.profile.lock().unwrap() = LoadedProfile {
        profile: PluginProfile::parse(
            r#"
            object_storage = true
            volume = "/var/lib/flare-realname"
            publish = ["127.0.0.1:18090:8090/tcp"]
            memory_mib = 1024
            port = 17901
            [config]
            material_listen = "0.0.0.0:8090"
            pii_keys_file = "/etc/flare-profile/pii-keys.json"
            "#,
        )
        .unwrap(),
        secrets: Some("/p/poll/secrets".into()),
    };
    world
        .assignments
        .lock()
        .unwrap()
        .push(assignment("poll-1", Desired::Running));
    runner(&world).converge().await.unwrap();

    assert_eq!(phases(&world).last(), Some(&Phase::Running));
    let running = world.reports.lock().unwrap().last().cloned().unwrap();
    assert_eq!(
        running.grpc_authority.as_deref(),
        Some("https://relay:17901"),
        "the pinned port, not the lowest free one"
    );
    let spec = world.started.lock().unwrap()[0].clone();
    assert_eq!(
        spec.volume,
        Some(("/v/poll".into(), "/var/lib/flare-realname".into()))
    );
    assert!(
        spec.mounts
            .contains(&("/p/poll/secrets".into(), "/etc/flare-profile".into()))
    );
    assert_eq!(spec.publish_more[0].podman(), "127.0.0.1:18090:8090/tcp");
    assert_eq!(spec.memory_mib, 1024);
    let dirs = world.dirs.lock().unwrap();
    let serve = &dirs[&PathBuf::from("/d/poll-1/serve")];
    let file = |name: &str| {
        serve
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, b)| b.clone())
    };
    let config: toml::Table =
        toml::from_str(std::str::from_utf8(&file("config.toml").unwrap()).unwrap()).unwrap();
    let service = &config["services"]["poll"];
    assert_eq!(service["material_listen"].as_str(), Some("0.0.0.0:8090"));
    assert_eq!(service["listen"].as_str(), Some("0.0.0.0:7900"));
    assert_eq!(
        service["staging"]["bucket"].as_str(),
        Some("flare-plugin-poll")
    );
    assert_eq!(
        service["staging"]["endpoint"].as_str(),
        Some("http://relay:9000")
    );
    assert_eq!(
        service["staging"]["secret_key"].as_str(),
        Some("file:/etc/flare/staging_secret_key")
    );
    assert_eq!(file("staging_secret_key").unwrap(), b"objects-secret");
}

#[tokio::test]
async fn a_profile_that_takes_the_runners_keys_fails_the_deployment() {
    let world = World::default();
    *world.profile.lock().unwrap() = LoadedProfile {
        profile: PluginProfile::parse("[config]\ndatabase_url = \"postgres://elsewhere\"").unwrap(),
        secrets: None,
    };
    world
        .assignments
        .lock()
        .unwrap()
        .push(assignment("poll-1", Desired::Running));
    runner(&world).converge().await.unwrap();

    let failed = world.reports.lock().unwrap().last().cloned().unwrap();
    assert_eq!(failed.phase, Phase::Failed);
    assert!(failed.failure.unwrap().contains("config.database_url"));
    assert!(world.started.lock().unwrap().is_empty());
}
