use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::command::RunnerCommandHandler;
use crate::application::RunnerSettings;
use crate::domain::ports::{
    AssignmentPage, ContainerEngine, ContainerSpec, CoreRunner, DatabaseProvisioner,
    DeploymentPaths, DeploymentStore, Exit, Files, PackageSource, PluginDatabase, Release,
};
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

fn runner(world: &World) -> RunnerCommandHandler<World, World, World, World, World> {
    RunnerCommandHandler::new(
        world.clone(),
        world.clone(),
        world.clone(),
        world.clone(),
        world.clone(),
        RunnerSettings {
            image: "base@sha256:1".into(),
            bind_host: "127.0.0.1".parse().unwrap(),
            advertise_host: "relay".into(),
            ports: 17900..=17901,
            bridge_url: None,
            call_public_keys: "[]".into(),
            retry_after: Duration::from_secs(60),
        },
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
        Some("http://relay:17900")
    );
    assert!(running.runtime_public_key.is_some());
    assert_eq!(
        *world.engine.lock().unwrap(),
        [
            "run flare-plugin-migrate-poll-1",
            "remove flare-plugin-poll-1",
            "start flare-plugin-poll-1 127.0.0.1:17900"
        ]
    );
    {
        let dirs = world.dirs.lock().unwrap();
        assert!(!dirs.contains_key(&PathBuf::from("/d/poll-1/migrate")));
        assert!(dirs.contains_key(&PathBuf::from("/d/poll-1/serve")));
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
