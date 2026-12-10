//! One convergence round: read what Core assigned, start what should run, drain what should stop,
//! drop what is no longer assigned, and tell Core each phase once.
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use crate::application::RunnerSettings;
use crate::application::plugin_files::{
    Provided, migrate_files, migration_spec, runtime_key, serve_files, serve_spec,
};
use crate::domain::ports::{
    ContainerEngine, CoreRunner, DatabaseProvisioner, DeploymentStore, ObjectStorage,
    PackageSource, PluginTlsIssuer,
};
use crate::domain::{
    Assignment, CONTAINER_PORT, Phase, Placement, PluginNames, Report, Step, container_name,
    place_port, plan, valid_deployment_id,
};
use crate::error::{Result, RunnerError};

pub struct RunnerCommandHandler<C, P, D, O, E, S> {
    core: C,
    packages: P,
    databases: D,
    objects: O,
    engine: E,
    store: S,
    settings: RunnerSettings,
    tls_issuer: Arc<dyn PluginTlsIssuer>,
    /// The phase last reported per deployment, so each is sent once; empty after a restart, so
    /// Core hears the current facts again.
    reported: HashMap<String, Report>,
    retry_at: HashMap<String, Instant>,
}

impl<C, P, D, O, E, S> RunnerCommandHandler<C, P, D, O, E, S>
where
    C: CoreRunner,
    P: PackageSource,
    D: DatabaseProvisioner,
    O: ObjectStorage,
    E: ContainerEngine,
    S: DeploymentStore,
{
    #[expect(
        clippy::too_many_arguments,
        reason = "explicit runner ports are wired at bootstrap"
    )]
    pub fn new(
        core: C,
        packages: P,
        databases: D,
        objects: O,
        engine: E,
        store: S,
        settings: RunnerSettings,
        tls_issuer: Arc<dyn PluginTlsIssuer>,
    ) -> Self {
        Self {
            core,
            packages,
            databases,
            objects,
            engine,
            store,
            settings,
            tls_issuer,
            reported: HashMap::new(),
            retry_at: HashMap::new(),
        }
    }

    /// Fails only when Core's assignments or the local placements cannot be read; one
    /// deployment's failure is reported to Core and retried later.
    pub async fn converge(&mut self) -> Result<()> {
        let mut assignments = Vec::new();
        let mut cursor = None;
        loop {
            let page = self.core.assignments(cursor).await?;
            assignments.extend(page.items);
            match page.cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
        let placed: BTreeMap<String, Placement> = self
            .store
            .placements()
            .await?
            .into_iter()
            .map(|placement| (placement.deployment_id.clone(), placement))
            .collect();
        let assigned: BTreeSet<String> = assignments
            .iter()
            .map(|a| a.deployment_id.clone())
            .collect();
        for step in plan(assignments, &placed) {
            match step {
                Step::Run(assignment) => {
                    let existing = placed.get(&assignment.deployment_id);
                    self.run(assignment, existing).await
                }
                Step::Stop {
                    deployment_id,
                    placed,
                } => self.stop(&deployment_id, placed).await,
                Step::Forget(deployment_id) => self.forget(&deployment_id).await,
            }
        }
        self.reported.retain(|id, _| assigned.contains(id));
        self.retry_at.retain(|id, _| assigned.contains(id));
        Ok(())
    }

    async fn run(&mut self, assignment: Assignment, placed: Option<&Placement>) {
        let id = assignment.deployment_id.clone();
        if !valid_deployment_id(&id) {
            tracing::warn!(deployment = %id, "unsafe deployment id; left alone");
            return;
        }
        if let Some(placement) = placed
            && placement.plugin_version == assignment.plugin_version
            && placement.tls_host.as_deref() == Some(self.settings.advertise_host.as_str())
            && placement.tls_renew_after_unix > time::OffsetDateTime::now_utc().unix_timestamp()
            && self
                .engine
                .running(&container_name(&id))
                .await
                .unwrap_or(false)
        {
            let running = placement.running(&self.settings.advertise_host);
            self.report_once(running).await;
            return;
        }
        if self
            .retry_at
            .get(&id)
            .is_some_and(|at| Instant::now() < *at)
        {
            return;
        }
        match self.start(&assignment, placed).await {
            Ok(placement) => {
                self.retry_at.remove(&id);
                let running = placement.running(&self.settings.advertise_host);
                self.report_once(running).await;
                tracing::info!(deployment = %id, port = placement.port, "deployment running");
            }
            Err(error) => {
                tracing::warn!(deployment = %id, %error, "deployment did not start");
                self.retry_at
                    .insert(id.clone(), Instant::now() + self.settings.retry_after);
                self.report_once(Report::failed(&id, &error.to_string()))
                    .await;
            }
        }
    }

    async fn start(
        &mut self,
        assignment: &Assignment,
        placed: Option<&Placement>,
    ) -> Result<Placement> {
        let id = assignment.deployment_id.as_str();
        let names = PluginNames::of(&assignment.plugin_id)?;
        self.report_once(Report::phase(id, Phase::Fetching)).await;
        let release = self.packages.fetch(assignment).await?;
        self.store.write_release(id, &release).await?;

        self.report_once(Report::phase(id, Phase::Provisioning))
            .await;
        let database = self.databases.ensure(&names).await?;
        let profile = self.store.profile(&names).await?;
        profile.profile.check()?;
        let publish_more = profile
            .profile
            .publishes(&self.settings.ports, CONTAINER_PORT)?;
        let objects = match profile.profile.object_storage {
            true => Some(self.objects.ensure(&names).await?),
            false => None,
        };
        let volume = match &profile.profile.volume {
            Some(path) => Some((self.store.volume(&names).await?, path.clone())),
            None => None,
        };
        let provided = Provided {
            profile: &profile,
            objects: objects.as_ref(),
            volume,
            publish_more,
        };

        self.report_once(Report::phase(id, Phase::Migrating)).await;
        let paths = self.store.paths(id);
        self.store
            .write(paths.migrate.clone(), migrate_files(&database.owner_url))
            .await?;
        let migrated = self
            .engine
            .run(&migration_spec(&self.settings, id, &paths, &names))
            .await;
        // The owner login leaves the disk whatever the migration did.
        self.store.forget_migration(id).await?;
        let exit = migrated?;
        if exit.code != 0 {
            return Err(RunnerError::Container(format!(
                "migration exited with {}: {}",
                exit.code, exit.output
            )));
        }

        self.report_once(Report::phase(id, Phase::Starting)).await;
        let port = match placed {
            Some(placement) => placement.port,
            None => {
                let used: BTreeSet<u16> = self
                    .store
                    .placements()
                    .await?
                    .iter()
                    .map(|placement| placement.port)
                    .collect();
                place_port(self.settings.ports.clone(), &used, profile.profile.port)?
            }
        };
        let (seed, public) = runtime_key()?;
        let tls = self.tls_issuer.issue(&self.settings.advertise_host)?;
        let placement = Placement {
            deployment_id: id.to_owned(),
            plugin_id: assignment.plugin_id.clone(),
            plugin_version: assignment.plugin_version.clone(),
            port,
            runtime_public_key: public,
            tls_renew_after_unix: tls.renew_after_unix,
            tls_host: Some(self.settings.advertise_host.clone()),
        };
        self.store
            .write(
                paths.serve.clone(),
                serve_files(
                    &self.settings,
                    &names,
                    &placement,
                    &release,
                    &database,
                    seed,
                    &provided,
                    tls,
                )?,
            )
            .await?;
        self.engine.remove(&container_name(id)).await?;
        let started = self
            .engine
            .start(
                &serve_spec(&self.settings, &placement, &paths, &provided),
                SocketAddr::new(self.settings.bind_host, port),
            )
            .await;
        if let Err(error) = started {
            self.engine.remove(&container_name(id)).await?;
            return Err(error);
        }
        self.store.save(&placement).await?;
        Ok(placement)
    }

    async fn stop(&mut self, deployment_id: &str, placed: bool) {
        if placed {
            self.report_once(Report::phase(deployment_id, Phase::Draining))
                .await;
            if let Err(error) = self.remove(deployment_id).await {
                tracing::warn!(deployment = %deployment_id, %error, "deployment did not stop");
                return;
            }
        }
        self.report_once(Report::phase(deployment_id, Phase::Stopped))
            .await;
    }

    async fn forget(&mut self, deployment_id: &str) {
        match self.remove(deployment_id).await {
            Ok(()) => tracing::info!(deployment = %deployment_id, "unassigned deployment removed"),
            Err(error) => {
                tracing::warn!(deployment = %deployment_id, %error, "unassigned deployment not removed")
            }
        }
    }

    async fn remove(&self, deployment_id: &str) -> Result<()> {
        self.engine.remove(&container_name(deployment_id)).await?;
        self.store.remove(deployment_id).await
    }

    /// Sends a report unless Core already has this one; an unsent report is sent next round.
    async fn report_once(&mut self, report: Report) {
        if self.reported.get(&report.deployment_id) == Some(&report) {
            return;
        }
        match self.core.report(&report).await {
            Ok(()) => {
                self.reported.insert(report.deployment_id.clone(), report);
            }
            Err(error) => {
                tracing::warn!(deployment = %report.deployment_id, %error, "report not delivered");
            }
        }
    }
}
