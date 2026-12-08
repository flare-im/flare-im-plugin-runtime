//! Assembly: Core client, package source, provisioner, engine and store into one handler.
use crate::application::handlers::command::RunnerCommandHandler;
use crate::bootstrap::config::PluginRunnerConfig;
use crate::error::Result;
use crate::infrastructure::adapters::{
    container_podman::PodmanEngine, core_grpc::CoreRunnerGrpc,
    database_postgres::PostgresProvisioner, deployment_files::DeploymentFiles,
    package_http::PackageHttp,
};

pub type Runner = RunnerCommandHandler<
    CoreRunnerGrpc,
    PackageHttp,
    PostgresProvisioner,
    PodmanEngine,
    DeploymentFiles,
>;

pub fn runner(config: &PluginRunnerConfig) -> Result<Runner> {
    Ok(RunnerCommandHandler::new(
        CoreRunnerGrpc::new(
            &config.core_url,
            &config.issuer,
            config.signing_key.expose(),
            config.subject(),
        )?,
        PackageHttp::new(&config.publishers)?,
        PostgresProvisioner::new(
            config.database_url.expose(),
            config.plugin_database_host.clone(),
            config.data_dir.join("databases"),
        )?,
        PodmanEngine::new(config.podman.clone()),
        DeploymentFiles::new(config.data_dir.join("deployments")),
        config.settings(),
    ))
}
