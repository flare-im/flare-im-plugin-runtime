//! Assembly: Core client, package source, provisioner, engine and store into one handler.
use crate::application::handlers::command::RunnerCommandHandler;
use crate::bootstrap::config::PluginRunnerConfig;
use crate::error::{Result, RunnerError};
use crate::infrastructure::adapters::{
    container_podman::PodmanEngine,
    core_grpc::CoreRunnerGrpc,
    database_postgres::PostgresProvisioner,
    deployment_files::DeploymentFiles,
    object_storage_rustfs::{RustfsAdmin, RustfsStorage},
    package_http::PackageHttp,
    tls_issuer::PoolTlsIssuer,
};
use std::sync::Arc;

pub type Runner = RunnerCommandHandler<
    CoreRunnerGrpc,
    PackageHttp,
    PostgresProvisioner,
    RustfsStorage,
    PodmanEngine,
    DeploymentFiles,
>;

pub async fn runner(config: &PluginRunnerConfig) -> Result<Runner> {
    let ca_certificate = tokio::fs::read_to_string(&config.tls_ca_certificate_file)
        .await
        .map_err(|_| RunnerError::Files("could not read plugin TLS CA certificate".into()))?;
    let tls_issuer = PoolTlsIssuer::new(&ca_certificate, config.tls_ca_private_key.expose())?;
    let settings = config.settings(ca_certificate.clone());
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
        RustfsStorage::new(
            config.object_storage.as_ref().map(|store| RustfsAdmin {
                endpoint: store.endpoint.clone(),
                region: store.region.clone(),
                access_key: store.access_key.clone(),
                secret_key: store.secret_key.expose().to_owned(),
            }),
            config.data_dir.join("objects"),
        )?,
        PodmanEngine::new(
            config.podman.clone(),
            ca_certificate,
            config.advertise_host.clone(),
            config.bind_host,
        ),
        DeploymentFiles::new(
            config.data_dir.join("deployments"),
            config.data_dir.join("volumes"),
            config.profiles_dir.clone(),
        ),
        settings,
        Arc::new(tls_issuer),
    ))
}
