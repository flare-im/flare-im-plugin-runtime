use thiserror::Error;

/// Why a runner step did not finish. The text reaches Core as a deployment's failure, so it never
/// carries a credential or a connection string.
#[derive(Debug, Error)]
pub enum RunnerError {
    /// Core refused or could not be reached; the round is retried.
    #[error("core: {0}")]
    Core(String),
    /// The package could not be fetched, or is not the release Core named.
    #[error("package: {0}")]
    Package(String),
    #[error("database: {0}")]
    Database(String),
    #[error("container: {0}")]
    Container(String),
    #[error("files: {0}")]
    Files(String),
    /// What Core assigned cannot run here.
    #[error("{0}")]
    Unsupported(String),
}

pub type Result<T> = std::result::Result<T, RunnerError>;
