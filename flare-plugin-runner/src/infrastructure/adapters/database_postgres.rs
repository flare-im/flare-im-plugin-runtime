//! Gives each plugin its own database and two logins, with a provisioner login that may create
//! roles and databases but is no superuser. Passwords stay in owner-only files under the runner's
//! data directory, so every version of a plugin reuses its data.
use std::path::PathBuf;
use std::time::Duration;

use sqlx::postgres::PgPoolOptions;
use sqlx::{PgConnection, PgPool};

use super::kept_secret::kept_secret;
use crate::domain::PluginNames;
use crate::domain::ports::{DatabaseProvisioner, PluginDatabase};
use crate::error::{Result, RunnerError};

pub struct PostgresProvisioner {
    admin: PgPool,
    /// `host:port` as plugin containers reach PostgreSQL.
    plugin_host: String,
    passwords: PathBuf,
}

fn failed(what: &str) -> impl Fn(sqlx::Error) -> RunnerError + '_ {
    move |error| {
        tracing::warn!(%error, what, "provisioning statement failed");
        RunnerError::Database(format!("{what} failed"))
    }
}

impl PostgresProvisioner {
    pub fn new(admin_url: &str, plugin_host: String, passwords: PathBuf) -> Result<Self> {
        let admin = PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(Duration::from_secs(10))
            .connect_lazy(admin_url)
            .map_err(|_| RunnerError::Database("invalid provisioner address".into()))?;
        Ok(Self {
            admin,
            plugin_host,
            passwords,
        })
    }

    /// Creates the login, or sets the password of one whose file was lost. Role names come from
    /// [`PluginNames`] and passwords are hex, so both are safe inside the statement.
    async fn login(&self, connection: &mut PgConnection, role: &str) -> Result<String> {
        let (password, fresh) = kept_secret(&self.passwords, role).await?;
        let exists: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_roles WHERE rolname=$1)")
                .bind(role)
                .fetch_one(&mut *connection)
                .await
                .map_err(failed("role lookup"))?;
        let statement = if !exists {
            format!(
                "CREATE ROLE \"{role}\" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '{password}'"
            )
        } else if fresh {
            format!("ALTER ROLE \"{role}\" PASSWORD '{password}'")
        } else {
            return Ok(password);
        };
        sqlx::raw_sql(sqlx::AssertSqlSafe(statement))
            .execute(&mut *connection)
            .await
            .map_err(failed("login"))?;
        Ok(password)
    }

    fn url(&self, role: &str, password: &str, database: &str) -> String {
        format!(
            "postgres://{role}:{password}@{}/{database}",
            self.plugin_host
        )
    }
}

impl DatabaseProvisioner for PostgresProvisioner {
    async fn ensure(&self, names: &PluginNames) -> Result<PluginDatabase> {
        let mut connection = self
            .admin
            .acquire()
            .await
            .map_err(failed("provisioner connection"))?;
        // A statement that fails between SET ROLE and RESET ROLE must not leave a pooled session
        // acting as the plugin's owner.
        connection.close_on_drop();
        let owner_password = self.login(&mut connection, &names.owner_role).await?;
        let runtime_password = self.login(&mut connection, &names.runtime_role).await?;
        let (database, owner, runtime) = (&names.database, &names.owner_role, &names.runtime_role);
        // A provisioner may create a database for a role only when it may act as that role.
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "GRANT \"{owner}\" TO CURRENT_USER WITH SET TRUE, INHERIT FALSE"
        )))
        .execute(&mut *connection)
        .await
        .map_err(failed("owner membership"))?;
        let exists: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_database WHERE datname=$1)")
                .bind(database)
                .fetch_one(&mut *connection)
                .await
                .map_err(failed("database lookup"))?;
        if !exists {
            sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
                "CREATE DATABASE \"{database}\" OWNER \"{owner}\" ENCODING 'UTF8' TEMPLATE template0"
            )))
            .execute(&mut *connection)
            .await
            .map_err(failed("database"))?;
        }
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "SET ROLE \"{owner}\"; \
             REVOKE CONNECT, TEMPORARY ON DATABASE \"{database}\" FROM PUBLIC; \
             GRANT CONNECT ON DATABASE \"{database}\" TO \"{owner}\", \"{runtime}\"; \
             RESET ROLE"
        )))
        .execute(&mut *connection)
        .await
        .map_err(failed("database access"))?;
        Ok(PluginDatabase {
            runtime_url: self.url(runtime, &runtime_password, database),
            owner_url: self.url(owner, &owner_password, database),
        })
    }
}
