use crate::state_store::RUNTIME_SQL;
use sqlx::{
    AssertSqlSafe, PgPool,
    postgres::{PgConnectOptions, PgPoolOptions},
};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// The variable `flare-plugin test --pg` sets: a PostgreSQL account that may create databases and
/// roles, such as a CI service container or the private cluster the command starts.
pub const ADMIN_URL: &str = "FLARE_PLUGIN_TEST_ADMIN_URL";

/// One disposable database per test, so tests run in parallel. The plugin kit's `TestDatabase`
/// adds migrated schemas and runtime roles on top. Call `drop` at the end of the test; a test that
/// fails leaves its database to the cluster.
pub struct ScratchDatabase {
    admin: PgPool,
    name: String,
    roles: Vec<String>,
    /// This database, as the admin account.
    pub options: PgConnectOptions,
}

impl ScratchDatabase {
    /// Panics without [`ADMIN_URL`]: a PostgreSQL test run on purpose must not pass by doing nothing.
    pub async fn create() -> Result<Self, sqlx::Error> {
        let url = std::env::var(ADMIN_URL).unwrap_or_else(|_| {
            panic!("{ADMIN_URL} is not set: run with `flare-plugin test --pg`")
        });
        let options: PgConnectOptions = url.parse()?;
        let admin = PgPoolOptions::new()
            .max_connections(2)
            .connect_with(options.clone())
            .await?;
        let name = format!("flare_plugin_test_{}", nonce());
        sqlx::query(AssertSqlSafe(format!("CREATE DATABASE {name}")))
            .execute(&admin)
            .await?;
        let scratch = Self {
            options: options.database(&name),
            admin,
            name,
            roles: Vec::new(),
        };
        let marked = sqlx::query(AssertSqlSafe(format!(
            "COMMENT ON DATABASE {} IS 'flare-plugin-owned/v1'",
            scratch.name
        )))
        .execute(&scratch.admin)
        .await;
        match marked {
            Ok(_) => Ok(scratch),
            Err(error) => {
                scratch.drop().await?;
                Err(error)
            }
        }
    }

    /// A login role, as `(name, password)`, dropped with the database.
    pub async fn create_role(&mut self) -> Result<(String, String), sqlx::Error> {
        let role = format!("{}_r{}", self.name, self.roles.len());
        let password = nonce();
        sqlx::query(AssertSqlSafe(format!(
            "CREATE ROLE {role} LOGIN PASSWORD '{password}'"
        )))
        .execute(&self.admin)
        .await?;
        self.roles.push(role.clone());
        Ok((role, password))
    }

    /// `schema` holding the shared application state ([`RUNTIME_SQL`]), and the admin account's
    /// pool on it.
    pub async fn runtime_state(&self, schema: &str) -> Result<PgPool, sqlx::Error> {
        let pool = PgPoolOptions::new()
            .max_connections(16)
            .connect_with(self.options.clone().options([("search_path", schema)]))
            .await?;
        sqlx::query(AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
            .execute(&pool)
            .await?;
        sqlx::raw_sql(RUNTIME_SQL).execute(&pool).await?;
        Ok(pool)
    }

    pub async fn drop(self) -> Result<(), sqlx::Error> {
        sqlx::query(AssertSqlSafe(format!(
            "DROP DATABASE {} WITH (FORCE)",
            self.name
        )))
        .execute(&self.admin)
        .await?;
        for role in &self.roles {
            sqlx::query(AssertSqlSafe(format!("DROP ROLE IF EXISTS {role}")))
                .execute(&self.admin)
                .await?;
        }
        self.admin.close().await;
        Ok(())
    }
}

/// Unique across the test processes sharing a cluster: process, clock and a counter.
fn nonce() -> String {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    format!(
        "{}_{nanos}_{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    )
}
