//! A random credential kept in an owner-only file, so every version of a plugin gets the same one.
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use tokio::io::AsyncWriteExt;

use crate::error::{Result, RunnerError};

/// The secret named `name` under `dir`, and whether it was just made (and must be set where it
/// is checked).
pub async fn kept_secret(dir: &Path, name: &str) -> Result<(String, bool)> {
    let path = dir.join(name);
    match tokio::fs::read_to_string(&path).await {
        Ok(secret) if !secret.trim().is_empty() => return Ok((secret.trim().to_owned(), false)),
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(RunnerError::Files("secret file unreadable".into())),
    }
    let mut raw = [0u8; 24];
    getrandom::fill(&mut raw).map_err(|_| RunnerError::Files("no randomness".into()))?;
    let secret: String = raw.iter().map(|b| format!("{b:02x}")).collect();
    let failed = |_| RunnerError::Files("secret file".into());
    tokio::fs::create_dir_all(dir).await.map_err(failed)?;
    tokio::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
        .await
        .map_err(failed)?;
    let mut file = tokio::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&path)
        .await
        .map_err(failed)?;
    file.write_all(secret.as_bytes()).await.map_err(failed)?;
    file.sync_all().await.map_err(failed)?;
    Ok((secret, true))
}
