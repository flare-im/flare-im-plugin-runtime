//! A deployment's files under the runner's data directory, `<root>/<id>/` with `release/`,
//! `serve/`, `migrate/` and `placement.json`; directories owner-only, files written whole. Beside
//! them: each plugin's kept volume, and the operator's plugin profiles.
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use tokio::io::AsyncWriteExt;

use crate::domain::ports::{DeploymentPaths, DeploymentStore, Files, LoadedProfile, Release};
use crate::domain::profile::PluginProfile;
use crate::domain::{Placement, PluginNames};
use crate::error::{Result, RunnerError};

const PLACEMENT: &str = "placement.json";

pub struct DeploymentFiles {
    root: PathBuf,
    /// `<volumes>/<key>/`, one per plugin, kept across versions.
    volumes: PathBuf,
    /// `<profiles>/<key>/profile.toml` and `secrets/`, written by the operator.
    profiles: Option<PathBuf>,
}

fn files_error(what: &str, path: &Path, error: std::io::Error) -> RunnerError {
    RunnerError::Files(format!("{what} {}: {error}", path.display()))
}

async fn make_dir(path: &Path) -> Result<()> {
    tokio::fs::create_dir_all(path)
        .await
        .map_err(|error| files_error("create", path, error))?;
    tokio::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
        .await
        .map_err(|error| files_error("protect", path, error))
}

async fn remove_dir(path: &Path) -> Result<()> {
    match tokio::fs::remove_dir_all(path).await {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            Err(files_error("remove", path, error))
        }
        _ => Ok(()),
    }
}

/// Writes beside the target and renames, so a reader sees the old file or the new one.
async fn write_file(dir: &Path, name: &str, bytes: &[u8], mode: u32) -> Result<()> {
    let target = dir.join(name);
    let staged = dir.join(format!(".{name}.new"));
    let mut file = tokio::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(mode)
        .open(&staged)
        .await
        .map_err(|error| files_error("write", &staged, error))?;
    file.write_all(bytes)
        .await
        .map_err(|error| files_error("write", &staged, error))?;
    file.sync_all()
        .await
        .map_err(|error| files_error("sync", &staged, error))?;
    tokio::fs::rename(&staged, &target)
        .await
        .map_err(|error| files_error("place", &target, error))
}

impl DeploymentFiles {
    pub fn new(root: PathBuf, volumes: PathBuf, profiles: Option<PathBuf>) -> Self {
        Self {
            root,
            volumes,
            profiles,
        }
    }

    fn dir(&self, deployment_id: &str) -> PathBuf {
        self.root.join(deployment_id)
    }

    /// Replaces the directory with exactly these files.
    async fn replace(&self, dir: &Path, files: &[(&str, &[u8], u32)]) -> Result<()> {
        remove_dir(dir).await?;
        make_dir(dir).await?;
        for (name, bytes, mode) in files {
            write_file(dir, name, bytes, *mode).await?;
        }
        Ok(())
    }
}

impl DeploymentStore for DeploymentFiles {
    fn paths(&self, deployment_id: &str) -> DeploymentPaths {
        let dir = self.dir(deployment_id);
        DeploymentPaths {
            release: dir.join("release"),
            serve: dir.join("serve"),
            migrate: dir.join("migrate"),
        }
    }

    async fn placements(&self) -> Result<Vec<Placement>> {
        let mut entries = match tokio::fs::read_dir(&self.root).await {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(files_error("list", &self.root, error)),
        };
        let mut placements = Vec::new();
        while let Some(entry) = entries
            .next_entry()
            .await
            .map_err(|error| files_error("list", &self.root, error))?
        {
            let path = entry.path().join(PLACEMENT);
            let bytes = match tokio::fs::read(&path).await {
                Ok(bytes) => bytes,
                // Not a deployment, or one whose start never got as far as placing it.
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) if error.kind() == std::io::ErrorKind::NotADirectory => continue,
                Err(error) => return Err(files_error("read", &path, error)),
            };
            placements.push(serde_json::from_slice(&bytes).map_err(|error| {
                RunnerError::Files(format!("unreadable {}: {error}", path.display()))
            })?);
        }
        placements.sort_by(|a: &Placement, b| a.deployment_id.cmp(&b.deployment_id));
        Ok(placements)
    }

    async fn write_release(&self, deployment_id: &str, release: &Release) -> Result<()> {
        make_dir(&self.dir(deployment_id)).await?;
        self.replace(
            &self.paths(deployment_id).release,
            &[
                ("plugin", &release.program, 0o500),
                ("manifest.json", &release.manifest_json, 0o400),
            ],
        )
        .await
    }

    async fn write(&self, dir: PathBuf, files: Files) -> Result<()> {
        let files: Vec<(&str, &[u8], u32)> = files
            .iter()
            .map(|(name, bytes)| (*name, bytes.as_slice(), 0o400))
            .collect();
        self.replace(&dir, &files).await
    }

    async fn forget_migration(&self, deployment_id: &str) -> Result<()> {
        remove_dir(&self.paths(deployment_id).migrate).await
    }

    async fn save(&self, placement: &Placement) -> Result<()> {
        let dir = self.dir(&placement.deployment_id);
        make_dir(&dir).await?;
        let bytes = serde_json::to_vec_pretty(placement).expect("a placement renders");
        write_file(&dir, PLACEMENT, &bytes, 0o600).await
    }

    async fn remove(&self, deployment_id: &str) -> Result<()> {
        remove_dir(&self.dir(deployment_id)).await
    }

    async fn profile(&self, names: &PluginNames) -> Result<LoadedProfile> {
        let Some(profiles) = &self.profiles else {
            return Ok(LoadedProfile::default());
        };
        let dir = profiles.join(&names.key);
        let path = dir.join("profile.toml");
        let profile = match tokio::fs::read_to_string(&path).await {
            Ok(text) => PluginProfile::parse(&text)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => PluginProfile::default(),
            Err(error) => return Err(files_error("read", &path, error)),
        };
        let secrets = dir.join("secrets");
        let secrets = tokio::fs::metadata(&secrets)
            .await
            .is_ok_and(|meta| meta.is_dir())
            .then_some(secrets);
        Ok(LoadedProfile { profile, secrets })
    }

    async fn volume(&self, names: &PluginNames) -> Result<PathBuf> {
        let dir = self.volumes.join(&names.key);
        make_dir(&dir).await?;
        Ok(dir)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch() -> PathBuf {
        let mut raw = [0u8; 8];
        getrandom::fill(&mut raw).unwrap();
        let name: String = raw.iter().map(|b| format!("{b:02x}")).collect();
        std::env::temp_dir().join(format!("flare-runner-{name}"))
    }

    #[tokio::test]
    async fn placements_survive_on_disk_and_files_stay_owner_only() {
        let root = scratch();
        let store = DeploymentFiles::new(root.join("deployments"), root.join("volumes"), None);
        assert!(store.placements().await.unwrap().is_empty());
        let placement = Placement {
            deployment_id: "poll-1".into(),
            plugin_id: "plugin.poll".into(),
            plugin_version: "1.0.0".into(),
            port: 17900,
            runtime_public_key: "pub".into(),
            tls_renew_after_unix: i64::MAX,
            tls_host: None,
        };
        let paths = store.paths("poll-1");
        store
            .write(
                paths.migrate.clone(),
                vec![("migrator_url", b"secret".to_vec())],
            )
            .await
            .unwrap();
        store
            .write(paths.serve.clone(), vec![("config.toml", b"a".to_vec())])
            .await
            .unwrap();
        store
            .write(paths.serve.clone(), vec![("database_url", b"b".to_vec())])
            .await
            .unwrap();
        store.save(&placement).await.unwrap();
        store.forget_migration("poll-1").await.unwrap();

        assert_eq!(store.placements().await.unwrap(), [placement]);
        assert!(!paths.migrate.exists());
        assert!(
            !paths.serve.join("config.toml").exists(),
            "a write replaces the directory"
        );
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&paths.serve), 0o700);
        assert_eq!(mode(&paths.serve.join("database_url")), 0o400);

        store.remove("poll-1").await.unwrap();
        store.remove("poll-1").await.unwrap();
        assert!(store.placements().await.unwrap().is_empty());
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test]
    async fn profiles_are_read_per_plugin_and_volumes_stay_owner_only() {
        let root = scratch();
        let names = PluginNames::of("plugin.realname").unwrap();
        let store = DeploymentFiles::new(
            root.join("deployments"),
            root.join("volumes"),
            Some(root.join("profiles")),
        );
        let none = store.profile(&names).await.unwrap();
        assert_eq!(none.profile, PluginProfile::default());
        assert!(none.secrets.is_none());

        std::fs::create_dir_all(root.join("profiles/realname/secrets")).unwrap();
        std::fs::write(
            root.join("profiles/realname/profile.toml"),
            "object_storage = true\nvolume = \"/var/lib/flare-realname\"\n",
        )
        .unwrap();
        let loaded = store.profile(&names).await.unwrap();
        assert!(loaded.profile.object_storage);
        assert_eq!(loaded.secrets, Some(root.join("profiles/realname/secrets")));

        let volume = store.volume(&names).await.unwrap();
        assert_eq!(volume, root.join("volumes/realname"));
        let mode = std::fs::metadata(&volume).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
        std::fs::remove_dir_all(root).ok();
    }
}
