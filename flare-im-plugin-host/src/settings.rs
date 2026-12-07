//! What the operator provisions for one plugin deployment: the `product` section of every
//! plugin's configuration tree (`flare-im-engineering/designs/server-configuration.md`). Required keys keep
//! their documented variables as default references; the rest are `FLARE_PLUGIN_<ID>__PRODUCT__*`.
use flare_im_server_runtime::config::{Secret, Validate};
use serde::Deserialize;
use std::path::PathBuf;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostSettings {
    /// The signed manifest of the release this deployment runs.
    pub manifest_path: PathBuf,
    #[serde(default = "manifest_signature")]
    pub manifest_signature: Secret,
    pub publisher: Publisher,
    pub deployment_id: String,
    pub grpc_authority: String,
    /// Public keys of every ticket Core signs for this deployment (JSON).
    #[serde(default = "call_public_keys")]
    pub call_public_keys: Secret,
    /// Application states Core delivers.
    #[serde(default = "state_database_url")]
    pub state_database_url: Secret,
    /// Lets the deployment publish on its own (deadlines, console changes). Without it the
    /// deployment only answers calls.
    #[serde(default)]
    pub runtime_credential: Option<RuntimeCredential>,
    /// Core's host resource bridge; without it member operations are rejected.
    #[serde(default)]
    pub bridge_url: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Publisher {
    pub id: String,
    pub key_id: String,
    /// Base64 of the raw 32-byte Ed25519 public key.
    #[serde(default = "publisher_public_key")]
    pub public_key: Secret,
}

/// The runtime credential key Core registered for this deployment only.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeCredential {
    pub key_id: String,
    /// Base64 of the raw 32-byte Ed25519 seed.
    pub signing_key: Secret,
}

impl Validate for HostSettings {}

fn manifest_signature() -> Secret {
    Secret::env_default("FLARE_PLUGIN_MANIFEST_SIGNATURE")
}
fn call_public_keys() -> Secret {
    Secret::env_default("FLARE_PLUGIN_CALL_PUBLIC_KEYS")
}
fn state_database_url() -> Secret {
    Secret::env_default("FLARE_PLUGIN_RUNTIME_DATABASE_URL")
}
fn publisher_public_key() -> Secret {
    Secret::env_default("FLARE_PLUGIN_PUBLISHER_PUBLIC_KEY")
}

#[cfg(test)]
mod tests {
    use super::HostSettings;
    use flare_im_server_runtime::config::{ConfigArgs, ConfigTree, Product, ServiceEntry};

    const PRODUCT: Product = Product {
        name: "demo",
        env_prefix: "FLARE_PLUGIN_DEMO",
        services: &[ServiceEntry {
            key: "demo",
            discovery_name: "flare-plugin-demo",
            default_port: 7999,
        }],
    };

    fn load(vars: &[(&str, &str)]) -> Result<HostSettings, String> {
        let vars = vars.iter().map(|(k, v)| (k.to_string(), v.to_string()));
        ConfigTree::from_sources(&PRODUCT, &ConfigArgs::default(), vars)
            .and_then(|tree| tree.product::<HostSettings>())
            .map_err(|e| format!("{e:?}"))
    }

    const IDENTITY: &[(&str, &str)] = &[
        (
            "FLARE_PLUGIN_DEMO__PRODUCT__MANIFEST_PATH",
            "/etc/flare/manifest.json",
        ),
        ("FLARE_PLUGIN_DEMO__PRODUCT__DEPLOYMENT_ID", "dep-1"),
        (
            "FLARE_PLUGIN_DEMO__PRODUCT__GRPC_AUTHORITY",
            "demo.internal:7999",
        ),
        ("FLARE_PLUGIN_DEMO__PRODUCT__PUBLISHER__ID", "acme"),
        ("FLARE_PLUGIN_DEMO__PRODUCT__PUBLISHER__KEY_ID", "acme-1"),
    ];
    const SECRETS: &[(&str, &str)] = &[
        ("FLARE_PLUGIN_MANIFEST_SIGNATURE", "sig"),
        ("FLARE_PLUGIN_PUBLISHER_PUBLIC_KEY", "pub"),
        ("FLARE_PLUGIN_CALL_PUBLIC_KEYS", "{}"),
        ("FLARE_PLUGIN_RUNTIME_DATABASE_URL", "postgres://state"),
    ];

    #[test]
    fn documented_secrets_are_default_references() {
        let settings = load(&[IDENTITY, SECRETS].concat()).unwrap();
        assert_eq!(settings.deployment_id, "dep-1");
        assert_eq!(settings.publisher.key_id, "acme-1");
        assert_eq!(settings.state_database_url.expose(), "postgres://state");
        assert!(settings.runtime_credential.is_none() && settings.bridge_url.is_none());
    }

    #[test]
    fn missing_secret_and_literal_secret_are_rejected() {
        assert!(load(IDENTITY).is_err());
        let literal = [
            IDENTITY,
            SECRETS,
            &[
                (
                    "FLARE_PLUGIN_DEMO__PRODUCT__RUNTIME_CREDENTIAL__KEY_ID",
                    "k1",
                ),
                (
                    "FLARE_PLUGIN_DEMO__PRODUCT__RUNTIME_CREDENTIAL__SIGNING_KEY",
                    "seed",
                ),
            ],
        ]
        .concat();
        assert!(load(&literal).is_err());
    }
}
