//! What the operator provisions for one plugin deployment: the `product` section of every
//! plugin's configuration tree (`flare-im-engineering/designs/server-configuration.md`). Required keys keep
//! their documented variables as default references; the rest are `FLARE_PLUGIN_<ID>__PRODUCT__*`.
use flare_im_server_runtime::config::{Problems, Secret, Tier, Validate, ValidateContext};
use serde::Deserialize;
use std::{net::SocketAddr, path::PathBuf};
use tonic::transport::{Identity, Server, ServerTlsConfig};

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
    #[serde(default)]
    tls: Option<ListenerTls>,
    #[serde(default)]
    allow_insecure_local: bool,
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

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct ListenerTls {
    certificate_file: PathBuf,
    private_key: Secret,
}

impl Validate for HostSettings {
    fn validate(&self, cx: &ValidateContext<'_>, out: &mut Problems) {
        if self.allow_insecure_local && cx.deployment.tier != Tier::Development {
            out.push(
                "allow_insecure_local",
                "is only allowed in the development tier",
            );
        }
        match &self.tls {
            Some(tls) => {
                if !tls.certificate_file.is_absolute() {
                    out.push("tls.certificate_file", "must be an absolute path");
                }
                if !tls.private_key.reference().starts_with("file:/") {
                    out.push("tls.private_key", "must reference an absolute file");
                }
                if !self.grpc_authority.starts_with("https://") {
                    out.push("grpc_authority", "must use https:// with TLS");
                }
            }
            None if !self.allow_insecure_local => {
                out.push("tls", "plugin TLS identity is required")
            }
            None => {
                let is_loopback = self
                    .grpc_authority
                    .strip_prefix("http://")
                    .and_then(|authority| authority.parse::<SocketAddr>().ok())
                    .is_some_and(|address| address.ip().is_loopback());
                if !is_loopback {
                    out.push(
                        "grpc_authority",
                        "plaintext requires an explicit http:// loopback origin",
                    );
                }
            }
        }
    }
}

/// Listener settings checked by the plugin host before serving a gRPC route.
pub struct PluginGrpcListener {
    server: Server,
    address: SocketAddr,
}

impl PluginGrpcListener {
    pub fn into_parts(self) -> (Server, SocketAddr) {
        (self.server, self.address)
    }
}

impl HostSettings {
    /// Build the authenticated listener before opening sockets or starting background work.
    pub async fn grpc_listener(&self, listen: SocketAddr) -> std::io::Result<PluginGrpcListener> {
        let server = Server::builder();
        let server = match &self.tls {
            Some(tls) => {
                let certificate = tokio::fs::read(&tls.certificate_file).await?;
                let identity = Identity::from_pem(certificate, tls.private_key.expose());
                // Feature unification can enable more than one rustls provider in this process.
                if rustls::crypto::CryptoProvider::get_default().is_none() {
                    #[allow(deprecated, reason = "uses tonic’s configured ring TLS backend")]
                    let _ = rustls::crypto::ring::default_provider().install_default();
                }
                server
                    .tls_config(ServerTlsConfig::new().identity(identity))
                    .map_err(|_| {
                        std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "invalid plugin TLS identity",
                        )
                    })
            }
            None if self.allow_insecure_local && listen.ip().is_loopback() => Ok(server),
            None => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "plugin TLS identity is required",
            )),
        }?;
        Ok(PluginGrpcListener {
            server,
            address: listen,
        })
    }
}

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
            "http://127.0.0.1:7999",
        ),
        ("FLARE_PLUGIN_DEMO__PRODUCT__ALLOW_INSECURE_LOCAL", "true"),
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

    #[tokio::test]
    async fn plaintext_requires_explicit_development_loopback() {
        let config = [IDENTITY, SECRETS].concat();
        let settings = load(&config).unwrap();
        assert!(
            settings
                .grpc_listener("127.0.0.1:7999".parse().unwrap())
                .await
                .is_ok()
        );
        assert!(
            settings
                .grpc_listener("0.0.0.0:7999".parse().unwrap())
                .await
                .is_err()
        );
        let mut no_identity = config.clone();
        no_identity.retain(|(key, _)| !key.ends_with("__ALLOW_INSECURE_LOCAL"));
        assert!(
            load(&no_identity)
                .unwrap_err()
                .contains("plugin TLS identity is required")
        );
        let production = [
            ("FLARE_PLUGIN_DEMO__DEPLOYMENT__TIER", "production"),
            ("FLARE_PLUGIN_DEMO__REGISTRY__MODE", "consul"),
            (
                "FLARE_PLUGIN_DEMO__REGISTRY__ENDPOINTS",
                "[\"http://127.0.0.1:8500\"]",
            ),
        ];
        assert!(
            load(&[config.as_slice(), &production].concat())
                .unwrap_err()
                .contains("only allowed in the development tier")
        );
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
