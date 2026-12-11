//! What the operator provisions for one plugin deployment: the `product` section of every
//! plugin's configuration tree (`flare-im-engineering/designs/server-configuration.md`). Required keys keep
//! their documented variables as default references; the rest are `FLARE_PLUGIN_<ID>__PRODUCT__*`.
use flare_im_server_runtime::config::{Problems, Secret, Tier, Validate, ValidateContext};
use serde::Deserialize;
use std::{
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    time::Duration,
};
use tonic::transport::{
    Certificate, Channel, ClientTlsConfig, Endpoint, Identity, Server, ServerTlsConfig, Uri,
};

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
    ca_certificate_file: PathBuf,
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
                if !tls.ca_certificate_file.is_absolute() {
                    out.push("tls.ca_certificate_file", "must be an absolute path");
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
    /// Build a lazy gRPC channel to a same-pool workload using the pool trust root.
    pub async fn peer_channel(
        &self,
        origin: &str,
        connect_timeout: Duration,
    ) -> Result<Channel, PeerChannelError> {
        let uri: Uri = origin
            .parse()
            .map_err(|_| PeerChannelError::InvalidOrigin)?;
        let authority = uri.authority().ok_or(PeerChannelError::InvalidOrigin)?;
        let host = authority.host();
        if host.is_empty()
            || authority.as_str().contains('@')
            || (authority.as_str() != host && authority.port_u16().is_none())
            || !matches!(uri.path(), "" | "/")
            || uri.query().is_some()
            || origin.contains('#')
        {
            return Err(PeerChannelError::InvalidOrigin);
        }
        let loopback = host
            .trim_matches(['[', ']'])
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
        let endpoint = Endpoint::from(uri)
            .connect_timeout(connect_timeout)
            .tcp_nodelay(true);
        let endpoint = match endpoint.uri().scheme_str() {
            Some("https") => {
                let tls = self.tls.as_ref().ok_or(PeerChannelError::MissingCa)?;
                let ca = tokio::fs::read(&tls.ca_certificate_file)
                    .await
                    .map_err(PeerChannelError::ReadCa)?;
                install_tls_provider();
                endpoint
                    .tls_config(ClientTlsConfig::new().ca_certificate(Certificate::from_pem(ca)))
                    .map_err(PeerChannelError::Tls)?
            }
            Some("http") if self.allow_insecure_local && loopback => endpoint,
            Some("http") => return Err(PeerChannelError::PlaintextDenied),
            _ => return Err(PeerChannelError::UnsupportedScheme),
        };
        Ok(endpoint.connect_lazy())
    }

    /// Build the authenticated listener before opening sockets or starting background work.
    pub async fn grpc_listener(&self, listen: SocketAddr) -> std::io::Result<PluginGrpcListener> {
        let server = Server::builder();
        let server = match &self.tls {
            Some(tls) => {
                let certificate = tokio::fs::read(&tls.certificate_file).await?;
                let identity = Identity::from_pem(certificate, tls.private_key.expose());
                install_tls_provider();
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

#[derive(Debug, thiserror::Error)]
pub enum PeerChannelError {
    #[error("peer address must be an origin")]
    InvalidOrigin,
    #[error("peer origin must use https")]
    UnsupportedScheme,
    #[error("plaintext peer connections require an explicitly enabled development loopback origin")]
    PlaintextDenied,
    #[error("pool TLS CA certificate is required for https peers")]
    MissingCa,
    #[error("could not read the pool TLS CA certificate")]
    ReadCa(#[source] std::io::Error),
    #[error("invalid peer TLS configuration")]
    Tls(#[source] tonic::transport::Error),
}

fn install_tls_provider() {
    // Feature unification can enable more than one rustls provider in this process.
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        #[allow(deprecated, reason = "uses tonic’s configured ring TLS backend")]
        let _ = rustls::crypto::ring::default_provider().install_default();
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
    use super::*;
    use flare_im_core_protocol_grpc::capability::{
        GenericRequest, GenericResponse,
        extension_plugin_service_client::ExtensionPluginServiceClient,
        extension_plugin_service_server::{ExtensionPluginService, ExtensionPluginServiceServer},
    };
    use flare_im_server_runtime::config::{ConfigArgs, ConfigTree, Product, ServiceEntry};
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::TcpListener;
    use tokio_stream::wrappers::TcpListenerStream;
    use tonic::{Request, Response, Status};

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
    const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

    struct Probe(Arc<AtomicUsize>);

    #[tonic::async_trait]
    impl ExtensionPluginService for Probe {
        async fn call(
            &self,
            _: Request<GenericRequest>,
        ) -> Result<Response<GenericResponse>, Status> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Ok(Response::new(GenericResponse {
                ok: true,
                ..Default::default()
            }))
        }
    }

    #[tokio::test]
    async fn peer_https_checks_the_pool_ca_and_origin_name() {
        let dir = tempfile::tempdir().unwrap();
        let ca_path = dir.path().join("pool_ca.pem");
        let key_path = dir.path().join("listener_key.pem");
        let certificate_path = dir.path().join("listener_certificate.pem");
        let key_ref = format!("file:{}", key_path.display());
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_key = KeyPair::generate().unwrap();
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let wrong_ca = ca_params
            .self_signed(&KeyPair::generate().unwrap())
            .unwrap();
        let issuer = Issuer::new(ca_params, ca_key);
        for (name, succeeds) in [("127.0.0.1", true), ("other.example", false)] {
            let key = KeyPair::generate().unwrap();
            let certificate = CertificateParams::new(vec![name.into()])
                .unwrap()
                .signed_by(&key, &issuer)
                .unwrap();
            std::fs::write(&ca_path, ca.pem()).unwrap();
            std::fs::write(&key_path, key.serialize_pem()).unwrap();
            std::fs::write(&certificate_path, certificate.pem()).unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let origin = format!("https://{address}");
            let mut vars = [IDENTITY, SECRETS].concat();
            vars.retain(|(key, _)| {
                !key.ends_with("__GRPC_AUTHORITY") && !key.ends_with("__ALLOW_INSECURE_LOCAL")
            });
            vars.extend([
                (
                    "FLARE_PLUGIN_DEMO__PRODUCT__GRPC_AUTHORITY",
                    origin.as_str(),
                ),
                (
                    "FLARE_PLUGIN_DEMO__PRODUCT__TLS__CERTIFICATE_FILE",
                    certificate_path.to_str().unwrap(),
                ),
                (
                    "FLARE_PLUGIN_DEMO__PRODUCT__TLS__PRIVATE_KEY",
                    key_ref.as_str(),
                ),
            ]);
            assert!(load(&vars).unwrap_err().contains("ca_certificate_file"));
            vars.push((
                "FLARE_PLUGIN_DEMO__PRODUCT__TLS__CA_CERTIFICATE_FILE",
                "relative.pem",
            ));
            assert!(
                load(&vars)
                    .unwrap_err()
                    .contains("must be an absolute path")
            );
            vars.last_mut().unwrap().1 = ca_path.to_str().unwrap();
            let host = load(&vars).unwrap();
            let (mut server, _) = host.grpc_listener(address).await.unwrap().into_parts();
            let calls = Arc::new(AtomicUsize::new(0));
            let task = tokio::spawn(
                server
                    .add_service(ExtensionPluginServiceServer::new(Probe(calls.clone())))
                    .serve_with_incoming(TcpListenerStream::new(listener)),
            );
            let call = async || {
                let channel = host.peer_channel(&origin, CONNECT_TIMEOUT).await.unwrap();
                tokio::time::timeout(
                    CONNECT_TIMEOUT,
                    ExtensionPluginServiceClient::new(channel).call(GenericRequest::default()),
                )
                .await
                .unwrap()
            };
            assert_eq!(
                call().await.is_ok_and(|reply| reply.into_inner().ok),
                succeeds
            );
            if succeeds {
                std::fs::write(&ca_path, wrong_ca.pem()).unwrap();
                assert!(call().await.is_err());
            }
            assert_eq!(calls.load(Ordering::Relaxed), usize::from(succeeds));
            task.abort();
        }
    }

    #[tokio::test]
    async fn peer_plaintext_requires_an_explicit_loopback_origin() {
        let mut host = load(&[IDENTITY, SECRETS].concat()).unwrap();
        for origin in ["http://127.0.0.1:7900", "http://[::1]:7900"] {
            assert!(host.peer_channel(origin, CONNECT_TIMEOUT).await.is_ok());
        }
        for origin in [
            "http://example.com:7900",
            "http://192.0.2.1:7900",
            "http://localhost:7900",
        ] {
            assert!(matches!(
                host.peer_channel(origin, CONNECT_TIMEOUT).await,
                Err(PeerChannelError::PlaintextDenied)
            ));
        }
        for origin in [
            "https://example.com/path",
            "https://user@example.com",
            "https://example.com?query",
            "https://example.com#fragment",
            "https://example.com:65536",
            "http://127.0.0.1:invalid",
        ] {
            assert!(matches!(
                host.peer_channel(origin, CONNECT_TIMEOUT).await,
                Err(PeerChannelError::InvalidOrigin)
            ));
        }
        assert!(matches!(
            host.peer_channel("ftp://example.com", CONNECT_TIMEOUT)
                .await,
            Err(PeerChannelError::UnsupportedScheme)
        ));
        assert!(matches!(
            host.peer_channel("https://example.com", CONNECT_TIMEOUT)
                .await,
            Err(PeerChannelError::MissingCa)
        ));
        host.allow_insecure_local = false;
        assert!(matches!(
            host.peer_channel("http://127.0.0.1:7900", CONNECT_TIMEOUT)
                .await,
            Err(PeerChannelError::PlaintextDenied)
        ));
    }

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
