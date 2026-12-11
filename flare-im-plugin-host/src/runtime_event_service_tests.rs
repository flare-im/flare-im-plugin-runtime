use super::*;
use crate::protocol::{
    PluginManifest,
    authorization::AppPluginGrant,
    resource::{HostCapability, ResourceWriteRequest},
    runtime::{PluginRuntimeSnapshot, ProjectedLifecycle, ProjectedPlugin, ResolvedPlugin},
    service::*,
};
use crate::service::{
    DEPENDENCY_UNRESOLVED, PluginServiceRouter, ServiceChannelPort, ServiceDirectory,
};
use std::sync::{
    Mutex,
    atomic::{AtomicUsize, Ordering},
};
use tokio::{sync::oneshot, task::JoinHandle};
use tonic::transport::{
    Certificate, Channel, ClientTlsConfig, Endpoint, Identity, ServerTlsConfig,
};

const DIRECT: &str = "plugin.example.records";
const CATALOG: &str = "plugin.example.catalog";
const ARCHIVE: &str = "plugin.example.archive";

struct Directory(Mutex<PluginRuntimeSnapshot>);

#[tonic::async_trait]
impl ServiceDirectory for Directory {
    async fn snapshot(&self, _: &str) -> Result<Arc<PluginRuntimeSnapshot>, Status> {
        Ok(Arc::new(self.0.lock().unwrap().clone()))
    }

    async fn check_policy(&self, _: &str, _: &str) -> Result<(), Status> {
        Ok(())
    }

    async fn reserve_service(
        &self,
        claims: &PluginServiceClaims,
        origin: &str,
    ) -> Result<(), Status> {
        match claims.mode {
            ServiceMode::User => {
                assert_eq!(origin, "message-1");
                assert_eq!(claims.actor_id.as_deref(), Some("member"));
                assert_eq!(claims.conversation_id.as_deref(), Some("group"));
            }
            ServiceMode::Recovery => {
                assert_eq!(origin, claims.request_id);
                assert!(claims.actor_id.is_none() && claims.conversation_id.is_none());
            }
        }
        Ok(())
    }
}

struct Target(PluginCallVerifier, Arc<AtomicUsize>);

#[tonic::async_trait]
impl
    flare_im_core_protocol_grpc::capability::extension_plugin_service_server::ExtensionPluginService
    for Target
{
    async fn call(
        &self,
        request: Request<GenericRequest>,
    ) -> Result<Response<flare_im_core_protocol_grpc::capability::GenericResponse>, Status> {
        self.1.fetch_add(1, Ordering::Relaxed);
        let token = request
            .metadata()
            .get(SERVICE_HEADER)
            .unwrap()
            .to_str()
            .unwrap();
        let claims = self.0.verify_service(token, now_ms()).unwrap();
        if claims.mode == ServiceMode::User {
            assert_eq!(claims.actor_id.as_deref(), Some("member"));
            assert_eq!(claims.conversation_id.as_deref(), Some("group"));
        }
        let request = request.get_ref();
        assert_eq!(claims.operation, request.operation);
        let input: Value =
            serde_json::from_slice(&request.payload.as_ref().unwrap().value).unwrap();
        claims.matches_input(&input).unwrap();
        Ok(Response::new(
            flare_im_core_protocol_grpc::capability::GenericResponse {
                ok: true,
                request_id: request.request_id.clone(),
                payload: Some(prost_types::Any {
                    type_url: String::new(),
                    value: serde_json::to_vec(&json!({
                        "pluginId": claims.target.plugin_id, "operation": request.operation
                    }))
                    .unwrap(),
                }),
                ..Default::default()
            },
        ))
    }
}

fn provider_manifest(id: &str) -> PluginManifest {
    let operation = |id: &str| {
        json!({
            "id":id,"inputSchema":{"type":"object"},"outputSchema":{"type":"object"},
            "permissionIds":["use"],"idempotent":true,"timeoutMs":1000
        })
    };
    let user = format!("{id}.prepare");
    let recovery = format!("{id}.finish");
    PluginManifest::from_json(&serde_json::to_vec(&json!({
        "manifestVersion":1,"pluginId":id,"version":"1.0.0","apiVersion":"1.0","displayName":"Provider",
        "publisher":{"publisherId":"test","displayName":"Test"},
        "runtime":{"kind":"grpc","service":"test.Plugin","protocol":"flare.capability.v1"},
        "capabilities":[{"id":id,"operations":[operation("prepare"),operation("finish")]}],
        "permissions":[{"id":"use","description":"Use provider","dataScopes":[],"riskLevel":"low"}],
        "serviceOperations":[{"operation":user,"mode":"user"},{"operation":recovery,"mode":"recovery"}],
        "features":[{"id":"prepare","label":{"en-US":"Prepare"},"gates":{"serviceOperations":[user]}}],
        "artifact":{"digest":format!("sha256:{}","a".repeat(64))}
    })).unwrap()).unwrap()
}

fn projected(
    manifest: PluginManifest,
    deployment: PluginDeployment,
    grant_id: &str,
    now: i64,
    enabled: bool,
    export_until_ms: Option<i64>,
) -> ResolvedPlugin {
    let lifecycle = if let Some(until) = export_until_ms {
        assert!(until > now);
        ProjectedLifecycle::Uninstalled
    } else {
        ProjectedLifecycle::Installed
    };
    let projection = ProjectedPlugin {
        grant: AppPluginGrant {
            grant_id: grant_id.into(),
            revision: 1,
            app_id: "app".into(),
            plugin_id: manifest.plugin_id.clone(),
            plugin_version: manifest.version.clone(),
            manifest_digest: deployment.manifest_digest.clone(),
            approved_operations: manifest.operation_ids(),
            approved_permissions: manifest.permissions.iter().map(|p| p.id.clone()).collect(),
            approved_data_scopes: manifest
                .permissions
                .iter()
                .flat_map(|p| p.data_scopes.clone())
                .collect(),
            enabled: enabled && lifecycle == ProjectedLifecycle::Installed,
            revoked: false,
            suspended: false,
            valid_from_ms: now,
            valid_until_ms: now + 60000,
        },
        lifecycle,
        export_until_ms,
        features: manifest
            .features
            .iter()
            .map(|feature| (feature.id.clone(), true))
            .collect(),
        web_bundles: Vec::new(),
    };
    // Core retains both disabled installations and live export projections for direct recovery.
    ResolvedPlugin::new(
        projection.grant,
        Arc::new(manifest),
        deployment,
        configuration_digest(&json!({})).unwrap(),
        Default::default(),
        projection.features,
    )
    .unwrap()
}

struct TestChannelGrpcAdapter {
    authority: String,
    channel: Channel,
}

impl ServiceChannelPort for TestChannelGrpcAdapter {
    fn channel(&self, authority: &str) -> Result<Channel, String> {
        assert_eq!(authority, self.authority);
        Ok(self.channel.clone())
    }
}

struct Fixture {
    authority: String,
    directory: Arc<Directory>,
    router: PluginServiceRouter,
    runtime: PluginRuntimeSigner,
    origin: String,
    now: i64,
    received: Arc<AtomicUsize>,
    stop: oneshot::Sender<()>,
    server: JoinHandle<Result<(), tonic::transport::Error>>,
}

impl Fixture {
    async fn new() -> Self {
        Self::with_tls(None).await
    }

    async fn with_tls(tls: Option<(Identity, Certificate)>) -> Self {
        let (host, calls, event, event_claims) = super::fixture().await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let scheme = if tls.is_some() { "https" } else { "http" };
        let authority = format!("{scheme}://{}", listener.local_addr().unwrap());
        let mut endpoint = Endpoint::from_shared(authority.clone()).unwrap();
        let mut builder = tonic::transport::Server::builder();
        if let Some((identity, ca)) = tls {
            endpoint = endpoint
                .tls_config(ClientTlsConfig::new().ca_certificate(ca))
                .unwrap();
            builder = builder
                .tls_config(ServerTlsConfig::new().identity(identity))
                .unwrap();
        }
        let mut verifier = PluginCallVerifier::default();
        verifier.insert("core".into(), calls.public_key()).unwrap();
        let (stop, stopped) = oneshot::channel();
        let received = Arc::new(AtomicUsize::new(0));
        let server = tokio::spawn(
            builder
                .add_service(flare_im_core_protocol_grpc::capability::extension_plugin_service_server::ExtensionPluginServiceServer::new(
                    Target(verifier.clone(), received.clone()),
                ))
                .serve_with_incoming_shutdown(
                    tokio_stream::wrappers::TcpListenerStream::new(listener),
                    async { let _ = stopped.await; },
                ),
        );
        let now = now_ms();
        let source = projected(
            host.manifest().clone(),
            host.0.deployment.clone(),
            "grant",
            now,
            true,
            None,
        );
        assert!(
            source
                .manifest()
                .dependencies
                .iter()
                .any(|dep| dep.plugin_id == DIRECT && dep.optional)
        );
        let directory = Arc::new(Directory(Mutex::new(PluginRuntimeSnapshot {
            app_id: "app".into(),
            tenant_id: Some("tenant".into()),
            version: 1,
            issued_at_ms: now,
            valid_until_ms: now + 60000,
            plugins: vec![source],
        })));
        let runtime = PluginRuntimeSigner::new("runtime".into(), [92; 32]).unwrap();
        let mut runtimes = crate::protocol::invocation::PluginRuntimeVerifier::default();
        runtimes
            .insert("runtime".into(), "deployment".into(), runtime.public_key())
            .unwrap();
        let origin = host
            .verify_event_call(&request(&event, &event_claims, &calls))
            .await
            .unwrap()
            .delegation
            .to_string();
        let router = PluginServiceRouter::new(
            directory.clone(),
            verifier,
            runtimes,
            Arc::new(calls),
            Arc::new(TestChannelGrpcAdapter {
                authority: authority.clone(),
                channel: endpoint.connect_lazy(),
            }),
        );
        Self {
            authority,
            directory,
            router,
            runtime,
            origin,
            now,
            received,
            stop,
            server,
        }
    }

    fn provider(&self, id: &str, enabled: bool, export_until_ms: Option<i64>) -> ResolvedPlugin {
        let manifest = provider_manifest(id);
        let digest = digest_bytes(&serde_json::to_vec(&manifest).unwrap());
        projected(
            manifest,
            PluginDeployment {
                deployment_id: format!("{id}-deployment"),
                plugin_id: id.into(),
                plugin_version: "1.0.0".into(),
                manifest_digest: digest,
                artifact_digest: format!("sha256:{}", "a".repeat(64)),
                grpc_authority: self.authority.clone(),
            },
            &format!("{id}-grant"),
            self.now,
            enabled,
            export_until_ms,
        )
    }

    fn set_providers(&self, providers: Vec<ResolvedPlugin>) {
        let mut snapshot = self.directory.0.lock().unwrap();
        snapshot.plugins.truncate(1);
        snapshot.plugins.extend(providers);
    }

    fn signed(&self, request: PluginServiceRequest) -> (String, Vec<u8>) {
        let body = serde_json::to_vec(&ResourceWriteRequest::ServiceDispatch(request)).unwrap();
        let snapshot = self.directory.0.lock().unwrap();
        let source = &snapshot.plugins[0];
        let token = self
            .runtime
            .sign(
                &PluginRuntimeClaims {
                    app_id: snapshot.app_id.clone(),
                    plugin_id: source.grant.plugin_id.clone(),
                    plugin_version: source.grant.plugin_version.clone(),
                    manifest_digest: source.grant.manifest_digest.clone(),
                    deployment_id: source.deployment.deployment_id.clone(),
                    grant_id: source.grant.grant_id.clone(),
                    grant_revision: source.grant.revision,
                    capability: HostCapability::ServiceDispatch,
                    request_id: "service-1".into(),
                    request_digest: digest_bytes(&body),
                    issued_at_ms: self.now,
                    expires_at_ms: self.now + 30000,
                },
                self.now,
            )
            .unwrap();
        (token, body)
    }

    async fn send(
        &self,
        target: impl Into<ServiceTarget>,
        operation: &str,
        mode: ServiceMode,
    ) -> Result<PluginServiceResponse, Status> {
        let (token, body) = self.signed(PluginServiceRequest {
            target_plugin_id: target.into().into_wire(),
            operation: operation.into(),
            business_ref: "record-1".into(),
            mode,
            actor_ticket: (mode == ServiceMode::User).then(|| self.origin.clone()),
            input: json!({"title":"Record"}),
        });
        self.router.dispatch(&token, "service-1", &body).await
    }

    async fn finish(self) {
        self.stop.send(()).unwrap();
        self.server.await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn service_router_requires_the_test_ca_for_https() {
    let mut ca_params = rcgen::CertificateParams::default();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let wrong_ca = ca_params
        .self_signed(&rcgen::KeyPair::generate().unwrap())
        .unwrap();
    let issuer = rcgen::Issuer::new(ca_params, ca_key);
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["127.0.0.1".into()])
        .unwrap()
        .signed_by(&key, &issuer)
        .unwrap();

    for (root, trusted) in [(ca, true), (wrong_ca, false)] {
        let fixture = Fixture::with_tls(Some((
            Identity::from_pem(cert.pem(), key.serialize_pem()),
            Certificate::from_pem(root.pem()),
        )))
        .await;
        fixture.set_providers(vec![fixture.provider(DIRECT, true, None)]);
        let result = fixture
            .send(DIRECT, &format!("{DIRECT}.finish"), ServiceMode::Recovery)
            .await;
        if trusted {
            assert_routed(result.unwrap(), DIRECT, "finish");
        } else {
            assert_eq!(result.unwrap_err().code(), tonic::Code::Unavailable);
        }
        assert_eq!(
            fixture.received.load(Ordering::Relaxed),
            usize::from(trusted)
        );
        fixture.finish().await;
    }
}

fn catalog() -> ServiceTarget {
    ServiceTarget::Dependency("catalog".into())
}

fn assert_unresolved(response: PluginServiceResponse) {
    assert!(!response.ok);
    assert_eq!(response.error_code.as_deref(), Some(DEPENDENCY_UNRESOLVED));
    assert!(response.data.is_none());
}

fn assert_routed(response: PluginServiceResponse, plugin_id: &str, suffix: &str) {
    assert!(response.ok);
    assert!(response.error_code.is_none());
    assert_eq!(
        response.data.unwrap(),
        json!({"pluginId": plugin_id, "operation": format!("{plugin_id}.{suffix}")})
    );
}

#[tokio::test]
async fn event_origin_delegates_only_signed_actor_conversation_and_current_approved_subscription() {
    let fixture = Fixture::new().await;
    fixture.set_providers(vec![fixture.provider(DIRECT, true, None)]);
    let operation = format!("{DIRECT}.prepare");
    assert_routed(
        fixture
            .send(DIRECT, &operation, ServiceMode::User)
            .await
            .unwrap(),
        DIRECT,
        "prepare",
    );
    for actor_ticket in [None, Some("{\"actorId\":\"member\"}".into())] {
        let (token, body) = fixture.signed(PluginServiceRequest {
            target_plugin_id: DIRECT.into(),
            operation: operation.clone(),
            business_ref: "record-1".into(),
            mode: ServiceMode::User,
            actor_ticket,
            input: json!({"title":"Record"}),
        });
        assert!(
            fixture
                .router
                .dispatch(&token, "service-1", &body)
                .await
                .is_err()
        );
    }
    fixture.directory.0.lock().unwrap().plugins[0]
        .grant
        .approved_data_scopes
        .remove(MESSAGE_BODY_SCOPE);
    assert!(
        fixture
            .send(DIRECT, &operation, ServiceMode::User)
            .await
            .is_err()
    );
    fixture.finish().await;
}

#[tokio::test]
async fn aliases_admit_one_enabled_member_and_prefix_the_relative_operation() {
    let fixture = Fixture::new().await;
    assert_unresolved(
        fixture
            .send(catalog(), "prepare", ServiceMode::User)
            .await
            .unwrap(),
    );

    fixture.set_providers(vec![fixture.provider(CATALOG, true, None)]);
    assert_routed(
        fixture
            .send(catalog(), "prepare", ServiceMode::User)
            .await
            .unwrap(),
        CATALOG,
        "prepare",
    );
    assert_unresolved(
        fixture
            .send(
                ServiceTarget::Dependency("undeclared".into()),
                "prepare",
                ServiceMode::User,
            )
            .await
            .unwrap(),
    );
    assert!(
        fixture
            .send(catalog(), "finish", ServiceMode::User)
            .await
            .is_err()
    );

    fixture.set_providers(vec![
        fixture.provider(CATALOG, true, None),
        fixture.provider(ARCHIVE, true, None),
    ]);
    assert_unresolved(
        fixture
            .send(catalog(), "prepare", ServiceMode::User)
            .await
            .unwrap(),
    );
    assert_unresolved(
        fixture
            .send(catalog(), "finish", ServiceMode::Recovery)
            .await
            .unwrap(),
    );

    fixture.set_providers(vec![fixture.provider(CATALOG, false, None)]);
    assert_unresolved(
        fixture
            .send(catalog(), "prepare", ServiceMode::User)
            .await
            .unwrap(),
    );
    assert_routed(
        fixture
            .send(catalog(), "finish", ServiceMode::Recovery)
            .await
            .unwrap(),
        CATALOG,
        "finish",
    );
    fixture.finish().await;
}

#[tokio::test]
async fn alias_recovery_reaches_export_window_grants_and_refuses_ambiguity() {
    let fixture = Fixture::new().await;
    let exported = fixture.provider(ARCHIVE, true, Some(fixture.now + 30000));
    fixture.set_providers(vec![exported.clone()]);
    assert_routed(
        fixture
            .send(ARCHIVE, &format!("{ARCHIVE}.finish"), ServiceMode::Recovery)
            .await
            .unwrap(),
        ARCHIVE,
        "finish",
    );
    assert_routed(
        fixture
            .send(catalog(), "finish", ServiceMode::Recovery)
            .await
            .unwrap(),
        ARCHIVE,
        "finish",
    );
    assert_unresolved(
        fixture
            .send(catalog(), "prepare", ServiceMode::User)
            .await
            .unwrap(),
    );

    fixture.set_providers(vec![exported, fixture.provider(CATALOG, false, None)]);
    assert_unresolved(
        fixture
            .send(catalog(), "finish", ServiceMode::Recovery)
            .await
            .unwrap(),
    );
    fixture.finish().await;
}
