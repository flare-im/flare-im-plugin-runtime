//! Core's runner operations over `CapabilityService.Administer`, each call with a fresh control
//! ticket whose subject is this runner's name in Core's issuer grant.
use std::time::Duration;

use flare_im_core_protocol_grpc::capability::{
    GenericRequest, capability_service_client::CapabilityServiceClient,
};
use flare_im_server_runtime::TokenService;
use flare_im_server_runtime::auth::TOKEN_USE_CONTROL;
use flare_im_server_runtime::base::control_plane::{
    CONTROL_TOKEN_TTL_SECONDS, CORE_PROJECTION_AUDIENCE,
};
use serde::Deserialize;
use serde_json::Value;
use tonic::transport::{Channel, Endpoint};

use crate::domain::ports::{AssignmentPage, CoreRunner};
use crate::domain::{Assignment, Report};
use crate::error::{Result, RunnerError};

const LIST: &str = "flare.extension.v1.plugin_runner.list_assignments";
const REPORT: &str = "flare.extension.v1.plugin_runner.report_deployment";
const PAYLOAD_JSON: &str = "PayloadJson";

pub struct CoreRunnerGrpc {
    client: CapabilityServiceClient<Channel>,
    tickets: TokenService,
    subject: String,
}

#[derive(Deserialize)]
struct Page {
    items: Vec<Assignment>,
    #[serde(default)]
    cursor: Option<String>,
}

impl CoreRunnerGrpc {
    /// `signing_key` is the issuer's Ed25519 PKCS#8 private key (PEM).
    pub fn new(url: &str, issuer: &str, signing_key: &str, subject: String) -> Result<Self> {
        let channel = Endpoint::from_shared(url.to_owned())
            .map_err(|_| RunnerError::Core("invalid Core address".into()))?
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(30))
            .connect_lazy();
        let tickets =
            TokenService::from_ed25519_private_key(signing_key, issuer, CONTROL_TOKEN_TTL_SECONDS)
                .map_err(|_| RunnerError::Core("runner signing key is not Ed25519".into()))?;
        Ok(Self {
            client: CapabilityServiceClient::new(channel),
            tickets,
            subject,
        })
    }

    async fn call(&self, operation: &str, payload: &impl serde::Serialize) -> Result<Value> {
        let ticket = self
            .tickets
            .generate_with_ed25519(
                &self.subject,
                Some("*"),
                TOKEN_USE_CONTROL,
                CORE_PROJECTION_AUDIENCE,
            )
            .map_err(|_| RunnerError::Core("control ticket not signed".into()))?;
        let mut request = tonic::Request::new(GenericRequest {
            operation: operation.to_owned(),
            payload: Some(prost_types::Any {
                type_url: PAYLOAD_JSON.into(),
                value: serde_json::to_vec(payload).expect("JSON payload"),
            }),
            request_id: request_id()?,
            ..Default::default()
        });
        let mut authorization: tonic::metadata::MetadataValue<_> = format!("Bearer {ticket}")
            .parse()
            .map_err(|_| RunnerError::Core("control ticket is not a header value".into()))?;
        authorization.set_sensitive(true);
        request
            .metadata_mut()
            .insert("authorization", authorization);
        let answer = self
            .client
            .clone()
            .administer(request)
            .await
            .map_err(|status| {
                RunnerError::Core(format!(
                    "{operation}: {:?} {}",
                    status.code(),
                    status.message()
                ))
            })?
            .into_inner();
        if !answer.ok {
            return Err(RunnerError::Core(format!(
                "{operation}: {} {}",
                answer.error_code, answer.error_message
            )));
        }
        let body = answer.payload.map(|any| any.value).unwrap_or_default();
        serde_json::from_slice(&body)
            .map_err(|_| RunnerError::Core(format!("{operation}: unreadable answer")))
    }
}

fn request_id() -> Result<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| RunnerError::Core("no randomness".into()))?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

impl CoreRunner for CoreRunnerGrpc {
    async fn assignments(&self, cursor: Option<String>) -> Result<AssignmentPage> {
        let answer = self
            .call(LIST, &serde_json::json!({ "cursor": cursor }))
            .await?;
        let page: Page = serde_json::from_value(answer)
            .map_err(|_| RunnerError::Core("unreadable assignments".into()))?;
        Ok(AssignmentPage {
            items: page.items,
            cursor: page.cursor,
        })
    }

    async fn report(&self, report: &Report) -> Result<()> {
        self.call(REPORT, report).await.map(drop)
    }
}
