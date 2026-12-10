use super::{GenericRequest, PluginRuntimeHost, Status, Value, denied, now_ms};
use std::{collections::HashMap, sync::Mutex};

const MAX_REJECTED_TICKETS: usize = 4096;

#[derive(Default)]
pub(super) struct RejectedTickets(Mutex<HashMap<(String, String), i64>>);

pub(super) fn input(body: &GenericRequest) -> Result<Value, Status> {
    let payload = body
        .payload
        .as_ref()
        .map_or(b"{}".as_slice(), |payload| &payload.value);
    serde_json::from_slice(payload).map_err(|_| denied())
}

impl PluginRuntimeHost {
    pub(super) async fn register_ticket(
        &self,
        request_id: &str,
        jti: &str,
        expires_at: i64,
    ) -> Result<(), Status> {
        let duplicate = || Status::permission_denied("plugin invocation ticket already used");
        let now = now_ms();
        if now >= expires_at {
            return Err(Status::unauthenticated("expired plugin invocation ticket"));
        }
        let key = (request_id.to_owned(), jti.to_owned());
        let rejected = &self.0.rejected_tickets.0;
        if rejected
            .lock()
            .ok()
            .and_then(|cache| cache.get(&key).copied())
            .is_some_and(|until| until > now)
        {
            return Err(duplicate());
        }
        let admitted = self
            .0
            .states
            .register_ticket(request_id, jti, expires_at)
            .await?;
        if now_ms() >= expires_at {
            return Err(Status::unauthenticated("expired plugin invocation ticket"));
        }
        if admitted {
            return Ok(());
        }
        if let Ok(mut cache) = rejected.lock() {
            if cache.len() >= MAX_REJECTED_TICKETS {
                cache.retain(|_, until| *until > now);
            }
            if cache.len() < MAX_REJECTED_TICKETS {
                cache.insert(key, expires_at);
            }
        }
        Err(duplicate())
    }

    /// Remove expired tickets using the same database clock as registration.
    pub(crate) async fn prune_invocation_tickets(&self) -> Result<(), Status> {
        self.0.states.prune_tickets().await
    }
}
