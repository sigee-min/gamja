use super::{
    AdminRouterState,
    codec::{
        RouterBoxBody as BoxBody, parse_json, parse_query, parse_seq_limit_query, run_ops, to_val,
        validate_segment_id,
    },
};
use crate::shared::hooks_client::HookTestRequest;
use contracts::events::HookUpsertRequest;
use http::Response;
use model::{Error, Result};

impl AdminRouterState {
    pub(super) async fn handle_events_and_hooks(
        &self,
        is_get: bool,
        is_post: bool,
        path: &str,
        query: &str,
        body_bytes: &[u8],
    ) -> Result<serde_json::Value> {
        match (is_get, is_post, path) {
            (true, false, "/console/api/events/outbox") => {
                let params = parse_query(query)?;
                let (since_seq, limit) = parse_seq_limit_query(&params, 50);
                let list = run_ops(&self.ops, move |ops| ops.list_outbox(since_seq, limit)).await?;
                Ok(serde_json::json!({ "events": list }))
            }
            (true, false, "/console/api/hooks") => {
                let list = run_ops(&self.ops, |ops| ops.hooks().list_hooks()).await?;
                Ok(serde_json::json!({ "hooks": list }))
            }
            (false, true, "/console/api/hooks") => {
                let req: HookUpsertRequest = parse_json(body_bytes)?;
                to_val(run_ops(&self.ops, move |ops| ops.hooks().upsert_hook(req)).await?)
            }
            (false, true, "/console/api/hooks/test") => {
                let req: HookTestRequest = parse_json(body_bytes)?;
                self.ops.hooks().test_hook(req).await
            }
            (false, true, p) if p.starts_with("/console/api/hooks/") && p.ends_with("/delete") => {
                let id = p
                    .strip_prefix("/console/api/hooks/")
                    .and_then(|s| s.strip_suffix("/delete"))
                    .unwrap_or("");
                validate_segment_id(id)?;
                let id = id.to_owned();
                run_ops(&self.ops, move |ops| ops.hooks().delete_hook(&id)).await
            }
            (true, false, "/console/api/hooks/dlq") => {
                let q = super::codec::dlq_query(query)?;
                to_val(run_ops(&self.ops, move |ops| ops.hooks().list_hook_dlq(q)).await?)
            }
            (false, true, p)
                if p.starts_with("/console/api/hooks/dlq/") && p.ends_with("/replay") =>
            {
                let id = p
                    .strip_prefix("/console/api/hooks/dlq/")
                    .and_then(|s| s.strip_suffix("/replay"))
                    .unwrap_or("");
                contracts::events::validate_hook_dlq_entry_id(id)?;
                to_val(self.ops.hooks().replay_hook_dlq(id).await?)
            }
            _ => Err(Error::NotFound),
        }
    }

    pub(super) async fn handle_sse(
        &self,
        query: &str,
        last_event_id: Option<u64>,
    ) -> Result<Response<BoxBody>> {
        let params = parse_query(query)?;
        let (initial_seq, _) = parse_seq_limit_query(&params, 32);
        let since_seq = initial_seq.max(last_event_id.unwrap_or(0));
        let once = params.get("once").is_some_and(|v| v == "1" || v == "true");
        if once {
            self.sse_hub.snapshot_once(since_seq).await
        } else {
            self.sse_hub.subscribe(since_seq)
        }
    }
}
