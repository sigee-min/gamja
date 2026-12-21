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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum EventsHooksAction {
    Outbox,
    HooksList,
    HooksUpsert,
    HooksTest,
    HooksDelete,
    HooksDlqList,
    HooksDlqReplay,
}

impl AdminRouterState {
    pub(super) async fn handle_events_hooks_route(
        &self,
        action: EventsHooksAction,
        seg: Option<&str>,
        query: &str,
        body: &[u8],
    ) -> Result<serde_json::Value> {
        use EventsHooksAction::*;
        match action {
            Outbox => {
                let params = parse_query(query)?;
                let (since_seq, limit) = parse_seq_limit_query(&params, 50);
                let list = run_ops(&self.ops, move |ops| ops.list_outbox(since_seq, limit)).await?;
                Ok(serde_json::json!({ "events": list }))
            }
            HooksList => {
                let list = run_ops(&self.ops, |ops| ops.hooks().list_hooks()).await?;
                Ok(serde_json::json!({ "hooks": list }))
            }
            HooksUpsert => {
                let req: HookUpsertRequest = parse_json(body)?;
                to_val(run_ops(&self.ops, move |ops| ops.hooks().upsert_hook(req)).await?)
            }
            HooksTest => {
                let req: HookTestRequest = parse_json(body)?;
                self.ops.hooks().test_hook(req).await
            }
            HooksDelete => {
                let id = seg.ok_or(Error::NotFound)?;
                validate_segment_id(id)?;
                let id = id.to_owned();
                run_ops(&self.ops, move |ops| ops.hooks().delete_hook(&id)).await
            }
            HooksDlqList => {
                let q = super::codec::dlq_query(query)?;
                to_val(run_ops(&self.ops, move |ops| ops.hooks().list_hook_dlq(q)).await?)
            }
            HooksDlqReplay => {
                let id = seg.ok_or(Error::NotFound)?;
                contracts::events::validate_hook_dlq_entry_id(id)?;
                to_val(self.ops.hooks().replay_hook_dlq(id).await?)
            }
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
