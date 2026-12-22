use super::{
    AdminRouterState,
    codec::{
        RouterBoxBody as BoxBody, parse_event_seq, parse_json, parse_query, run_ops, to_val,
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
                let since_seq = params
                    .get("since_seq")
                    .map(|v| parse_event_seq(v, "since_seq"))
                    .transpose()?
                    .unwrap_or(0);
                let limit = params
                    .get("limit")
                    .map(|v| {
                        parse_event_seq(v, "limit").and_then(|n| {
                            usize::try_from(n)
                                .map_err(|_| Error::InvalidArgument("invalid limit".into()))
                        })
                    })
                    .transpose()?
                    .unwrap_or(50);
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
        let initial_seq = params
            .get("since_seq")
            .map(|v| parse_event_seq(v, "since_seq"))
            .transpose()?
            .unwrap_or(0);
        let once = match params.get("once").map(String::as_str) {
            None | Some("0" | "false") => false,
            Some("1" | "true") => true,
            Some(_) => {
                return Err(Error::InvalidArgument(
                    "once must be 0, 1, false, or true".into(),
                ));
            }
        };
        let since_seq = initial_seq.max(last_event_id.unwrap_or(0));
        if once {
            self.sse_hub.snapshot_once(since_seq).await
        } else {
            self.sse_hub.subscribe(since_seq)
        }
    }
}
