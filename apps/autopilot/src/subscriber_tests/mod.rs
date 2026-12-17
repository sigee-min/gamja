use super::*;
use std::collections::BTreeMap;
use std::sync::atomic::AtomicBool;

mod cases;
mod recovery;

enum ModeWriteFault {
    Reject,
    LoseReply,
    Delay,
}

#[derive(Default)]
pub(super) struct FaultInjectingPlatformTable {
    tables: Arc<contracts::test_support::MemTable>,
    pub(super) fail_engine_read: AtomicBool,
    mode_fault: parking_lot::Mutex<Option<ModeWriteFault>>,
    delayed_mode: parking_lot::Mutex<Option<(contracts::table::TransactWriteReq, u64)>>,
    pub(super) fail_cursor_read: AtomicBool,
    pub(super) fail_cursor_write: AtomicBool,
}

impl FaultInjectingPlatformTable {
    pub(super) fn new() -> Arc<Self> {
        Arc::default()
    }

    pub(super) fn snapshot_rows(
        &self,
    ) -> BTreeMap<contracts::table::TableId, Vec<contracts::table::Item>> {
        self.tables.snapshot_rows()
    }

    pub(super) fn table_port(self: &Arc<Self>) -> Arc<dyn contracts::table::TablePort> {
        let s_get = Arc::clone(self);
        let s_tx = Arc::clone(self);
        Arc::new(
            contracts::test_support::HookedTable::new(self.tables.clone())
                .on_get(move |port, req| {
                    let pk = match &req.key.pk {
                        contracts::table::KeyScalar::String(s) => s.as_str(),
                        _ => "",
                    };
                    if pk == "engine-state" && s_get.fail_engine_read.load(Ordering::Acquire) {
                        return Err(model::Error::backend_message(
                            "injected engine reload failure",
                        ));
                    }
                    if pk == "outbox-cursor" && s_get.fail_cursor_read.load(Ordering::Acquire) {
                        return Err(model::Error::backend_message(
                            "injected cursor read failure",
                        ));
                    }
                    port.get_item(req)
                })
                .on_transact_write_before(move |port, req, before| {
                    assert!(req.client_request_token.is_some());
                    let contracts::table::TransactWriteAction::Put { item, .. } =
                        req.items.last().unwrap().as_ref()
                    else {
                        panic!()
                    };
                    let key_str = Self::item_key_str(item);
                    let fault = if item.contains_key("mode") {
                        s_tx.mode_fault.lock().take()
                    } else {
                        None
                    };
                    match fault {
                        Some(ModeWriteFault::Reject) => {
                            return Err(model::Error::backend_message(
                                "injected mode write failure",
                            ));
                        }
                        Some(ModeWriteFault::Delay) => {
                            *s_tx.delayed_mode.lock() = Some((req.clone(), before));
                            return Err(model::Error::backend_message("delayed mode write"));
                        }
                        _ => {}
                    }
                    if key_str == "outbox-cursor" && s_tx.fail_cursor_write.load(Ordering::Acquire)
                    {
                        return Err(model::Error::backend_message(
                            "injected cursor write failure",
                        ));
                    }
                    if let Some(contracts::table::TransactWriteAction::ConditionCheck {
                        condition,
                        ..
                    }) = req.items.first().map(Arc::as_ref)
                    {
                        assert_eq!(
                            condition.expr_attr_values[":expiry"],
                            contracts::table::AttributeValue::N(before.to_string())
                        );
                    }
                    if req.items.iter().any(|a| {
                        matches!(
                            a.as_ref(),
                            contracts::table::TransactWriteAction::Put { item, .. }
                                if item.contains_key("state_key")
                        )
                    }) {
                        assert!(matches!(
                            req.items[0].as_ref(),
                            contracts::table::TransactWriteAction::ConditionCheck { .. }
                        ));
                    }
                    port.transact_write_before(req, before)?;
                    if matches!(fault, Some(ModeWriteFault::LoseReply)) {
                        return Err(model::Error::backend_message("lost mode write reply"));
                    }
                    Ok(())
                }),
        )
    }

    pub(super) fn client(self: &Arc<Self>) -> contracts::table::PlatformTableClient {
        contracts::table::PlatformTableClient::new(self.table_port(), self.tables.clone())
    }

    fn item_key_str(item: &contracts::table::Item) -> String {
        for k in ["lease_key", "state_key", "stream_key"] {
            if let Some(contracts::table::AttributeValue::S(v)) = item.get(k) {
                if let Some(contracts::table::AttributeValue::N(seq)) = item.get("seq") {
                    return format!("{v}#{seq}");
                }
                return v.clone();
            }
        }
        String::new()
    }
}

pub(super) struct FaultInjectingBackend {
    pub(super) fail_sync: AtomicBool,
    pub(super) fail_sync_invalid_arg: AtomicBool,
    pub(super) inner: crate::backend::MockDisconnectedBackend,
}

impl crate::backend::AutopilotRuntimeBackend for FaultInjectingBackend {
    fn snapshot_metadata(&self) -> Result<serde_json::Value, String> {
        self.inner.snapshot_metadata()
    }

    fn live_decision_snapshot(&self) -> model::Result<(String, serde_json::Value)> {
        self.inner.live_decision_snapshot()
    }

    fn sync_maintenance_markers(
        &self,
        cluster: &str,
    ) -> model::Result<autopilot::ControllerMaintenance> {
        if self.fail_sync_invalid_arg.load(Ordering::Acquire) {
            return Err(model::Error::InvalidArgument(
                "injected downstream invalid argument".into(),
            ));
        }
        if self.fail_sync.load(Ordering::Acquire) {
            return Err(model::Error::backend_message(
                "injected maintenance sync failure",
            ));
        }
        self.inner.sync_maintenance_markers(cluster)
    }
}

impl autopilot::ClusterBackend for FaultInjectingBackend {
    fn is_configured(&self) -> bool {
        self.inner.is_configured()
    }

    fn execute_tier0<'a>(
        &'a self,
        tool: &'a autopilot::Tier0Tool,
    ) -> autopilot::BoxFuture<'a, Result<serde_json::Value, String>> {
        self.inner.execute_tier0(tool)
    }

    fn execute_tier1<'a>(
        &'a self,
        action: &'a autopilot::Tier1Action,
        ctx: &'a autopilot::ExecutionContext,
    ) -> autopilot::BoxFuture<'a, Result<serde_json::Value, String>> {
        self.inner.execute_tier1(action, ctx)
    }

    fn execute_tier2_approved<'a>(
        &'a self,
        action: &'a autopilot::Tier2Action,
        ctx: &'a autopilot::ExecutionContext,
    ) -> autopilot::BoxFuture<'a, Result<serde_json::Value, String>> {
        self.inner.execute_tier2_approved(action, ctx)
    }

    fn seal_worm_snapshot<'a>(
        &'a self,
        action: &'a autopilot::Tier1Action,
        ctx: &'a autopilot::ExecutionContext,
    ) -> autopilot::BoxFuture<'a, Result<serde_json::Value, String>> {
        self.inner.seal_worm_snapshot(action, ctx)
    }

    fn quarantine_principal<'a>(
        &'a self,
        action: &'a autopilot::Tier1Action,
        ctx: &'a autopilot::ExecutionContext,
    ) -> autopilot::BoxFuture<'a, Result<serde_json::Value, String>> {
        self.inner.quarantine_principal(action, ctx)
    }

    fn restore_worm_snapshot<'a>(
        &'a self,
        action: &'a autopilot::Tier2Action,
        ctx: &'a autopilot::ExecutionContext,
    ) -> autopilot::BoxFuture<'a, Result<serde_json::Value, String>> {
        self.inner.restore_worm_snapshot(action, ctx)
    }
}

pub(super) fn mk_ransomware_record(seq: u64) -> OutboxEventRecord {
    OutboxEventRecord {
        seq,
        created_at_ms: seq * 1000,
        event: CloudEvent::new(
            format!("evt-{seq}"),
            "gamja-controller/ctrl-1",
            contracts::security_shield::RANSOMWARE_EVENT,
            seq * 1000,
            format!("security.ransomware/user:mallory-{seq}"),
            EventSeverity::Critical,
            serde_json::json!({
                "cluster": "prod",
                "zone": "az-a",
                "summary": format!("ransomware burst {seq}"),
            }),
        ),
    }
}

#[derive(Clone)]
pub(super) struct VecOutbox(Arc<Vec<OutboxEventRecord>>);

impl OutboxSource for VecOutbox {
    fn latest_seq(&self) -> model::Result<u64> {
        Ok(self.0.last().map_or(0, |r| r.seq))
    }

    fn list_after(&self, since: u64) -> model::Result<Vec<OutboxEventRecord>> {
        Ok(self
            .0
            .iter()
            .filter(|r| r.seq > since)
            .take(OUTBOX_BATCH_LIMIT)
            .cloned()
            .collect())
    }
}

pub(super) fn fetch_from_vec(outbox: Arc<Vec<OutboxEventRecord>>) -> VecOutbox {
    VecOutbox(outbox)
}

#[derive(Clone)]
pub(super) struct FnOutbox<L, A> {
    latest: L,
    after: A,
}

impl<L, A> FnOutbox<L, A> {
    pub(super) fn new(latest: L, after: A) -> Self {
        Self { latest, after }
    }
}

impl<L, A> OutboxSource for FnOutbox<L, A>
where
    L: Fn() -> model::Result<u64> + Clone + Send + Sync + 'static,
    A: Fn(u64) -> model::Result<Vec<OutboxEventRecord>> + Clone + Send + Sync + 'static,
{
    fn latest_seq(&self) -> model::Result<u64> {
        (self.latest)()
    }

    fn list_after(&self, since: u64) -> model::Result<Vec<OutboxEventRecord>> {
        (self.after)(since)
    }
}
