use super::*;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64};

mod cases;
mod recovery;

enum ModeWriteFault {
    Reject,
    LoseReply,
    Delay,
}

#[derive(Default)]
pub(super) struct FaultInjectingPlatformTable {
    tables: parking_lot::Mutex<BTreeMap<String, contracts::table::TableId>>,
    next_id: AtomicU64,
    items:
        parking_lot::Mutex<BTreeMap<(contracts::table::TableId, String), contracts::table::Item>>,
    pub(super) fail_engine_read: AtomicBool,
    mode_fault: parking_lot::Mutex<Option<ModeWriteFault>>,
    delayed_mode: parking_lot::Mutex<Option<contracts::table::PutItemReq>>,
    pub(super) fail_cursor_read: AtomicBool,
    pub(super) fail_cursor_write: AtomicBool,
}

impl FaultInjectingPlatformTable {
    pub(super) fn new() -> Arc<Self> {
        Arc::new(Self {
            next_id: AtomicU64::new(1),
            ..Self::default()
        })
    }

    pub(super) fn client(self: &Arc<Self>) -> contracts::table::PlatformTableClient {
        contracts::table::PlatformTableClient::new(
            Arc::clone(self) as Arc<dyn contracts::table::TablePort>,
            Arc::clone(self) as Arc<dyn contracts::table::PlatformTableEnsurePort>,
        )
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

    fn eval_condition(
        cond: &contracts::table::ConditionExpr,
        existing: Option<&contracts::table::Item>,
    ) -> bool {
        let expr = cond.expression.as_str();
        if matches!(
            expr,
            "attribute_not_exists(lease_key)" | "attribute_not_exists(state_key)"
        ) {
            return existing.is_none();
        }
        if expr
            == "holder_id = :prev_holder AND fence_epoch = :prev_epoch AND expires_at_ms = :prev_exp AND policy_init_epoch = :init"
        {
            let Some(ex) = existing else { return false };
            return ex.get("holder_id") == cond.expr_attr_values.get(":prev_holder")
                && ex.get("fence_epoch") == cond.expr_attr_values.get(":prev_epoch")
                && ex.get("expires_at_ms") == cond.expr_attr_values.get(":prev_exp")
                && ex.get("policy_init_epoch") == cond.expr_attr_values.get(":init");
        }
        if expr == "holder_id = :me AND fence_epoch = :epoch" {
            let Some(ex) = existing else { return false };
            return ex.get("holder_id") == cond.expr_attr_values.get(":me")
                && ex.get("fence_epoch") == cond.expr_attr_values.get(":epoch");
        }
        if matches!(
            expr,
            "fence_epoch = :epoch" | "fence_epoch = :epoch AND mode = :previous"
        ) {
            return existing.is_some_and(|ex| {
                ex.get("fence_epoch") == cond.expr_attr_values.get(":epoch")
                    && (expr == "fence_epoch = :epoch"
                        || ex.get("mode") == cond.expr_attr_values.get(":previous"))
            });
        }
        if expr == "attribute_not_exists(state_key) OR fence_epoch <= :epoch" {
            let Some(ex) = existing else { return true };
            let ex_ep = match ex.get("fence_epoch") {
                Some(contracts::table::AttributeValue::N(s)) => s.parse::<u64>().unwrap_or(0),
                _ => 0,
            };
            let req_ep = match cond.expr_attr_values.get(":epoch") {
                Some(contracts::table::AttributeValue::N(s)) => s.parse::<u64>().unwrap_or(0),
                _ => 0,
            };
            return ex_ep <= req_ep;
        }
        false
    }
}

impl contracts::table::PlatformTableEnsurePort for FaultInjectingPlatformTable {
    fn ensure_platform_tables(
        &self,
        req: &contracts::table::EnsurePlatformTablesRequest,
    ) -> model::Result<contracts::table::EnsurePlatformTablesReply> {
        let mut guard = self.tables.lock();
        let mut out = Vec::with_capacity(req.tables.len());
        for spec in &req.tables {
            let (id, created) = if let Some(&id) = guard.get(&spec.name) {
                (id, false)
            } else {
                let id = contracts::table::TableId(self.next_id.fetch_add(1, Ordering::AcqRel));
                guard.insert(spec.name.clone(), id);
                (id, true)
            };
            out.push(contracts::table::EnsuredPlatformTable {
                table_id: id,
                name: spec.name.clone(),
                service: spec.service,
                created,
            });
        }
        Ok(contracts::table::EnsurePlatformTablesReply { tables: out })
    }
}

impl contracts::table::TablePort for FaultInjectingPlatformTable {
    fn put_item(
        &self,
        req: &contracts::table::PutItemReq,
    ) -> model::Result<contracts::table::PutItemResp> {
        let key_str = Self::item_key_str(&req.item);
        let fault = if req.item.contains_key("mode") {
            self.mode_fault.lock().take()
        } else {
            None
        };
        match fault {
            Some(ModeWriteFault::Reject) => {
                return Err(model::Error::backend_message("injected mode write failure"));
            }
            Some(ModeWriteFault::Delay) => {
                *self.delayed_mode.lock() = Some(req.clone());
                return Err(model::Error::backend_message("delayed mode write"));
            }
            _ => {}
        }
        if key_str == "outbox-cursor" && self.fail_cursor_write.load(Ordering::Acquire) {
            return Err(model::Error::backend_message(
                "injected cursor write failure",
            ));
        }
        let mut guard = self.items.lock();
        let k = (req.table_id, key_str);
        if let Some(cond) = &req.condition
            && !Self::eval_condition(cond, guard.get(&k))
        {
            return Err(model::Error::Conflict(
                "ConditionalCheckFailedException".into(),
            ));
        }
        guard.insert(k, req.item.clone());
        if matches!(fault, Some(ModeWriteFault::LoseReply)) {
            return Err(model::Error::backend_message("lost mode write reply"));
        }
        Ok(contracts::table::PutItemResp { attributes: None })
    }

    fn get_item(
        &self,
        req: &contracts::table::GetItemReq,
    ) -> model::Result<contracts::table::GetItemResp> {
        let pk = match &req.key.pk {
            contracts::table::KeyScalar::String(s) => s.clone(),
            _ => String::new(),
        };
        if pk == "engine-state" && self.fail_engine_read.load(Ordering::Acquire) {
            return Err(model::Error::backend_message(
                "injected engine reload failure",
            ));
        }
        if pk == "outbox-cursor" && self.fail_cursor_read.load(Ordering::Acquire) {
            return Err(model::Error::backend_message(
                "injected cursor read failure",
            ));
        }
        let item = self.items.lock().get(&(req.table_id, pk)).cloned();
        Ok(contracts::table::GetItemResp { item })
    }

    fn update_item(
        &self,
        _: &contracts::table::UpdateItemReq,
    ) -> model::Result<contracts::table::UpdateItemResp> {
        Err(model::Error::NotFound)
    }

    fn delete_item(
        &self,
        _: &contracts::table::DeleteItemReq,
    ) -> model::Result<contracts::table::DeleteItemResp> {
        Err(model::Error::NotFound)
    }

    fn query(&self, _: &contracts::table::QueryReq) -> model::Result<contracts::table::QueryResp> {
        Err(model::Error::NotFound)
    }

    fn batch_get(
        &self,
        _: &contracts::table::BatchGetReq,
    ) -> model::Result<contracts::table::BatchGetResp> {
        Err(model::Error::NotFound)
    }

    fn batch_write(
        &self,
        _: &contracts::table::BatchWriteReq,
    ) -> model::Result<contracts::table::BatchWriteResp> {
        Err(model::Error::NotFound)
    }

    fn transact_write(
        &self,
        _: &contracts::table::TransactWriteReq,
    ) -> model::Result<contracts::table::TransactWriteResp> {
        Err(model::Error::NotFound)
    }

    fn prepare_transact_item(
        &self,
        _: &contracts::table::PrepareTransactReq,
    ) -> model::Result<contracts::table::PrepareTransactResp> {
        Err(model::Error::NotFound)
    }

    fn commit_transact(&self, _: &contracts::table::CommitTransactReq) -> model::Result<()> {
        Ok(())
    }

    fn abort_transact(&self, _: &contracts::table::AbortTransactReq) -> model::Result<()> {
        Ok(())
    }

    fn table_metrics(
        &self,
        _: contracts::table::TableId,
    ) -> model::Result<contracts::table::TableMetricsSnapshot> {
        Err(model::Error::NotFound)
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

pub(super) fn fetch_from_vec(
    outbox: Arc<Vec<OutboxEventRecord>>,
) -> impl Fn(OutboxQuery) -> model::Result<Vec<OutboxEventRecord>> + Send + Sync + Clone + 'static {
    move |query| {
        let OutboxQuery::After(since) = query else {
            return Ok(outbox.last().cloned().into_iter().collect());
        };
        Ok(outbox
            .iter()
            .filter(|r| r.seq > since)
            .take(OUTBOX_BATCH_LIMIT)
            .cloned()
            .collect())
    }
}
