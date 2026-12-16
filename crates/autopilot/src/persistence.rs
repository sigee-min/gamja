//! Durable `_gamja.autopilot.*` platform-table state persistence, outbox cursor tracking,
//! and CAS-fenced multi-replica active-passive leader election for Autopilot.

mod acquisition;
mod commit;
mod records;
pub use commit::{CommitFence, StateWrite};
pub(crate) use records::CAPACITY;
mod policy_fence;

use crate::{
    Tier2ApprovalMode,
    audit::{AuditCheckpoint, AuditEntry},
    decision::DecisionPrescription,
    policy::HumanApprovalCard,
};
use contracts::table::{
    AttributeValue, ConditionExpr, GetItemReq, Item, KeyScalar, PlatformTableClient, PutItemReq,
    ReturnValues, TableId, TableKey,
    platform_specs::{
        autopilot_audit_spec, autopilot_leases_spec, autopilot_platform_table_specs,
        autopilot_state_spec,
    },
};
use model::{Error, Result, time::now_ms};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    sync::atomic::{AtomicU64, Ordering},
};

/// Default TTL for the multi-replica active Autopilot lease (`15s`).
pub const DEFAULT_REPLICA_LEASE_TTL_MS: u64 = 15_000;

const LEASE_PK_ATTR: &str = "lease_key";
const ACTIVE_LEASE_KEY: &str = "active-leader";
const STATE_PK_ATTR: &str = "state_key";
const CURSOR_STATE_KEY: &str = "outbox-cursor";
const MODE_STATE_KEY: &str = "tier2-approval-mode";
const ENGINE_STATE_KEY: &str = "engine-state";
const AUDIT_PK_ATTR: &str = "stream_key";
const AUDIT_SK_ATTR: &str = "seq";
const DEFAULT_AUDIT_STREAM: &str = "default";

/// Durable snapshot of [`crate::AutopilotEngine`] approval cards, prescriptions, and audit chain.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedEngineState {
    #[serde(deserialize_with = "Option::deserialize")]
    pub approval_window: Option<crate::decision::review::ApprovalWindow>,
    pub asks: std::collections::VecDeque<crate::engine::AskReceipt>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub outbox: Option<crate::engine::outbox::Event>,
    pub cards: Vec<HumanApprovalCard>,
    pub next_card_seq: u64,
    pub prescriptions: Vec<DecisionPrescription>,
    pub audit_entries: Vec<AuditEntry>,
    pub audit_checkpoint: AuditCheckpoint,
}

/// Outcome of attempting to acquire or renew the active Autopilot replica lease.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LeaseAcquireOutcome {
    Leader {
        fence_epoch: u64,
    },
    /// Another replica reserved the lease but has not published the initial policy.
    PendingPolicy,
    Standby {
        holder_id: String,
        fence_epoch: u64,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ReplicaLeaseRecord {
    holder_id: String,
    fence_epoch: u64,
    acquired_at_ms: u64,
    expires_at_ms: u64,
    // Zero only while bootstrap is pending. Reject stale bootstrap writes below this epoch.
    policy_init_epoch: u64,
}

/// Hexagonal durability and fencing port consumed by [`crate::AutopilotEngine`].
pub trait AutopilotDurabilityPort: Send + Sync {
    fn held_epoch(&self) -> Option<u64>;
    fn load_mode(&self) -> std::result::Result<Option<Tier2ApprovalMode>, String>;
    fn save_mode(&self, mode: Tier2ApprovalMode) -> std::result::Result<(), String>;
    fn load_engine_state(&self)
    -> std::result::Result<Option<(u64, PersistedEngineState)>, String>;
    fn capture(&self, revision: u64) -> std::result::Result<CommitFence, String>;
    fn commit(
        &self,
        fence: &CommitFence,
        write: StateWrite<'_>,
    ) -> std::result::Result<u64, String>;
    /// Ports without incremental storage can still consume an owned snapshot.
    fn commit_engine(
        &self,
        fence: &CommitFence,
        engine: &crate::AutopilotEngine,
    ) -> std::result::Result<u64, String> {
        let state = PersistedEngineState {
            approval_window: Some(engine.circuit_breaker().window.clone()),
            asks: engine.asks.clone(),
            outbox: engine.outbox.clone(),
            cards: engine.cards.iter().map(|c| c.as_ref().clone()).collect(),
            next_card_seq: engine.next_card_seq,
            prescriptions: engine.decision.list_prescriptions(),
            audit_entries: engine.audit.entries().iter().cloned().collect(),
            audit_checkpoint: engine.audit.checkpoint(),
        };
        self.commit(fence, StateWrite::Snapshot(&state))
    }
    /// Return the committed card count so the live engine can discard the
    /// same oldest resolved cards only after the checkpoint CAS succeeds.
    fn commit_engine_with_retention(
        &self,
        fence: &CommitFence,
        engine: &crate::AutopilotEngine,
    ) -> std::result::Result<(u64, usize), String> {
        self.commit_engine(fence, engine)
            .map(|revision| (revision, engine.cards.len()))
    }
    fn reserve_effect(
        &self,
        _fence: &CommitFence,
        _event: &crate::engine::outbox::Event,
    ) -> std::result::Result<u64, String> {
        Err("durable effect reservations unavailable".into())
    }
    fn verify_replica_fence(&self) -> std::result::Result<u64, String>;
}

/// Process-local audit mirror progress, independent of snapshot durability.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AuditMirrorDiagnostics {
    /// Highest sequence acknowledged by the mirror in this store instance.
    pub last_confirmed: u64,
    /// Retained entries awaiting confirmation.
    pub lag: u64,
    /// Latest inclusive range lost from the retry window after tracking began.
    pub last_evicted: Option<(u64, u64)>,
    /// Highest sequence seen in a committed snapshot.
    pub head: u64,
}

/// Distributed `_gamja.autopilot.{leases,state,audit}` store with conditional `ConditionExpression`
/// CAS fencing for active-passive multi-node Autopilot replicas.
pub struct PlatformTableAutopilotStore {
    client: PlatformTableClient,
    leases_table: TableId,
    state_table: TableId,
    audit_table: TableId,
    holder_id: String,
    lease_ttl_ms: u64,
    bootstrap_mode: Tier2ApprovalMode,
    held_epoch: Mutex<Option<std::num::NonZeroU64>>,
    // A failed policy put may still arrive. Only a higher epoch can retire it.
    uncertain_policy_epoch: AtomicU64,
    audit_mirror: Mutex<AuditMirrorDiagnostics>,
    cache: Mutex<records::Cache>,
}

impl PlatformTableAutopilotStore {
    /// Ensure `_gamja.autopilot.{leases,state,audit}` platform tables exist and open a CAS store
    /// for replica `holder_id`.
    pub fn open(
        client: PlatformTableClient,
        holder_id: impl Into<String>,
        lease_ttl_ms: u64,
    ) -> Result<Self> {
        let holder = holder_id.into();
        if holder.trim().is_empty() {
            return Err(Error::InvalidArgument(
                "autopilot replica holder_id must not be empty".into(),
            ));
        }
        if lease_ttl_ms < 50 {
            return Err(Error::InvalidArgument(
                "autopilot replica lease_ttl_ms must be >= 50".into(),
            ));
        }
        let ids = client.ensure_tables(&autopilot_platform_table_specs())?;
        let leases_table = ids
            .first()
            .copied()
            .ok_or_else(|| Error::backend_message("missing _gamja.autopilot.leases table id"))?;
        let state_table = ids
            .get(1)
            .copied()
            .ok_or_else(|| Error::backend_message("missing _gamja.autopilot.state table id"))?;
        let audit_table = ids
            .get(2)
            .copied()
            .ok_or_else(|| Error::backend_message("missing _gamja.autopilot.audit table id"))?;
        let _ = (
            autopilot_leases_spec(),
            autopilot_state_spec(),
            autopilot_audit_spec(),
        );
        Ok(Self {
            client,
            leases_table,
            state_table,
            audit_table,
            holder_id: holder,
            lease_ttl_ms,
            bootstrap_mode: Tier2ApprovalMode::default(),
            held_epoch: Mutex::default(),
            uncertain_policy_epoch: AtomicU64::new(0),
            audit_mirror: Mutex::default(),
            cache: Mutex::default(),
        })
    }

    /// Choose the initial policy for a fresh installation.
    pub fn with_bootstrap_mode(mut self, mode: Tier2ApprovalMode) -> Self {
        self.bootstrap_mode = mode;
        self
    }

    pub fn holder_id(&self) -> &str {
        &self.holder_id
    }

    pub fn held_epoch(&self) -> Option<u64> {
        self.held_epoch.lock().map(std::num::NonZeroU64::get)
    }

    // Keep the held epoch visible for release and for the engine's reload
    // guard. Only a reconciled epoch may authorize work or be renewed.
    fn usable_epoch(&self) -> Option<u64> {
        self.held_epoch()
            .filter(|&epoch| epoch > self.uncertain_policy_epoch.load(Ordering::Acquire))
    }

    fn read_lease(&self) -> std::result::Result<Option<ReplicaLeaseRecord>, String> {
        let resp = self
            .client
            .tables()
            .get_item(&GetItemReq {
                table_id: self.leases_table,
                key: TableKey {
                    pk: KeyScalar::String(ACTIVE_LEASE_KEY.to_owned()),
                    sk: None,
                },
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            })
            .map_err(|e| format!("failed to read _gamja.autopilot.leases: {e}"))?;
        resp.item.as_ref().map(decode_lease_item).transpose()
    }

    fn put_lease_cas(
        &self,
        record: &ReplicaLeaseRecord,
        condition: ConditionExpr,
    ) -> std::result::Result<bool, String> {
        let req = PutItemReq {
            table_id: self.leases_table,
            item: encode_lease_item(record),
            condition: Some(condition),
            return_values: ReturnValues::None,
        };
        match self.client.tables().put_item(&req) {
            Ok(_) => Ok(true),
            Err(Error::Conflict(_)) => Ok(false),
            Err(err) => Err(format!(
                "failed to CAS-write _gamja.autopilot.leases: {err}"
            )),
        }
    }

    /// Verification never renews an expired lease or extends a pending attempt.
    pub fn verify_lease_at(&self, at_ms: u64) -> std::result::Result<u64, String> {
        self.active_lease(at_ms).map(|lease| lease.fence_epoch)
    }

    fn active_lease(&self, at_ms: u64) -> std::result::Result<ReplicaLeaseRecord, String> {
        let epoch = self
            .usable_epoch()
            .ok_or("autopilot does not hold the active leader lease")?;
        if let Some(rec) = self.read_lease()?
            && rec.holder_id == self.holder_id
            && rec.fence_epoch == epoch
            && rec.expires_at_ms > at_ms
            && rec.policy_init_epoch != 0
        {
            return Ok(rec);
        }
        let mut held = self.held_epoch.lock();
        if held.is_some_and(|value| value.get() == epoch) {
            *held = None;
        }
        Err("autopilot lease expired or fenced".into())
    }

    /// Release the lease cleanly during graceful shutdown when still owned by this replica.
    pub fn release_lease(&self) -> std::result::Result<(), String> {
        let Some(my_epoch) = self.held_epoch() else {
            return Ok(());
        };
        if let Some(mut rec) = self.read_lease()?
            && rec.holder_id == self.holder_id
            && rec.fence_epoch == my_epoch
        {
            rec.expires_at_ms = 0;
            let cond = self.owned_lease_condition(my_epoch);
            self.put_lease_cas(&rec, cond)?;
        }
        *self.held_epoch.lock() = None;
        Ok(())
    }

    /// Load the last durably persisted outbox sequence cursor from `_gamja.autopilot.state`.
    pub fn load_outbox_cursor(&self) -> std::result::Result<Option<u64>, String> {
        self.read_state(CURSOR_STATE_KEY)?
            .map(|item| {
                Self::revision(&item)?;
                parse_u64_attr(&item, "last_seq")
            })
            .transpose()
    }

    fn read_state(&self, key: &str) -> std::result::Result<Option<Item>, String> {
        let resp = self
            .client
            .tables()
            .get_item(&GetItemReq {
                table_id: self.state_table,
                key: TableKey {
                    pk: KeyScalar::String(key.to_owned()),
                    sk: None,
                },
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            })
            .map_err(|e| format!("failed to read autopilot {key}: {e}"))?;
        Ok(resp.item)
    }

    pub fn audit_mirror_diagnostics(&self) -> AuditMirrorDiagnostics {
        *self.audit_mirror.lock()
    }

    fn sync_audit_entries<'a>(
        &self,
        entries: impl DoubleEndedIterator<Item = &'a AuditEntry> + Clone,
    ) {
        let (Some(first), Some(last)) = (entries.clone().next(), entries.clone().next_back())
        else {
            return;
        };
        // Serialize retries per store so an older save cannot regress progress.
        let mut mirror = self.audit_mirror.lock();
        let mut through = mirror.head - mirror.lag;
        let anchor = first.seq.saturating_sub(1);
        if anchor > through {
            // A newly opened store cannot infer prior replicas' mirror history.
            if mirror.head != 0 {
                mirror.last_evicted = Some((through + 1, anchor));
            }
            through = anchor;
        }
        mirror.head = mirror.head.max(last.seq);
        for entry in entries {
            if entry.seq <= through {
                continue;
            }
            if entry.seq != through + 1 {
                break;
            }
            let Ok(payload) = serde_json::to_vec(entry) else {
                break;
            };
            let item = BTreeMap::from([
                (
                    AUDIT_PK_ATTR.to_owned(),
                    AttributeValue::S(DEFAULT_AUDIT_STREAM.to_owned()),
                ),
                (
                    AUDIT_SK_ATTR.to_owned(),
                    AttributeValue::N(entry.seq.to_string()),
                ),
                ("payload".to_owned(), AttributeValue::B(payload)),
                (
                    "timestamp_ms".to_owned(),
                    AttributeValue::N(entry.timestamp_ms.to_string()),
                ),
            ]);
            if self
                .client
                .tables()
                .put_item(&PutItemReq {
                    table_id: self.audit_table,
                    condition: Some(ConditionExpr {
                        expression: "attribute_not_exists(stream_key) OR payload = :payload".into(),
                        expr_attr_names: BTreeMap::new(),
                        expr_attr_values: BTreeMap::from([(
                            ":payload".into(),
                            item["payload"].clone(),
                        )]),
                    }),
                    item,
                    return_values: ReturnValues::None,
                })
                .is_err()
            {
                break;
            }
            through = entry.seq;
            mirror.last_confirmed = through;
        }
        mirror.lag = mirror.head - through;
    }
}

impl AutopilotDurabilityPort for PlatformTableAutopilotStore {
    fn held_epoch(&self) -> Option<u64> {
        self.held_epoch()
    }

    fn load_mode(&self) -> std::result::Result<Option<Tier2ApprovalMode>, String> {
        self.read_policy().map_err(|err| err.to_string())
    }

    fn save_mode(&self, mode: Tier2ApprovalMode) -> std::result::Result<(), String> {
        self.save_policy(mode)
    }

    fn load_engine_state(
        &self,
    ) -> std::result::Result<Option<(u64, PersistedEngineState)>, String> {
        let Some(item) = self.read_state(ENGINE_STATE_KEY)? else {
            return Ok(None);
        };
        let revision = Self::revision(&item)?;
        self.restore_records(&item, revision)
            .map(|state| Some((revision, state)))
    }

    fn commit_engine(
        &self,
        fence: &CommitFence,
        engine: &crate::AutopilotEngine,
    ) -> std::result::Result<u64, String> {
        self.commit_engine_with_retention(fence, engine)
            .map(|(revision, _)| revision)
    }

    fn commit_engine_with_retention(
        &self,
        fence: &CommitFence,
        engine: &crate::AutopilotEngine,
    ) -> std::result::Result<(u64, usize), String> {
        self.publish_records(
            fence,
            (
                engine.next_card_seq,
                engine.audit.checkpoint(),
                engine.outbox.clone(),
                &engine.asks,
                Some(engine.circuit_breaker().window.clone()),
            ),
            engine.cards.iter().map(records::Source::Shared),
            engine
                .decision
                .prescriptions()
                .iter()
                .map(records::Source::Shared),
            engine.audit.entries().iter(),
        )
    }

    fn reserve_effect(
        &self,
        fence: &CommitFence,
        event: &crate::engine::outbox::Event,
    ) -> std::result::Result<u64, String> {
        self.write_reservation(fence, event)
    }

    fn capture(&self, revision: u64) -> std::result::Result<CommitFence, String> {
        let lease = self.active_lease(now_ms())?;
        let current = self
            .client
            .tables()
            .get_item(&GetItemReq {
                table_id: self.state_table,
                key: TableKey {
                    pk: KeyScalar::String(ENGINE_STATE_KEY.into()),
                    sk: None,
                },
                consistent_read: true,
                projection_expr: Some("revision".into()),
                expr_attr_names: BTreeMap::new(),
            })
            .map_err(|err| err.to_string())?
            .item
            .as_ref()
            .map(Self::revision)
            .transpose()?
            .unwrap_or(0);
        if current != revision {
            return Err("stale autopilot revision".into());
        }
        CommitFence::new(lease, revision)
    }

    fn commit(
        &self,
        fence: &CommitFence,
        write: StateWrite<'_>,
    ) -> std::result::Result<u64, String> {
        self.commit_state(fence, write)
    }

    fn verify_replica_fence(&self) -> std::result::Result<u64, String> {
        self.verify_lease_at(now_ms())
    }
}

fn encode_lease_item(rec: &ReplicaLeaseRecord) -> Item {
    BTreeMap::from([
        (
            LEASE_PK_ATTR.to_owned(),
            AttributeValue::S(ACTIVE_LEASE_KEY.to_owned()),
        ),
        (
            "holder_id".to_owned(),
            AttributeValue::S(rec.holder_id.clone()),
        ),
        (
            "fence_epoch".to_owned(),
            AttributeValue::N(rec.fence_epoch.to_string()),
        ),
        (
            "policy_init_epoch".to_owned(),
            AttributeValue::N(rec.policy_init_epoch.to_string()),
        ),
        (
            "acquired_at_ms".to_owned(),
            AttributeValue::N(rec.acquired_at_ms.to_string()),
        ),
        (
            "expires_at_ms".to_owned(),
            AttributeValue::N(rec.expires_at_ms.to_string()),
        ),
    ])
}

fn decode_lease_item(item: &Item) -> std::result::Result<ReplicaLeaseRecord, String> {
    let holder_id = match item.get("holder_id") {
        Some(AttributeValue::S(s)) => s.clone(),
        _ => return Err("corrupt autopilot lease record: missing holder_id".to_owned()),
    };
    Ok(ReplicaLeaseRecord {
        holder_id,
        fence_epoch: parse_u64_attr(item, "fence_epoch")?,
        policy_init_epoch: parse_u64_attr(item, "policy_init_epoch")?,
        acquired_at_ms: parse_u64_attr(item, "acquired_at_ms")?,
        expires_at_ms: parse_u64_attr(item, "expires_at_ms")?,
    })
}

fn parse_u64_attr(item: &Item, attr: &str) -> std::result::Result<u64, String> {
    match item.get(attr) {
        Some(AttributeValue::N(raw)) => raw
            .parse::<u64>()
            .map_err(|e| format!("corrupt autopilot numeric attr '{attr}': {e}")),
        _ => Err(format!("corrupt autopilot record: missing '{attr}'")),
    }
}

#[cfg(test)]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ApprovalCardStatus, AutopilotConfig, AutopilotEngine, BoxFuture, ClusterBackend,
        PrescriptionStatus, Tier0Tool, Tier1Action, Tier2Action, coalescer::AlertEvent,
        playbooks::ExecutionContext,
    };
    use contracts::{
        events::EventSeverity,
        table::{DeleteItemReq, PutItemResp, ScanReq, TablePort, TableScanPort, TransactWriteReq},
    };
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering as AtomicOrdering},
    };

    enum PolicyFault {
        Delay,
        LoseReply,
    }

    struct ManualClock(AtomicU64);
    impl model::time::Clock for ManualClock {
        fn now_ms(&self) -> u64 {
            self.0.load(Ordering::Acquire)
        }
    }

    /// Thin fault-injection adapter over the canonical `TableEngine` + `volume::Store`.
    struct AutopilotTableFixture {
        _dir: tempfile::TempDir,
        engine: Arc<table::engine::TableEngine>,
        clock: Arc<ManualClock>,
        deny_ask: std::sync::atomic::AtomicBool,
        lose_ack: std::sync::atomic::AtomicBool,
        fail_audit_once: AtomicU64,
        policy_fault: Mutex<Option<PolicyFault>>,
        delayed_policy: Mutex<Option<(TransactWriteReq, u64)>>,
        before_decision: Mutex<Option<Box<dyn FnOnce() + Send>>>,
        before_policy_put: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    }

    impl AutopilotTableFixture {
        fn new() -> Arc<Self> {
            let dir = tempfile::tempdir().expect("tempdir");
            let clock = Arc::new(ManualClock(AtomicU64::new(1)));
            let limits = volume::Limits::default();
            let mut profile = volume::StoreRuntimeProfile::from_limits(&limits);
            profile.decision_clock = Arc::clone(&clock) as Arc<dyn model::time::Clock>;
            let group = volume::device::Group::create_image(
                dir.path().join("autopilot-table.img"),
                32 << 20,
            )
            .expect("create image");
            let store = Arc::new(
                volume::Store::new_with_profile(group, limits, &profile).expect("open store"),
            );
            let slab = Arc::new(contracts::test_support::ContentSlab::default());
            let clk = Arc::clone(&clock);
            let engine = Arc::new(
                table::engine::TableEngine::new(store, slab)
                    .with_clock(Arc::new(move || clk.0.load(Ordering::Acquire))),
            );
            Arc::new(Self {
                _dir: dir,
                engine,
                clock,
                deny_ask: std::sync::atomic::AtomicBool::new(false),
                lose_ack: std::sync::atomic::AtomicBool::new(false),
                fail_audit_once: AtomicU64::new(0),
                policy_fault: Mutex::new(None),
                delayed_policy: Mutex::new(None),
                before_decision: Mutex::new(None),
                before_policy_put: Mutex::new(None),
            })
        }

        fn set_decision_ms(&self, ms: u64) {
            self.clock.0.store(ms, Ordering::Release);
        }

        fn client(self: &Arc<Self>) -> PlatformTableClient {
            PlatformTableClient::new(Arc::clone(self) as Arc<dyn TablePort>, self.engine.clone())
        }

        fn get_state_row(&self, table_id: TableId, pk: &str) -> Option<Item> {
            self.engine
                .get_item(&GetItemReq {
                    table_id,
                    key: TableKey {
                        pk: KeyScalar::String(pk.to_owned()),
                        sk: None,
                    },
                    consistent_read: true,
                    projection_expr: None,
                    expr_attr_names: BTreeMap::new(),
                })
                .expect("get_item")
                .item
        }

        fn put_row(&self, table_id: TableId, item: Item) {
            self.engine
                .put_item(&PutItemReq {
                    table_id,
                    item,
                    condition: None,
                    return_values: ReturnValues::None,
                })
                .expect("put_item");
        }

        fn delete_state_row(&self, table_id: TableId, pk: &str) -> bool {
            let existed = self.get_state_row(table_id, pk).is_some();
            self.engine
                .delete_item(&DeleteItemReq {
                    table_id,
                    key: TableKey {
                        pk: KeyScalar::String(pk.to_owned()),
                        sk: None,
                    },
                    condition: None,
                    return_values: ReturnValues::None,
                })
                .expect("delete_item");
            existed
        }

        fn has_audit_row(&self, audit_table: TableId, stream: &str, seq: u64) -> bool {
            self.engine
                .get_item(&GetItemReq {
                    table_id: audit_table,
                    key: TableKey {
                        pk: KeyScalar::String(stream.to_owned()),
                        sk: Some(KeyScalar::Number(seq.to_string())),
                    },
                    consistent_read: true,
                    projection_expr: None,
                    expr_attr_names: BTreeMap::new(),
                })
                .expect("get_item")
                .item
                .is_some()
        }

        fn state_keys(&self, state_table: TableId) -> std::collections::BTreeSet<String> {
            let mut out = std::collections::BTreeSet::new();
            let mut start = None;
            loop {
                let page = self
                    .engine
                    .scan(&ScanReq {
                        table_id: state_table,
                        index_name: None,
                        filter: None,
                        projection_expr: None,
                        expr_attr_names: BTreeMap::new(),
                        consistent_read: true,
                        limit: contracts::table::MAX_QUERY_LIMIT,
                        exclusive_start_key: start,
                        segment: 0,
                        total_segments: 1,
                    })
                    .expect("scan");
                for item in page.items {
                    if let Some(AttributeValue::S(k)) = item.get(STATE_PK_ATTR) {
                        out.insert(k.clone());
                    }
                }
                match page.last_evaluated_key {
                    Some(k) => start = Some(k),
                    None => break,
                }
            }
            out
        }
    }

    impl contracts::test_support::TestTablePort for AutopilotTableFixture {
        fn delegate(&self) -> Option<&dyn TablePort> {
            Some(self.engine.as_ref())
        }

        fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
            if let Ok(seq) = parse_u64_attr(&req.item, AUDIT_SK_ATTR)
                && self
                    .fail_audit_once
                    .compare_exchange(seq, 0, Ordering::Relaxed, Ordering::Relaxed)
                    .is_ok()
            {
                return Err(Error::backend_message("transient audit failure"));
            }
            self.engine.put_item(req)
        }
    }

    impl TablePort for AutopilotTableFixture {
        contracts::impl_table_port!();
        fn transact_write_before(
            &self,
            req: &contracts::table::TransactWriteReq,
            before: u64,
        ) -> model::Result<()> {
            let contracts::table::TransactWriteAction::Put { item, .. } =
                req.items.last().unwrap().as_ref()
            else {
                panic!()
            };
            let pause = self.before_decision.lock().take();
            if let Some(pause) = pause {
                pause()
            }
            let mut lose_reply = false;
            if item.contains_key("mode") {
                let fault = self.policy_fault.lock().take();
                lose_reply = matches!(fault, Some(PolicyFault::LoseReply));
                if matches!(fault, Some(PolicyFault::Delay)) {
                    *self.delayed_policy.lock() = Some((req.clone(), before));
                    return Err(Error::backend_message("interrupted policy write"));
                }
                let pause = self.before_policy_put.lock().take();
                if let Some(pause) = pause {
                    pause();
                }
            }
            if self.deny_ask.swap(false, Ordering::AcqRel) {
                return Err(Error::backend_message("rejected decision"));
            }
            self.engine.transact_write_before(req, before)?;
            if lose_reply {
                return Err(Error::backend_message("policy reply lost"));
            }
            if self.lose_ack.swap(false, Ordering::AcqRel) {
                return Err(Error::backend_message("lost decision acknowledgment"));
            }
            Ok(())
        }
    }

    fn audit_state(start: u64, end: u64) -> PersistedEngineState {
        let mut log = crate::audit::AuditLog::with_max_entries((end - start + 1) as usize);
        for seq in 1..=end {
            log.append(seq, "actor", crate::ActionTier::Tier0ReadOnly, "op", "ok");
        }
        PersistedEngineState {
            audit_entries: log.entries().iter().cloned().collect(),
            audit_checkpoint: log.checkpoint(),
            ..Default::default()
        }
    }

    fn replica(
        table: &Arc<AutopilotTableFixture>,
        id: &str,
        mode: Tier2ApprovalMode,
    ) -> PlatformTableAutopilotStore {
        PlatformTableAutopilotStore::open(table.client(), id, 1000)
            .unwrap()
            .with_bootstrap_mode(mode)
    }

    #[test]
    fn bootstrap_persists_config_once_and_preserves_operator_selection() {
        use Tier2ApprovalMode::{Advisory, AutoApprove, ManualOnly};
        let table = AutopilotTableFixture::new();
        let a = replica(&table, "a", Advisory);
        let t = now_ms();
        a.try_become_leader(t).unwrap();
        assert_eq!(a.load_mode().unwrap(), Some(Advisory));
        let b = replica(&table, "b", AutoApprove);
        b.try_become_leader(t + 1101).unwrap();
        assert_eq!(b.load_mode().unwrap(), Some(Advisory));
        b.save_mode(ManualOnly).unwrap();
        b.release_lease().unwrap();
        a.try_become_leader(t + 1200).unwrap();
        assert_eq!(a.load_mode().unwrap(), Some(ManualOnly));
    }

    #[test]
    fn verification_never_extends_expiry_and_reacquisition_advances_epoch() {
        let table = AutopilotTableFixture::new();
        let leader = replica(&table, "a", Tier2ApprovalMode::ManualOnly);
        leader.try_become_leader(100).unwrap();
        assert_eq!(leader.verify_lease_at(1099).unwrap(), 1);
        assert!(leader.verify_lease_at(1100).is_err());
        assert_eq!(
            leader.try_become_leader(1100).unwrap(),
            LeaseAcquireOutcome::Leader { fence_epoch: 2 }
        );
    }

    fn commit_snapshot(store: &PlatformTableAutopilotStore, state: &PersistedEngineState) {
        let revision = store.load_engine_state().unwrap().map_or(0, |v| v.0);
        store
            .commit(
                &store.capture(revision).unwrap(),
                StateWrite::Snapshot(state),
            )
            .unwrap();
    }

    #[test]
    fn standby_waits_for_policy_and_takes_over_while_first_writer_is_paused() {
        use Tier2ApprovalMode::{AutoApprove, ManualOnly};
        let table = AutopilotTableFixture::new();
        let a = replica(&table, "a", AutoApprove);
        let b = Arc::new(replica(&table, "b", ManualOnly));
        let standby = Arc::clone(&b);
        *table.before_policy_put.lock() = Some(Box::new(move || {
            assert_eq!(
                standby.try_become_leader(1099).unwrap(),
                LeaseAcquireOutcome::PendingPolicy
            );
            assert_eq!(standby.held_epoch(), None);
            assert!(standby.save_mode(AutoApprove).is_err());
            assert_eq!(
                standby.try_become_leader(1101).unwrap(),
                LeaseAcquireOutcome::Leader { fence_epoch: 2 }
            );
        }));
        assert!(a.try_become_leader(100).is_err());
        assert_eq!(a.held_epoch(), None);
        assert_eq!(b.load_mode().unwrap(), Some(ManualOnly));
        assert_eq!(b.read_lease().unwrap().unwrap().policy_init_epoch, 2);
    }

    #[test]
    fn interrupted_bootstrap_can_be_completed_by_successor() {
        use Tier2ApprovalMode::{Advisory, ManualOnly};
        let table = AutopilotTableFixture::new();
        let a = replica(&table, "a", Advisory);
        *table.policy_fault.lock() = Some(PolicyFault::Delay);
        assert!(a.try_become_leader(100).is_err());
        assert_eq!(a.held_epoch(), None);
        assert_eq!(a.read_lease().unwrap().unwrap().policy_init_epoch, 0);
        let b = replica(&table, "b", ManualOnly);
        assert_eq!(
            b.try_become_leader(1101).unwrap(),
            LeaseAcquireOutcome::Leader { fence_epoch: 2 }
        );
        assert_eq!(b.load_mode().unwrap(), Some(ManualOnly));
        assert_eq!(b.read_lease().unwrap().unwrap().policy_init_epoch, 2);
    }

    #[test]
    fn missing_initialized_policy_blocks_auto_approve_on_takeover_and_retry() {
        use Tier2ApprovalMode::{AutoApprove, ManualOnly};
        let table = AutopilotTableFixture::new();
        let a = replica(&table, "a", AutoApprove);
        let t = u64::MAX - 10000;
        a.try_become_leader(t).unwrap();
        a.save_mode(ManualOnly).unwrap();
        assert!(table.delete_state_row(a.state_table, MODE_STATE_KEY));
        let b = replica(&table, "b", AutoApprove);
        assert!(matches!(
            b.try_become_leader(t + 50).unwrap(),
            LeaseAcquireOutcome::Standby { .. }
        ));
        assert!(matches!(b.read_policy(), Err(Error::Corruption(_))));
        a.release_lease().unwrap();
        for at in [t + 100, t + 101] {
            assert!(matches!(b.try_become_leader(at), Err(Error::Corruption(_))));
            assert_eq!(b.held_epoch(), None);
            assert!(b.load_mode().is_err());
            assert!(table.get_state_row(a.state_table, MODE_STATE_KEY).is_none());
        }
    }

    #[test]
    fn malformed_policy_cannot_be_reinitialized() {
        use Tier2ApprovalMode::{AutoApprove, ManualOnly};
        let table = AutopilotTableFixture::new();
        let a = replica(&table, "a", ManualOnly);
        a.try_become_leader(100).unwrap();
        let mut malformed = table.get_state_row(a.state_table, MODE_STATE_KEY).unwrap();
        malformed.insert("mode".into(), AttributeValue::Null);
        table.put_row(a.state_table, malformed);
        let b = replica(&table, "b", AutoApprove);
        assert!(matches!(
            b.try_become_leader(1101),
            Err(Error::Corruption(_))
        ));
        assert_eq!(b.held_epoch(), None);
        assert_eq!(
            table.get_state_row(a.state_table, MODE_STATE_KEY).unwrap()["mode"],
            AttributeValue::Null
        );
    }

    #[test]
    fn takeover_fences_verified_policy_write_before_put() {
        use Tier2ApprovalMode::{AutoApprove, ManualOnly};
        let table = AutopilotTableFixture::new();
        let a = PlatformTableAutopilotStore::open(table.client(), "a", 1000).unwrap();
        let b = Arc::new(PlatformTableAutopilotStore::open(table.client(), "b", 1000).unwrap());
        a.try_become_leader(now_ms()).unwrap();
        a.save_mode(AutoApprove).unwrap();
        let successor = b.clone();
        *table.before_policy_put.lock() = Some(Box::new(move || {
            assert_eq!(
                successor.try_become_leader(now_ms() + 2000).unwrap(),
                LeaseAcquireOutcome::Leader { fence_epoch: 2 }
            );
            assert_eq!(successor.load_mode().unwrap(), Some(AutoApprove));
        }));
        assert!(a.save_mode(ManualOnly).is_err());
        assert_eq!(b.load_mode().unwrap(), Some(AutoApprove));
        b.save_mode(ManualOnly).unwrap();
        assert_eq!(b.load_mode().unwrap(), Some(ManualOnly));
    }

    #[test]
    fn takeover_cannot_restore_selection_over_a_concurrent_acknowledged_write() {
        use Tier2ApprovalMode::{AutoApprove, ManualOnly};
        let table = AutopilotTableFixture::new();
        let a = PlatformTableAutopilotStore::open(table.client(), "a", 1000).unwrap();
        let b = Arc::new(PlatformTableAutopilotStore::open(table.client(), "b", 1000).unwrap());
        a.try_become_leader(now_ms()).unwrap();
        a.save_mode(AutoApprove).unwrap();
        // The verified writer lands between B's read and CAS. Simulate the
        // already verified put at the table boundary without scheduling sleeps.
        let verified = a.verify_lease_at(now_ms()).unwrap();
        let mock = table.clone();
        *table.before_policy_put.lock() = Some(Box::new(move || {
            let mut row = mock.get_state_row(a.state_table, MODE_STATE_KEY).unwrap();
            assert_eq!(parse_u64_attr(&row, "fence_epoch").unwrap(), verified);
            row.insert("mode".into(), AttributeValue::S(ManualOnly.to_string()));
            mock.put_row(a.state_table, row);
        }));
        assert!(b.try_become_leader(now_ms() + 2000).is_err());
        assert_eq!(b.held_epoch(), None);
        b.try_become_leader(now_ms() + 2001).unwrap();
        assert_eq!(b.load_mode().unwrap(), Some(ManualOnly));
    }

    #[test]
    fn audit_mirror_retries_from_first_failed_put_without_failing_snapshot() {
        let mock = AutopilotTableFixture::new();
        let store = PlatformTableAutopilotStore::open(mock.client(), "ap", 1000).unwrap();
        store.try_become_leader(now_ms()).unwrap();
        let state = audit_state(1, 3);
        let mirrored = |seq| mock.has_audit_row(store.audit_table, DEFAULT_AUDIT_STREAM, seq);
        mock.fail_audit_once.store(2, Ordering::Relaxed);
        commit_snapshot(&store, &state);
        assert_eq!(store.load_engine_state().unwrap(), Some((1, state.clone())));
        assert!(mirrored(1) && !mirrored(2) && !mirrored(3));
        assert_eq!(
            store.audit_mirror_diagnostics(),
            AuditMirrorDiagnostics {
                head: 3,
                last_confirmed: 1,
                lag: 2,
                last_evicted: None,
            }
        );

        mock.fail_audit_once.store(1, Ordering::Relaxed);
        commit_snapshot(&store, &state);
        assert!((1..=3).all(mirrored));
        assert_eq!(mock.fail_audit_once.load(Ordering::Relaxed), 1);
        assert_eq!(
            store.audit_mirror_diagnostics(),
            AuditMirrorDiagnostics {
                head: 3,
                last_confirmed: 3,
                lag: 0,
                last_evicted: None,
            }
        );
    }

    #[test]
    fn audit_mirror_reports_eviction_even_if_first_retained_put_fails() {
        let mock = AutopilotTableFixture::new();
        let store = PlatformTableAutopilotStore::open(mock.client(), "ap", 1000).unwrap();
        store.try_become_leader(now_ms()).unwrap();
        mock.fail_audit_once.store(1, Ordering::Relaxed);
        commit_snapshot(&store, &audit_state(1, 3));
        let state = audit_state(3, 5);
        mock.fail_audit_once.store(3, Ordering::Relaxed);
        commit_snapshot(&store, &state);
        assert_eq!(
            store.audit_mirror_diagnostics(),
            AuditMirrorDiagnostics {
                head: 5,
                last_confirmed: 0,
                lag: 3,
                last_evicted: Some((1, 2)),
            }
        );
        commit_snapshot(&store, &state);
        store.sync_audit_entries([].iter());
        commit_snapshot(&store, &audit_state(4, 6));
        assert_eq!(
            store.audit_mirror_diagnostics(),
            AuditMirrorDiagnostics {
                head: 6,
                last_confirmed: 6,
                lag: 0,
                last_evicted: Some((1, 2)),
            }
        );
    }

    #[test]
    fn a6_platform_store_cas_lease_fences_standby_and_stale_leader_and_persists_cursor() {
        let mock = AutopilotTableFixture::new();
        let r1 = PlatformTableAutopilotStore::open(mock.client(), "replica-1", 1_000).unwrap();
        let r2 = PlatformTableAutopilotStore::open(mock.client(), "replica-2", 1_000).unwrap();

        let at = now_ms();
        r1.try_become_leader(at).unwrap();
        assert!(matches!(
            r2.try_become_leader(at).unwrap(),
            LeaseAcquireOutcome::Standby { .. }
        ));
        assert!(r2.capture_cursor(None).is_err());
        let first = r1.capture_cursor(None).unwrap();
        r1.commit(&first, StateWrite::Cursor(42)).unwrap();
        let stale = r1.capture_cursor(Some(42)).unwrap();
        assert_eq!(
            r2.try_become_leader(at + 1000).unwrap(),
            LeaseAcquireOutcome::Leader { fence_epoch: 2 }
        );
        assert!(r1.commit(&stale, StateWrite::Cursor(43)).is_err());
        assert_eq!(r2.load_outbox_cursor().unwrap(), Some(42));
    }

    struct MidRpcInspectBackend {
        store: Arc<PlatformTableAutopilotStore>,
        calls: AtomicUsize,
        captured_status_mid_rpc: Mutex<Option<ApprovalCardStatus>>,
        captured_rx_mid_rpc: Mutex<Option<PrescriptionStatus>>,
        takeover: Option<Arc<PlatformTableAutopilotStore>>,
    }

    impl ClusterBackend for MidRpcInspectBackend {
        fn execute_tier0<'a>(
            &'a self,
            _: &'a Tier0Tool,
        ) -> BoxFuture<'a, std::result::Result<serde_json::Value, String>> {
            Box::pin(async { Ok(serde_json::json!({})) })
        }

        fn execute_tier1<'a>(
            &'a self,
            _: &'a Tier1Action,
            _: &'a crate::playbooks::ExecutionContext,
        ) -> BoxFuture<'a, std::result::Result<serde_json::Value, String>> {
            Box::pin(async { Ok(serde_json::json!({})) })
        }

        fn execute_tier2_approved<'a>(
            &'a self,
            _: &'a Tier2Action,
            _: &'a crate::playbooks::ExecutionContext,
        ) -> BoxFuture<'a, std::result::Result<serde_json::Value, String>> {
            Box::pin(async move {
                self.calls.fetch_add(1, AtomicOrdering::AcqRel);
                let persisted = self.store.load_engine_state().unwrap().unwrap().1;
                *self.captured_status_mid_rpc.lock() = persisted.cards.first().map(|c| c.status);
                *self.captured_rx_mid_rpc.lock() =
                    persisted.prescriptions.first().map(|p| p.status);
                if let Some(next) = &self.takeover {
                    next.try_become_leader(self.store.read_lease().unwrap().unwrap().expires_at_ms)
                        .unwrap();
                    return Ok(serde_json::json!({}));
                }
                Err("simulated crash / connection drop mid-RPC".to_owned())
            })
        }
    }

    #[tokio::test]
    async fn a24_in_flight_ticket_persisted_before_tier2_rpc_prevents_reexecution_after_crash() {
        let mock = AutopilotTableFixture::new();
        let store1 =
            Arc::new(PlatformTableAutopilotStore::open(mock.client(), "ap-1", 10_000).unwrap());
        assert_eq!(
            store1.try_become_leader(now_ms()).unwrap(),
            LeaseAcquireOutcome::Leader { fence_epoch: 1 }
        );
        let backend = Arc::new(MidRpcInspectBackend {
            store: Arc::clone(&store1),
            calls: AtomicUsize::new(0),
            captured_status_mid_rpc: Mutex::new(None),
            captured_rx_mid_rpc: Mutex::new(None),
            takeover: None,
        });
        let mut eng = AutopilotEngine::with_durability(
            AutopilotConfig::default(),
            backend.clone(),
            store1.clone(),
        )
        .unwrap();

        let eval = eng
            .decide_now(AlertEvent {
                event_id: "a24-evt".into(),
                cluster: "prod".into(),
                zone: "az-a".into(),
                subject: "node-01".into(),
                event_type: "io.gamja.cluster.node_degraded".into(),
                severity: EventSeverity::Critical,
                timestamp_ms: 1_700_000_000_000,
                summary: "node-01 degraded".into(),
                details: serde_json::json!({ "offline_nodes": 1 }),
            })
            .await
            .unwrap();
        let card_id = eval.blocked_cards[0].card_id.clone();

        let err = eng
            .approve_card(&card_id, "sre-alice", 1_700_000_001_000)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("simulated crash"));
        assert_eq!(backend.calls.load(AtomicOrdering::Acquire), 1);
        assert_eq!(
            *backend.captured_status_mid_rpc.lock(),
            Some(ApprovalCardStatus::InFlight)
        );
        assert_eq!(
            *backend.captured_rx_mid_rpc.lock(),
            Some(PrescriptionStatus::InFlight)
        );
        drop(eng);
        store1.release_lease().unwrap();

        // Simulate process restart recovering from `_gamja.autopilot.state`: card stays InFlight.
        let store2 =
            Arc::new(PlatformTableAutopilotStore::open(mock.client(), "ap-2", 10_000).unwrap());
        store2.try_become_leader(now_ms()).unwrap();
        let mut restarted =
            AutopilotEngine::with_durability(AutopilotConfig::default(), backend.clone(), store2)
                .unwrap();
        assert_eq!(
            restarted.approval_cards()[0].status,
            ApprovalCardStatus::InFlight
        );
        assert!(restarted.pending_cards().is_empty());
        assert!(matches!(
            restarted
                .approve_card(&card_id, "sre-alice", 1_700_000_002_000)
                .await,
            Err(crate::AutopilotError::CardAlreadyDecided(_))
        ));
        assert!(matches!(
            restarted.reject_card(&card_id, "sre-alice", "late", 1_700_000_002_000),
            Err(crate::AutopilotError::CardAlreadyDecided(_))
        ));
        assert_eq!(backend.calls.load(AtomicOrdering::Acquire), 1);
    }

    struct NoopBackend;
    impl ClusterBackend for NoopBackend {
        fn execute_tier0<'a>(
            &'a self,
            _: &'a Tier0Tool,
        ) -> BoxFuture<'a, std::result::Result<serde_json::Value, String>> {
            Box::pin(async { Ok(serde_json::json!({ "ok": true })) })
        }
        fn execute_tier1<'a>(
            &'a self,
            _: &'a Tier1Action,
            _: &'a ExecutionContext,
        ) -> BoxFuture<'a, std::result::Result<serde_json::Value, String>> {
            Box::pin(async { Ok(serde_json::json!({ "ok": true })) })
        }
        fn execute_tier2_approved<'a>(
            &'a self,
            _: &'a Tier2Action,
            _: &'a ExecutionContext,
        ) -> BoxFuture<'a, std::result::Result<serde_json::Value, String>> {
            Box::pin(async { Ok(serde_json::json!({ "ok": true })) })
        }
    }

    fn durable_engine(store: &Arc<PlatformTableAutopilotStore>) -> AutopilotEngine {
        AutopilotEngine::with_durability(
            AutopilotConfig::default(),
            Arc::new(NoopBackend),
            store.clone(),
        )
        .unwrap()
    }

    #[test]
    fn ask_response_and_cards_share_one_fenced_commit() {
        use crate::{PreparedAsk, engine::AskOperation};
        let key = |actor: &str, context: Option<&str>| {
            AskOperation::new(Some(actor), Some("id"), "question", context).unwrap()
        };
        let op = key("a", None);
        for assisted in [false, true] {
            let table = AutopilotTableFixture::new();
            let a = Arc::new(replica(&table, "a", Tier2ApprovalMode::ManualOnly));
            let t = u64::MAX - 10000;
            a.try_become_leader(t).unwrap();
            let mut engine = durable_engine(&a);
            let run = |engine: &mut AutopilotEngine, op: AskOperation| {
                engine.require_leader()?;
                if assisted {
                    let completed = engine.test_ask_completion(op);
                    engine.commit_ask(completed)
                } else {
                    engine
                        .prepare_request(op, "question", "dynamic", 1, |_, a| Ok(a))
                        .map(|p| match p {
                            PreparedAsk::Immediate(a) => a,
                            _ => panic!(),
                        })
                }
            };
            table.deny_ask.store(true, Ordering::Release);
            assert!(run(&mut engine, op.clone()).is_err());
            assert!(engine.pending_cards().is_empty());
            assert_eq!(engine.audit_log().head_seq(), None);
            let duplicate = engine.test_ask_completion(op.clone());
            let stale = engine.test_ask_completion(key("b", None));
            table.lose_ack.store(true, Ordering::Release);
            let answer = run(&mut engine, op.clone()).unwrap();
            assert_eq!(answer.blocked_cards.len(), usize::from(assisted));
            assert_eq!(engine.commit_ask(duplicate).unwrap(), answer);
            assert!(engine.commit_ask(stale).is_err());
            let mut restarted = durable_engine(&a);
            assert_eq!(run(&mut restarted, op.clone()).unwrap(), answer);
            assert!(run(&mut restarted, key("a", Some(""))).is_err());
            let fence = restarted.test_ask_completion(key("b", None));
            table.set_decision_ms(t + 1000);
            let b = Arc::new(replica(&table, "b", Tier2ApprovalMode::ManualOnly));
            b.try_become_leader(t + 1000).unwrap();
            assert!(restarted.commit_ask(fence).is_err());
            assert!(run(&mut restarted, op.clone()).is_err());
            let mut successor = durable_engine(&b);
            assert_eq!(run(&mut successor, op.clone()).unwrap(), answer);
            let seq = successor.audit_log().head_seq().unwrap();
            run(&mut successor, key("b", None)).unwrap();
            for _ in 0..2 {
                run(
                    &mut successor,
                    AskOperation::new(None, None, "question", None).unwrap(),
                )
                .unwrap();
            }
            assert_eq!(successor.audit_log().head_seq(), Some(seq + 3));
            assert_eq!(successor.pending_cards().len(), 4 * usize::from(assisted));
        }
    }

    fn incident() -> AlertEvent {
        AlertEvent {
            event_id: "fenced".into(),
            cluster: "prod".into(),
            zone: "az-1".into(),
            subject: "node-1".into(),
            event_type: "io.gamja.cluster.node_degraded".into(),
            severity: EventSeverity::Critical,
            timestamp_ms: 1_700_000_000_000,
            summary: "node degraded".into(),
            details: serde_json::json!({"offline_nodes":1}),
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum Fault {
        Reservation,
        Reply,
        Terminal,
        Cursor,
    }

    struct InspectEffect {
        store: Arc<PlatformTableAutopilotStore>,
        table: Arc<AutopilotTableFixture>,
        calls: AtomicUsize,
        fault: Fault,
    }

    impl ClusterBackend for InspectEffect {
        fn execute_tier0<'a>(
            &'a self,
            _: &'a Tier0Tool,
        ) -> BoxFuture<'a, std::result::Result<serde_json::Value, String>> {
            Box::pin(async { Ok(serde_json::json!({})) })
        }
        fn execute_tier1<'a>(
            &'a self,
            action: &'a Tier1Action,
            _: &'a ExecutionContext,
        ) -> BoxFuture<'a, std::result::Result<serde_json::Value, String>> {
            Box::pin(async move {
                use crate::engine::outbox::Outcome;
                self.calls.fetch_add(1, Ordering::Relaxed);
                let event = self.store.load_engine_state()?.unwrap().1.outbox.unwrap();
                let Outcome::InFlight(records) = event.outcome else {
                    panic!()
                };
                assert_eq!(records.len(), 1);
                assert_eq!(records[0].id, "controller/43/0");
                assert_eq!(&records[0].action, action);
                match self.fault {
                    Fault::Reply => return Err("reply lost".into()),
                    Fault::Terminal => self.table.set_decision_ms(u64::MAX - 9000),
                    _ => {}
                }
                Ok(serde_json::json!({}))
            })
        }
        fn verify_tier1<'a>(
            &'a self,
            _: &'a Tier1Action,
            _: &'a crate::ClusterFeatureVector,
        ) -> BoxFuture<'a, std::result::Result<crate::VerificationCheck, String>> {
            Box::pin(async {
                Ok(crate::VerificationCheck {
                    passed: true,
                    reason: "verified".into(),
                })
            })
        }
        fn execute_tier2_approved<'a>(
            &'a self,
            _: &'a Tier2Action,
            _: &'a ExecutionContext,
        ) -> BoxFuture<'a, std::result::Result<serde_json::Value, String>> {
            panic!()
        }
    }

    #[tokio::test]
    async fn outbox_reservation_survives_every_dispatch_boundary() {
        use crate::engine::outbox::{Effect, Event, Outcome, ReceiptAuthority};
        struct Authority(Vec<Effect>);
        impl ReceiptAuthority for Authority {
            fn confirmed(&self, actor: &str, _: &Event) -> Option<Vec<Effect>> {
                (actor == "authorized").then(|| self.0.clone())
            }
        }
        for fault in [
            Fault::Reservation,
            Fault::Reply,
            Fault::Terminal,
            Fault::Cursor,
        ] {
            let table = AutopilotTableFixture::new();
            let a = Arc::new(replica(&table, "a", Tier2ApprovalMode::ManualOnly));
            let t = u64::MAX - 10000;
            a.try_become_leader(t).unwrap();
            a.commit(&a.capture_cursor(None).unwrap(), StateWrite::Cursor(42))
                .unwrap();
            let backend = Arc::new(InspectEffect {
                store: a.clone(),
                table: table.clone(),
                calls: AtomicUsize::new(0),
                fault,
            });
            let mut engine = AutopilotEngine::with_durability(
                AutopilotConfig::default(),
                backend.clone(),
                a.clone(),
            )
            .unwrap();
            let mut alert = incident();
            alert.details = serde_json::json!({"scrub_lag_pct":90});
            alert.event_type = "io.gamja.scrub".into();
            table
                .lose_ack
                .store(fault == Fault::Reservation, Ordering::Release);
            let result = engine.prepare_event(alert.clone(), Some((42, 43))).await;
            assert_eq!(result.is_ok(), fault == Fault::Cursor, "{fault:?}");
            if fault == Fault::Cursor {
                table.set_decision_ms(t + 1000);
                assert!(
                    a.commit(&a.capture_cursor(Some(42)).unwrap(), StateWrite::Cursor(43))
                        .is_err()
                );
            }
            let b = Arc::new(replica(&table, "b", Tier2ApprovalMode::ManualOnly));
            b.try_become_leader(t + 1000).unwrap();
            let mut successor = AutopilotEngine::with_durability(
                AutopilotConfig::default(),
                backend.clone(),
                b.clone(),
            )
            .unwrap();
            assert_eq!(b.load_outbox_cursor().unwrap(), Some(42));
            assert!(successor.skip_outbox(42, 44, "filtered").is_err());
            if fault != Fault::Cursor {
                assert!(
                    successor
                        .prepare_event(alert, Some((42, 43)))
                        .await
                        .is_err()
                );
                let Outcome::InFlight(receipts) = successor.outbox_event().unwrap().outcome.clone()
                else {
                    panic!()
                };
                let proof = Authority(receipts);
                assert!(successor.reconcile_outbox("unknown", &proof).is_err());
                assert!(
                    successor
                        .reconcile_outbox("authorized", &Authority(vec![]))
                        .is_err()
                );
                assert!(successor.outbox_replay(42, 43).is_err());
                successor.reconcile_outbox("authorized", &proof).unwrap();
                assert_eq!(successor.audit_log().last().unwrap().status, "reconciled");
            }
            assert!(durable_engine(&b).outbox_replay(42, 43).unwrap());
            assert_eq!(
                backend.calls.load(Ordering::Acquire),
                usize::from(fault != Fault::Reservation)
            );
        }
    }

    #[tokio::test]
    async fn failed_event_and_rejection_writes_do_not_suppress_redelivery() {
        let table = AutopilotTableFixture::new();
        let t = u64::MAX - 10000;
        let mut last = String::new();
        for (i, holder) in ["a", "b", "c"].iter().enumerate() {
            let store = Arc::new(replica(&table, holder, Tier2ApprovalMode::ManualOnly));
            let at = t + i as u64 * 1000;
            store.try_become_leader(at).unwrap();
            let mut engine = durable_engine(&store);
            match i {
                0 => {
                    table.set_decision_ms(at + 1000);
                    assert!(
                        engine
                            .prepare_event(incident(), Some((1, 2)))
                            .await
                            .is_err()
                    );
                    assert!(store.load_engine_state().unwrap().is_none());
                }
                1 => {
                    engine
                        .prepare_event(incident(), Some((1, 2)))
                        .await
                        .unwrap();
                    last = engine.pending_cards()[0].card_id.clone();
                    table.set_decision_ms(at + 1000);
                    assert!(engine.reject_card(&last, "op", "no", 1).is_err());
                }
                _ => {
                    assert!(engine.outbox_replay(1, 2).unwrap());
                    assert_eq!(engine.pending_cards()[0].card_id, last);
                }
            }
        }
    }

    #[tokio::test]
    async fn resolved_cards_restore_byte_capacity_oldest_first_across_restart() {
        use ApprovalCardStatus::*;
        let table = AutopilotTableFixture::new();
        let store = Arc::new(replica(&table, "a", Tier2ApprovalMode::ManualOnly));
        store.try_become_leader(u64::MAX - 10000).unwrap();
        let mut template = durable_engine(&store)
            .decide_now(incident())
            .await
            .unwrap()
            .blocked_cards
            .remove(0);
        template.dossier = None;
        template.evidence_summary.clear();
        let mut state = PersistedEngineState {
            next_card_seq: 6,
            ..Default::default()
        };
        // Fill the byte budget with just five protected cards.
        for i in 1..=5 {
            let mut card = template.clone();
            card.card_id = format!("card-{i:06}");
            if i == 2 {
                card.status = InFlight;
            }
            let overhead = serde_json::to_vec(&card).unwrap().len();
            card.evidence_summary = "x".repeat(64 * 1024 * 1024 / 5 - overhead);
            state.cards.push(card);
        }
        commit_snapshot(&store, &state);
        drop(state);
        let mut engine = durable_engine(&store);
        assert!(
            engine
                .decide_now(incident())
                .await
                .unwrap_err()
                .to_string()
                .contains(CAPACITY)
        );
        engine.reject_card("card-000003", "op", "no", 1).unwrap();
        engine.reject_card("card-000004", "op", "no", 2).unwrap();
        engine.decide_now(incident()).await.unwrap();
        let expected = [
            (1, Pending),
            (2, InFlight),
            (4, Rejected),
            (5, Pending),
            (6, Pending),
        ];
        for view in [&engine, &durable_engine(&store)] {
            assert_eq!(view.approval_cards().len(), expected.len());
            for (card, (id, status)) in view.approval_cards().iter().zip(&expected) {
                assert_eq!(card.card_id, format!("card-{id:06}"));
                assert_eq!(&card.status, status);
            }
        }
    }

    #[tokio::test]
    async fn transitioned_card_using_reserve_allows_small_admission() {
        let table = AutopilotTableFixture::new();
        let store = Arc::new(replica(&table, "a", Tier2ApprovalMode::ManualOnly));
        store.try_become_leader(u64::MAX - 10000).unwrap();
        let mut card = durable_engine(&store)
            .decide_now(incident())
            .await
            .unwrap()
            .blocked_cards
            .remove(0);
        card.dossier = None;
        card.evidence_summary.clear();
        let limit = 15 * 1024 * 1024;
        card.evidence_summary = "x".repeat(limit - serde_json::to_vec(&card).unwrap().len());
        commit_snapshot(
            &store,
            &PersistedEngineState {
                cards: vec![card],
                next_card_seq: 2,
                ..Default::default()
            },
        );
        let mut engine = durable_engine(&store);
        engine
            .reject_card("card-000001", "op", "transition into reserve", 1)
            .unwrap();
        let bytes = serde_json::to_vec(&engine.approval_cards()[0])
            .unwrap()
            .len();
        assert!(bytes > limit && bytes <= contracts::table::MAX_PLATFORM_ITEM_BYTES);
        engine.decide_now(incident()).await.unwrap();
        let recovered = durable_engine(&store);
        assert_eq!(recovered.approval_cards().len(), 2);
        assert_eq!(
            recovered.approval_cards()[0].status,
            ApprovalCardStatus::Rejected
        );
        assert_eq!(recovered.pending_cards()[0].card_id, "card-000002");
    }

    #[tokio::test]
    async fn full_pending_backlog_rejects_admission_but_allows_resolution() {
        let table = AutopilotTableFixture::new();
        let store = Arc::new(replica(&table, "a", Tier2ApprovalMode::ManualOnly));
        store.try_become_leader(u64::MAX - 10000).unwrap();
        let mut state = PersistedEngineState::default();
        let mut card = durable_engine(&store)
            .decide_now(incident())
            .await
            .unwrap()
            .blocked_cards
            .remove(0);
        card.dossier = None;
        for i in 1..=crate::MAX_RETAINED_CARDS {
            card.card_id = format!("card-{i:06}");
            state.cards.push(card.clone());
        }
        state.next_card_seq = state.cards.len() as u64 + 1;
        commit_snapshot(&store, &state);
        let mut engine = durable_engine(&store);
        let err = engine.decide_now(incident()).await.unwrap_err();
        assert!(err.to_string().contains(CAPACITY));
        assert_eq!(engine.pending_cards().len(), crate::MAX_RETAINED_CARDS);
        engine
            .reject_card("card-000001", "operator", "dismiss", 1)
            .unwrap();
        engine
            .approve_card("card-000002", "operator", 2)
            .await
            .unwrap();
        let mut recovered = durable_engine(&store);
        assert_eq!(
            recovered.pending_cards().len(),
            crate::MAX_RETAINED_CARDS - 2
        );
        recovered.decide_now(incident()).await.unwrap();
        assert_eq!(
            recovered.pending_cards().len(),
            crate::MAX_RETAINED_CARDS - 1
        );
    }

    #[tokio::test]
    async fn checkpoint_requires_digest_on_restore_reservation_and_publish() {
        use crate::engine::outbox::{Event, Outcome};
        let table = AutopilotTableFixture::new();
        let store = Arc::new(replica(&table, "a", Tier2ApprovalMode::ManualOnly));
        store.try_become_leader(u64::MAX - 10000).unwrap();
        assert!(store.load_engine_state().unwrap().is_none());
        let first = durable_engine(&store).decide_now(incident()).await.unwrap();
        assert_eq!(first.blocked_cards[0].card_id, "card-000001");
        let (revision, state) = store.load_engine_state().unwrap().unwrap();
        let original = table
            .get_state_row(store.state_table, ENGINE_STATE_KEY)
            .unwrap();
        let fence = store.capture(revision).unwrap();
        let event = Event {
            stream: "stream".into(),
            seq: 1,
            outcome: Outcome::InFlight(vec![]),
        };
        for digest in [None, Some(AttributeValue::S("wrong".into()))] {
            let mut invalid = original.clone();
            if let Some(digest) = digest {
                invalid.insert("digest".into(), digest);
            } else {
                invalid.remove("digest");
                invalid.insert(
                    "payload".into(),
                    AttributeValue::B(serde_json::to_vec(&state).unwrap()),
                );
            }
            table.put_row(store.state_table, invalid.clone());
            assert!(store.load_engine_state().unwrap_err().contains("digest"));
            assert!(
                store
                    .reserve_effect(&fence, &event)
                    .unwrap_err()
                    .contains("digest")
            );
            assert!(
                store
                    .commit(&fence, StateWrite::Snapshot(&state))
                    .unwrap_err()
                    .contains("digest")
            );
            assert_eq!(
                table
                    .get_state_row(store.state_table, ENGINE_STATE_KEY)
                    .unwrap(),
                invalid
            );
        }
        table.put_row(store.state_table, original);
        let second = durable_engine(&store).decide_now(incident()).await.unwrap();
        assert_eq!(second.blocked_cards[0].card_id, "card-000002");
        assert_eq!(
            store.load_engine_state().unwrap().unwrap().1.next_card_seq,
            3
        );
    }

    #[tokio::test]
    async fn oversized_backlog_survives_crash_takeover_and_resolution() {
        let table = AutopilotTableFixture::new();
        let a = Arc::new(replica(&table, "a", Tier2ApprovalMode::ManualOnly));
        let t = u64::MAX - 10000;
        a.try_become_leader(t).unwrap();
        let template = durable_engine(&a)
            .decide_now(incident())
            .await
            .unwrap()
            .blocked_cards
            .remove(0);
        let mut state = PersistedEngineState {
            cards: vec![template],
            next_card_seq: 2,
            ..Default::default()
        };
        state.cards[0].evidence_summary = "x".repeat(4 * 1024 * 1024);
        commit_snapshot(&a, &state);
        let stale = a.capture(2).unwrap();
        let committed = state.clone();
        state.cards[0].evidence_summary.push_str("changed");

        table.lose_ack.store(true, Ordering::Release);
        assert!(a.commit(&stale, StateWrite::Snapshot(&state)).is_err());
        assert_eq!(a.load_engine_state().unwrap().unwrap().1, committed);
        assert!(
            table
                .state_keys(a.state_table)
                .iter()
                .any(|k| k.starts_with("record/"))
        );
        let b = Arc::new(replica(&table, "b", Tier2ApprovalMode::ManualOnly));
        b.try_become_leader(t + 1000).unwrap();
        assert!(a.commit(&stale, StateWrite::Snapshot(&state)).is_err());
        let mut backlog = state;
        backlog.cards[0].evidence_summary = "z".repeat(14 * 1024 * 1024);
        let mut other = backlog.cards[0].clone();
        other.card_id = "card-000002".into();
        other.evidence_summary = "y".repeat(3 * 1024 * 1024);
        backlog.cards.push(other);
        backlog.next_card_seq = 3;
        backlog.cards[1].evidence_summary = "y".repeat(15 * 1024 * 1024);
        assert_eq!(
            b.commit(&b.capture(2).unwrap(), StateWrite::Snapshot(&backlog))
                .unwrap_err(),
            CAPACITY
        );
        assert_eq!(b.load_engine_state().unwrap().unwrap().0, 2);
        backlog.cards[1].evidence_summary.truncate(3 * 1024 * 1024);
        assert!(
            serde_json::to_vec(&backlog).unwrap().len() > contracts::table::MAX_PLATFORM_ITEM_BYTES
        );
        let initial = allocation_counter::measure(|| commit_snapshot(&b, &backlog));
        assert_eq!(b.load_engine_state().unwrap().unwrap().1, backlog);
        let c = Arc::new(replica(&table, "c", Tier2ApprovalMode::ManualOnly));
        c.try_become_leader(t + 2000).unwrap();
        let mut engine = durable_engine(&c);
        // Measure the entire public mutation including its fence, checkpoint,
        // transaction, cleanup, and audit mirror. Only the smaller card changes.
        let changed = allocation_counter::measure(|| {
            engine.reject_card("card-000002", "op", "no", 1).unwrap();
        });
        let revision = c.load_engine_state().unwrap().unwrap().0;
        let unchanged = allocation_counter::measure(|| {
            c.commit_engine(&c.capture(revision).unwrap(), &engine)
                .unwrap();
        });
        eprintln!("whole save initial={initial:?} changed={changed:?} unchanged={unchanged:?}");
        assert!(changed.bytes_total < 32 * 1024 * 1024, "{changed:?}");
        assert!(changed.bytes_max < 16 * 1024 * 1024, "{changed:?}");
        assert!(unchanged.bytes_total < 128 * 1024, "{unchanged:?}");
        engine.reload_from_durability().unwrap();
        engine.approve_card("card-000001", "op", 2).await.unwrap();
        let restored = durable_engine(&c);
        assert!(restored.pending_cards().is_empty());
        assert_eq!(
            restored.approval_cards()[0].status,
            ApprovalCardStatus::Approved
        );
        assert_eq!(
            restored.approval_cards()[1].status,
            ApprovalCardStatus::Rejected
        );
        assert_eq!(
            table
                .get_state_row(c.state_table, "engine-staging")
                .unwrap()["payload"],
            AttributeValue::B(b"[]".to_vec())
        );
        let live = PlatformTableAutopilotStore::committed_keys(
            &table
                .get_state_row(c.state_table, ENGINE_STATE_KEY)
                .unwrap(),
        )
        .unwrap();
        let actual = table
            .state_keys(c.state_table)
            .into_iter()
            .filter(|k| k.starts_with("record/"))
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(actual, live, "missing or orphaned chunks after takeover");
        let row = actual.iter().next().unwrap().clone();
        assert!(table.delete_state_row(c.state_table, &row));
        assert!(c.load_engine_state().is_err());
    }

    #[test]
    fn paused_commit_expires_without_takeover_and_renewal_requires_fresh_capture() {
        let table = AutopilotTableFixture::new();
        let store = replica(&table, "a", Tier2ApprovalMode::ManualOnly);
        let t = u64::MAX - 10000;
        store.try_become_leader(t).unwrap();
        let old = store.capture(0).unwrap();
        let state = audit_state(1, 2);
        let clock = table.clone();
        *table.before_decision.lock() = Some(Box::new(move || clock.set_decision_ms(t + 1000)));
        assert!(store.commit(&old, StateWrite::Snapshot(&state)).is_err());
        assert_eq!(store.load_engine_state().unwrap(), None);
        assert_eq!(store.audit_mirror_diagnostics().head, 0);
        assert!(matches!(
            store.try_become_leader(t + 900).unwrap(),
            LeaseAcquireOutcome::Standby { .. }
        ));
        assert_eq!(store.held_epoch(), None);
        assert_eq!(
            store.try_become_leader(t + 1000).unwrap(),
            LeaseAcquireOutcome::Leader { fence_epoch: 2 }
        );
        let stale = store.capture(0).unwrap();
        store.try_become_leader(t + 1600).unwrap();
        assert!(store.commit(&stale, StateWrite::Snapshot(&state)).is_err());
        commit_snapshot(&store, &state);
    }

    #[test]
    fn competing_revisions_and_takeover_before_successor_save_preserve_audit() {
        let table = AutopilotTableFixture::new();
        let a = replica(&table, "a", Tier2ApprovalMode::ManualOnly);
        let b = Arc::new(replica(&table, "b", Tier2ApprovalMode::ManualOnly));
        let t = u64::MAX - 10000;
        a.try_become_leader(t).unwrap();
        let first = a.capture(0).unwrap();
        let second = a.capture(0).unwrap();
        let state = audit_state(1, 2);
        assert_eq!(a.commit(&first, StateWrite::Snapshot(&state)).unwrap(), 1);
        assert!(
            a.commit(&second, StateWrite::Snapshot(&audit_state(1, 3)))
                .is_err()
        );
        let old = a.capture(1).unwrap();
        let next = b.clone();
        *table.before_decision.lock() = Some(Box::new(move || {
            next.try_become_leader(t + 1000).unwrap();
        }));
        assert!(
            a.commit(&old, StateWrite::Snapshot(&audit_state(1, 4)))
                .is_err()
        );
        assert_eq!(b.load_engine_state().unwrap(), Some((1, state)));
        assert_eq!(a.audit_mirror_diagnostics().head, 2);
        assert!(!table.has_audit_row(a.audit_table, DEFAULT_AUDIT_STREAM, 3));
    }

    #[tokio::test]
    async fn lost_ack_after_timely_rejection_recovers_decision_and_chain() {
        let table = AutopilotTableFixture::new();
        let a = Arc::new(replica(&table, "a", Tier2ApprovalMode::ManualOnly));
        let t = u64::MAX - 10000;
        a.try_become_leader(t).unwrap();
        let mut engine = durable_engine(&a);
        let id = engine.decide_now(incident()).await.unwrap().blocked_cards[0]
            .card_id
            .clone();
        let before = engine.audit_log().head_hash().to_owned();
        table.set_decision_ms(t + 999);
        table.lose_ack.store(true, Ordering::Release);
        assert!(engine.reject_card(&id, "operator", "dismiss", 1).is_err());
        assert_eq!(engine.audit_log().head_hash(), before);
        assert_eq!(engine.policy_epoch(), None);
        table.set_decision_ms(t + 1000);
        let b = Arc::new(replica(&table, "b", Tier2ApprovalMode::ManualOnly));
        b.try_become_leader(t + 1000).unwrap();
        let restored = durable_engine(&b);
        assert_eq!(
            restored.approval_cards()[0].status,
            ApprovalCardStatus::Rejected
        );
        assert_ne!(restored.audit_log().head_hash(), before);
        restored.audit_log().verify_chain().unwrap();
        assert_eq!(b.load_engine_state().unwrap().unwrap().0, 2);
    }

    #[tokio::test]
    async fn takeover_during_backend_callback_cannot_publish_approval() {
        for mode in [
            Tier2ApprovalMode::ManualOnly,
            Tier2ApprovalMode::AutoApprove,
        ] {
            let table = AutopilotTableFixture::new();
            let a = Arc::new(replica(&table, "a", mode));
            let b = Arc::new(replica(&table, "b", mode));
            a.try_become_leader(u64::MAX - 10000).unwrap();
            let backend = Arc::new(MidRpcInspectBackend {
                store: a.clone(),
                calls: AtomicUsize::new(0),
                captured_status_mid_rpc: Mutex::default(),
                captured_rx_mid_rpc: Mutex::default(),
                takeover: Some(b.clone()),
            });
            let mut engine =
                AutopilotEngine::with_durability(capped_config(), backend.clone(), a).unwrap();
            if mode == Tier2ApprovalMode::AutoApprove {
                let plan = eligible(&mut engine, "node-1").await;
                assert!(engine.commit_decide(plan.approving_review()).await.is_err());
            } else {
                let id = engine.decide_now(incident()).await.unwrap().blocked_cards[0]
                    .card_id
                    .clone();
                assert!(engine.approve_card(&id, "operator", 1).await.is_err());
            }
            assert_eq!(backend.calls.load(Ordering::Acquire), 1);
            let restored = capped(&b);
            assert_eq!(
                restored.circuit_breaker_status().count,
                u32::from(mode == Tier2ApprovalMode::AutoApprove)
            );
            assert_eq!(
                restored.approval_cards()[0].status,
                ApprovalCardStatus::InFlight
            );
            restored.audit_log().verify_chain().unwrap();
        }
    }

    fn capped_config() -> AutopilotConfig {
        AutopilotConfig {
            api_key: Some(crate::config::SecretString::new("test")),
            tier2_max_auto_approvals_per_hour: 1,
            ..Default::default()
        }
    }

    fn capped(store: &Arc<PlatformTableAutopilotStore>) -> AutopilotEngine {
        AutopilotEngine::with_durability(capped_config(), Arc::new(NoopBackend), store.clone())
            .unwrap()
    }

    async fn eligible(engine: &mut AutopilotEngine, id: &str) -> Box<crate::PendingDecideReview> {
        let mut event = incident();
        event.event_id = id.into();
        event.subject = id.into();
        let crate::PreparedDecide::NeedsTier2Review(plan) =
            engine.prepare_decide(event).await.unwrap()
        else {
            panic!()
        };
        plan
    }

    #[tokio::test]
    async fn last_slot_survives_replay_restart_and_takeover() {
        let table = AutopilotTableFixture::new();
        let a = Arc::new(replica(&table, "a", Tier2ApprovalMode::AutoApprove));
        let t = u64::MAX - 10000;
        a.try_become_leader(t).unwrap();
        let mut engine = capped(&a);
        let first = eligible(&mut engine, "node-1").await;
        let mut rival = capped(&a);
        // Both writers pass validation at the same revision. Let the rival
        // commit its last-slot claim just before the first writer's CAS.
        let duplicate = first.approving_review();
        let runtime = tokio::runtime::Handle::current();
        *table.before_decision.lock() = Some(Box::new(move || {
            let approved =
                std::thread::spawn(move || runtime.block_on(rival.commit_decide(duplicate)))
                    .join()
                    .unwrap()
                    .unwrap();
            assert_eq!(
                approved.blocked_cards[0].status,
                ApprovalCardStatus::Approved
            );
        }));
        assert!(
            engine
                .commit_decide(first.approving_review())
                .await
                .is_err()
        );
        assert_eq!(engine.circuit_breaker_status().count, 0);
        engine.reload_from_durability().unwrap();
        assert!(
            engine
                .commit_decide(first.approving_review())
                .await
                .is_err()
        );
        assert_eq!(engine.circuit_breaker_status().count, 1);
        let mut restarted = capped(&a);
        let second = eligible(&mut restarted, "node-2").await;
        let pending = restarted
            .commit_decide(second.approving_review())
            .await
            .unwrap();
        assert_eq!(pending.blocked_cards[0].status, ApprovalCardStatus::Pending);
        let b = Arc::new(replica(&table, "b", Tier2ApprovalMode::AutoApprove));
        b.try_become_leader(t + 1000).unwrap();
        let mut follower = capped(&b);
        let third = eligible(&mut follower, "node-3").await;
        let pending = follower
            .commit_decide(third.approving_review())
            .await
            .unwrap();
        let card = &pending.blocked_cards[0];
        assert_eq!(card.status, ApprovalCardStatus::Pending);
        assert_eq!(
            card.ai_review.as_ref().unwrap().fallback_reason.as_deref(),
            Some("circuit_breaker_tripped:1/1")
        );
        follower
            .approve_card(&card.card_id, "operator", now_ms())
            .await
            .unwrap();
        assert_eq!(capped(&b).circuit_breaker_status().count, 1);
    }

    #[tokio::test]
    async fn legacy_consumption_is_unknown_until_a_full_window_passes() {
        let table = AutopilotTableFixture::new();
        let a = Arc::new(replica(&table, "a", Tier2ApprovalMode::AutoApprove));
        a.try_become_leader(u64::MAX - 10000).unwrap();
        commit_snapshot(&a, &PersistedEngineState::default());
        let mut engine = capped(&a);
        assert!(engine.circuit_breaker_status().tripped);
        let plan = eligible(&mut engine, "node-1").await;
        let result = engine.commit_decide(plan.approving_review()).await.unwrap();
        assert_eq!(result.blocked_cards[0].status, ApprovalCardStatus::Pending);
        let restarted = capped(&a);
        assert!(restarted.circuit_breaker_status().tripped);
        assert!(
            !restarted
                .circuit_breaker()
                .status(now_ms() + crate::decision::CIRCUIT_BREAKER_WINDOW_MS)
                .tripped
        );
    }

    #[tokio::test]
    async fn reservation_follows_the_fenced_decision_even_on_lost_ack() {
        for lost_ack in [false, true] {
            let table = AutopilotTableFixture::new();
            let a = Arc::new(replica(&table, "a", Tier2ApprovalMode::AutoApprove));
            let t = u64::MAX - 10000;
            a.try_become_leader(t).unwrap();
            let mut engine = capped(&a);
            let plan = eligible(&mut engine, "node-1").await;
            if lost_ack {
                table.lose_ack.store(true, Ordering::Release);
            } else {
                table.set_decision_ms(t + 1000);
            }
            assert!(engine.commit_decide(plan.approving_review()).await.is_err());
            let b = Arc::new(replica(&table, "b", Tier2ApprovalMode::AutoApprove));
            b.try_become_leader(t + 1000).unwrap();
            let recovered = capped(&b);
            assert_eq!(
                recovered.circuit_breaker_status().count,
                u32::from(lost_ack)
            );
            assert_eq!(
                recovered.approval_cards()[0].status,
                if lost_ack {
                    ApprovalCardStatus::InFlight
                } else {
                    ApprovalCardStatus::Pending
                }
            );
        }
    }

    #[tokio::test]
    async fn delayed_review_cannot_follow_same_holder_into_reacquired_epoch() {
        let table = AutopilotTableFixture::new();
        let store = Arc::new(replica(&table, "a", Tier2ApprovalMode::AutoApprove));
        let t = u64::MAX - 10000;
        store.try_become_leader(t).unwrap();
        let cfg = AutopilotConfig {
            api_key: Some(crate::config::SecretString::new("test")),
            ..Default::default()
        };
        let mut engine =
            AutopilotEngine::with_durability(cfg, Arc::new(NoopBackend), store.clone()).unwrap();
        let crate::PreparedDecide::NeedsTier2Review(plan) =
            engine.prepare_decide(incident()).await.unwrap()
        else {
            panic!()
        };
        let committed = store.load_engine_state().unwrap();
        store.try_become_leader(t + 1000).unwrap();
        assert!(
            engine
                .reject_card("card-1", "operator", "later", 1)
                .is_err()
        );
        engine.reload_from_durability().unwrap();
        let completed = plan.execute_review().await;
        assert!(engine.commit_decide(completed).await.is_err());
        assert_eq!(store.load_engine_state().unwrap(), committed);
    }

    #[tokio::test]
    async fn lost_policy_reply_blocks_auto_review_until_same_holder_reacquires_and_reloads() {
        use Tier2ApprovalMode::{AutoApprove, ManualOnly};
        let table = AutopilotTableFixture::new();
        let store = Arc::new(replica(&table, "a", AutoApprove));
        store.try_become_leader(now_ms()).unwrap();
        let mut engine = durable_engine(&store);
        assert_eq!(engine.tier2_approval_mode(), AutoApprove);
        *table.policy_fault.lock() = Some(PolicyFault::LoseReply);
        assert!(engine.set_tier2_approval_mode(ManualOnly).is_err());
        assert_eq!(engine.policy_epoch(), None);
        assert_eq!(engine.tier2_approval_mode(), ManualOnly);
        assert!(store.verify_replica_fence().is_err());
        let alert = AlertEvent {
            event_id: "uncertain-policy".into(),
            cluster: "prod".into(),
            zone: "az-a".into(),
            subject: "node-01".into(),
            event_type: "io.gamja.cluster.node_degraded".into(),
            severity: EventSeverity::Critical,
            timestamp_ms: now_ms(),
            summary: "node degraded".into(),
            details: serde_json::json!({ "offline_nodes": 1 }),
        };
        assert!(engine.decide_now(alert.clone()).await.is_err());
        assert!(engine.approval_cards().is_empty());
        assert!(engine.reload_from_durability().is_err());
        assert!(engine.set_tier2_approval_mode(AutoApprove).is_err());

        assert_eq!(
            store.try_become_leader(now_ms()).unwrap(),
            LeaseAcquireOutcome::Leader { fence_epoch: 2 }
        );
        assert!(engine.set_tier2_approval_mode(AutoApprove).is_err());
        engine.reload_from_durability().unwrap();
        assert_eq!(engine.policy_epoch(), Some(2));
        assert_eq!(engine.tier2_approval_mode(), ManualOnly);
        let decision = engine.decide_now(alert).await.unwrap();
        assert_eq!(
            decision.blocked_cards[0].status,
            ApprovalCardStatus::Pending
        );
        assert!(decision.blocked_cards[0].ai_review.is_none());
        store.release_lease().unwrap();
        let restarted = Arc::new(replica(&table, "b", AutoApprove));
        restarted.try_become_leader(now_ms()).unwrap();
        assert_eq!(durable_engine(&restarted).tier2_approval_mode(), ManualOnly);
    }

    #[test]
    fn delayed_policy_write_cannot_overwrite_later_acknowledged_selection() {
        use Tier2ApprovalMode::{Advisory, AutoApprove, ManualOnly};
        let table = AutopilotTableFixture::new();
        let store = Arc::new(replica(&table, "a", ManualOnly));
        store.try_become_leader(now_ms()).unwrap();
        let mut engine = durable_engine(&store);
        *table.policy_fault.lock() = Some(PolicyFault::Delay);
        assert!(engine.set_tier2_approval_mode(AutoApprove).is_err());
        let delayed = table.delayed_policy.lock().take().unwrap();
        assert!(store.save_mode(Advisory).is_err());
        store.try_become_leader(now_ms()).unwrap();
        engine.reload_from_durability().unwrap();
        assert_eq!(engine.tier2_approval_mode(), ManualOnly);
        engine.set_tier2_approval_mode(Advisory).unwrap();
        assert!(matches!(
            table.transact_write_before(&delayed.0, delayed.1),
            Err(Error::Conflict(_))
        ));
        assert_eq!(store.load_mode().unwrap(), Some(Advisory));
        assert_eq!(engine.tier2_approval_mode(), Advisory);
    }

    #[tokio::test]
    async fn audit_checkpoint_persists_across_eviction_and_rejects_tamper_on_restart() {
        let mock = AutopilotTableFixture::new();
        let store1 =
            Arc::new(PlatformTableAutopilotStore::open(mock.client(), "ap-1", 10_000).unwrap());
        store1.try_become_leader(now_ms()).unwrap();
        let backend = Arc::new(NoopBackend);
        let mut eng = AutopilotEngine::with_durability(
            AutopilotConfig::default(),
            backend.clone(),
            store1.clone(),
        )
        .unwrap();
        eng.set_audit_max_entries(2);

        for i in 1..=5u64 {
            let eval = eng
                .decide_now(AlertEvent {
                    event_id: format!("ev-ckpt-{i}"),
                    cluster: "prod".into(),
                    zone: "az-a".into(),
                    subject: format!("node-{i:02}"),
                    event_type: "io.gamja.cluster.node_degraded".into(),
                    severity: EventSeverity::Critical,
                    timestamp_ms: 1_700_000_000_000 + i * 1_000,
                    summary: format!("node-{i:02} degraded"),
                    details: serde_json::json!({ "offline_nodes": 1 }),
                })
                .await
                .unwrap();
            let card_id = eval.blocked_cards[0].card_id.clone();
            eng.reject_card(&card_id, "sre-alice", "ack", 1_700_000_000_500 + i * 1_000)
                .unwrap();
        }
        let expected_ckpt = eng.audit_log().checkpoint();
        let expected_head = eng.audit_log().head_hash().to_owned();
        let expected_head_seq = eng.audit_log().head_seq();
        assert!(expected_ckpt.evicted_count >= 3);
        assert_eq!(eng.audit_log().len(), 2);
        assert!(eng.audit_log().is_chain_valid());
        drop(eng);
        store1.release_lease().unwrap();

        // Clean restart verifies retained window against persisted AuditCheckpoint.
        let store2 =
            Arc::new(PlatformTableAutopilotStore::open(mock.client(), "ap-2", 10_000).unwrap());
        store2.try_become_leader(now_ms()).unwrap();
        let restarted = AutopilotEngine::with_durability(
            AutopilotConfig::default(),
            backend.clone(),
            store2.clone(),
        )
        .unwrap();
        assert_eq!(restarted.audit_log().checkpoint(), expected_ckpt);
        assert_eq!(restarted.audit_log().head_hash(), expected_head);
        assert_eq!(restarted.audit_log().head_seq(), expected_head_seq);
        assert!(restarted.audit_log().is_chain_valid());
        assert!(restarted.audit_log().verify_chain().is_ok());

        // Tamper the persisted checkpoint anchor_hash and prove restart fails closed.
        let mut tampered_state = store2.load_engine_state().unwrap().unwrap().1;
        tampered_state.audit_checkpoint.anchor_hash[0] ^= 0x01;
        commit_snapshot(&store2, &tampered_state);
        let err = AutopilotEngine::with_durability(AutopilotConfig::default(), backend, store2)
            .err()
            .expect("tampered persisted checkpoint must fail restart");
        assert!(
            err.to_string().contains("corrupt persisted audit log"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn persisted_engine_state_round_trips_and_enforces_required_and_nullable_keys() {
        let mut log = crate::audit::AuditLog::with_max_entries(2);
        for i in 1..=4u64 {
            log.append(
                1_700_000_000_000 + i,
                "autopilot:native",
                crate::policy::ActionTier::Tier0ReadOnly,
                format!("op-{i}"),
                "ok",
            );
        }
        let populated = PersistedEngineState {
            approval_window: Some(crate::decision::review::ApprovalWindow::default()),
            asks: std::collections::VecDeque::new(),
            outbox: None,
            cards: Vec::new(),
            next_card_seq: 7,
            prescriptions: Vec::new(),
            audit_entries: log.entries().iter().cloned().collect(),
            audit_checkpoint: log.checkpoint(),
        };
        for state in [PersistedEngineState::default(), populated] {
            let encoded = serde_json::to_value(&state).unwrap();
            let decoded: PersistedEngineState = serde_json::from_value(encoded).unwrap();
            assert_eq!(decoded, state);
        }

        let base = serde_json::to_value(PersistedEngineState::default()).unwrap();
        for nullable in ["approval_window", "outbox"] {
            assert_eq!(base.get(nullable), Some(&serde_json::Value::Null));
            let mut omitted = base.clone();
            assert_eq!(
                omitted.as_object_mut().unwrap().remove(nullable),
                Some(serde_json::Value::Null)
            );
            assert!(
                serde_json::from_value::<PersistedEngineState>(omitted).is_err(),
                "omitted nullable key {nullable} must fail decode"
            );
        }
        let explicit_nulls: PersistedEngineState = serde_json::from_value(base.clone()).unwrap();
        assert!(explicit_nulls.approval_window.is_none());
        assert!(explicit_nulls.outbox.is_none());

        for non_null in ["asks", "prescriptions", "audit_entries", "audit_checkpoint"] {
            let mut omitted = base.clone();
            assert!(omitted.as_object_mut().unwrap().remove(non_null).is_some());
            assert!(
                serde_json::from_value::<PersistedEngineState>(omitted).is_err(),
                "omitted {non_null} must fail decode"
            );

            let mut null_field = base.clone();
            null_field[non_null] = serde_json::Value::Null;
            assert!(
                serde_json::from_value::<PersistedEngineState>(null_field).is_err(),
                "null {non_null} must fail decode"
            );
        }
    }
}
