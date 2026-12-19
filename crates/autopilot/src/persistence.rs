//! Durable `_gamja.autopilot.*` platform-table state persistence, outbox cursor tracking,
//! and CAS-fenced multi-replica active-passive leader election for Autopilot.

mod acquisition;
mod commit;
mod records;
pub use commit::{CommitFence, StateWrite};
mod policy_fence;

use crate::{
    Tier2ApprovalMode,
    audit::{AuditCheckpoint, AuditEntry},
    decision::DecisionPrescription,
    policy::HumanApprovalCard,
};
use contracts::table::{
    AttributeValue, ConditionExpr, GetItemReq, Item, KeyScalar, PlatformTableClient, PutItemReq,
    ReturnValues, TableId, TableKey, platform_specs::autopilot_platform_table_specs,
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

/// Result of committing engine state. Only pre-publication admission returns
/// [`Self::CapacityExhausted`]; every `Err` is treated as uncertain.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommitOutcome {
    Committed(u64, usize),
    CapacityExhausted,
}

impl CommitOutcome {
    pub(crate) fn capacity_message() -> String {
        "autopilot card capacity exhausted".into()
    }

    pub(crate) fn into_result(self) -> std::result::Result<(u64, usize), String> {
        match self {
            Self::Committed(revision, retained) => Ok((revision, retained)),
            Self::CapacityExhausted => Err(Self::capacity_message()),
        }
    }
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
    #[doc(hidden)]
    fn commit_engine_outcome(
        &self,
        fence: &CommitFence,
        engine: &crate::AutopilotEngine,
    ) -> std::result::Result<CommitOutcome, String> {
        self.commit_engine_with_retention(fence, engine)
            .map(|(revision, retained)| CommitOutcome::Committed(revision, retained))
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
        let mut ids = client
            .ensure_tables(&autopilot_platform_table_specs())?
            .into_iter();
        let mut table = |name| {
            ids.next().ok_or_else(|| {
                Error::backend_message(format!("missing _gamja.autopilot.{name} table id"))
            })
        };
        let (leases_table, state_table, audit_table) =
            (table("leases")?, table("state")?, table("audit")?);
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

    fn get_item(
        &self,
        table_id: TableId,
        key: &str,
        projection: Option<&str>,
    ) -> Result<Option<Item>> {
        self.client
            .tables()
            .get_item(&GetItemReq {
                table_id,
                key: TableKey {
                    pk: KeyScalar::String(key.to_owned()),
                    sk: None,
                },
                consistent_read: true,
                projection_expr: projection.map(str::to_owned),
                expr_attr_names: BTreeMap::new(),
            })
            .map(|resp| resp.item)
    }

    fn read_lease(&self) -> std::result::Result<Option<ReplicaLeaseRecord>, String> {
        self.get_item(self.leases_table, ACTIVE_LEASE_KEY, None)
            .map_err(|e| format!("failed to read _gamja.autopilot.leases: {e}"))?
            .as_ref()
            .map(decode_lease_item)
            .transpose()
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
        self.get_item(self.state_table, key, None)
            .map_err(|e| format!("failed to read autopilot {key}: {e}"))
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
        self.commit_engine_outcome(fence, engine)?.into_result()
    }

    fn commit_engine_outcome(
        &self,
        fence: &CommitFence,
        engine: &crate::AutopilotEngine,
    ) -> std::result::Result<CommitOutcome, String> {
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
            .get_item(self.state_table, ENGINE_STATE_KEY, Some("revision"))
            .map_err(|err| err.to_string())?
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
