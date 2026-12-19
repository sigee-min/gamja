//! Canonical stateless Two-Phase Commit (2PC) coordinator SSOT for distributed `TransactWriteItems`.
//!
//! Shared across `apps/gw-table`, `transport::PooledTableClient`, and `apps/agent`'s
//! `MicroStoreTableRouter`. Uses:
//! - Atomic fast path for untokenized single-participant requests.
//! - Durable reservation, terminal decision and per-action acknowledgments.
//! - Bounded `model::exec::global_fanout_pool()` parallel Phase-1 prepare, parallel abort,
//!   and bounded-retry parallel Phase-2 commit.

pub mod decision;
mod phases;

pub use phases::PrepareFailure;

use contracts::table::{
    MAX_ITEM_BYTES, PartitionId, TableConflictReason, TableId, TableKey, TablePort, TableSchema,
    TransactId, TransactWriteAction, TransactWriteReq, TransactWriteResp,
    hash_transact_write_req_with_limit, is_partition_moved_error,
};
use model::{Error, Result};

use std::sync::Arc;

/// Resolved participant routing metadata for one item in a `TransactWriteReq`.
pub struct ResolvedTxAction {
    pub group: Option<contracts::replication::ReplicaGroupId>,
    pub index: usize,
    pub table_id: TableId,
    pub partition_id: PartitionId,
    /// Logical atomic-participant group key (e.g. `(table_id, partition_id)` for remote
    /// partitions or `(shard_id, 0)` for co-located `MicroStoreShard`s). When all untokenized actions
    /// share one `participant_key`, the coordinator executes one atomic `transact_write`.
    pub participant_key: (u64, u64),
    pub port: Arc<dyn TablePort>,
}

/// Per-item cancellation classification emitted on definite Phase-1 abort.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tx2pcCancelKind {
    ConditionalCheckFailed,
    TransactionConflict,
    ProvisionedThroughputExceeded,
    ValidationError,
}

impl Tx2pcCancelKind {
    pub const fn for_conflict(reason: TableConflictReason) -> Option<Self> {
        match reason {
            TableConflictReason::ConditionFailed => Some(Self::ConditionalCheckFailed),
            TableConflictReason::TransactionConflict | TableConflictReason::Unavailable => {
                Some(Self::TransactionConflict)
            }
            TableConflictReason::ResourceInUse | TableConflictReason::IdempotencyMismatch => None,
        }
    }
}

/// Index-aligned item cancellation detail from Phase-1 prepare.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tx2pcItemFailure {
    pub index: usize,
    pub kind: Tx2pcCancelKind,
    pub message: String,
}

/// Structured 2PC execution failure preserving exact per-item cancellation reasons for
/// `gamja-gw-table` while cleanly converting into [`model::Error`] for direct callers.
#[derive(Debug)]
pub enum Tx2pcError {
    /// Request failed validation before touching any participant.
    Validation(String),
    /// Single-participant `transact_write` returned a participant error.
    SingleParticipant(Error),
    /// Multi-participant Phase-1 prepare failed and all prepared/indeterminate slots were aborted.
    Canceled {
        total_items: usize,
        failures: Vec<Tx2pcItemFailure>,
    },
    /// Request-level non-cancellation error (e.g. `NotFound`, `Unauthorized`, `IdempotencyMismatch`).
    Request(Error),
    /// Phase-1 or Phase-2 outcome is unknown (participant abort failed, fan-out failed, or commit failed).
    OutcomeUnknown(String),
    /// Internal coordinator or participant worker panic after cleanup.
    Internal(String),
    /// One or more tables returned a stale split-range redirect even after refresh retry.
    PartitionMoved(Vec<TableId>),
}

impl Tx2pcError {
    /// Converts this structured coordinator error into a canonical [`model::Error`].
    pub fn into_model_error(self) -> Error {
        match self {
            Self::Validation(msg) => Error::InvalidArgument(msg.into()),
            Self::SingleParticipant(err) | Self::Request(err) => err,
            Self::Canceled { failures, .. } => {
                if let Some(first) = failures.first() {
                    match first.kind {
                        Tx2pcCancelKind::ValidationError => {
                            Error::InvalidArgument(first.message.clone().into())
                        }
                        Tx2pcCancelKind::ProvisionedThroughputExceeded => {
                            Error::ResourceExhausted(first.message.clone().into())
                        }
                        Tx2pcCancelKind::ConditionalCheckFailed
                        | Tx2pcCancelKind::TransactionConflict => {
                            Error::Conflict(first.message.clone().into())
                        }
                    }
                } else {
                    Error::Conflict("transaction cancelled".into())
                }
            }
            Self::OutcomeUnknown(msg) => Error::outcome_unknown(msg),
            Self::Internal(msg) => Error::backend_message(msg),
            Self::PartitionMoved(_) => Error::Conflict("partition moved during 2PC retry".into()),
        }
    }
}

/// Resolves each [`TransactWriteAction`] to its owning participant [`TablePort`].
pub trait Tx2pcResolver: contracts::table::decision::DecisionPort {
    fn resolve_actions(
        &self,
        req: &TransactWriteReq,
    ) -> std::result::Result<Vec<ResolvedTxAction>, Tx2pcError>;

    fn refresh_directory(&self, _table_id: TableId) {}

    /// Reopen the original prepared partition on its current primary.
    /// Local shard resolvers have no remote primary to refresh.
    fn delivery_port(
        &self,
        _participant: contracts::table::decision::Participant,
        _group: contracts::replication::ReplicaGroupId,
    ) -> Option<Arc<dyn TablePort>> {
        None
    }
}

/// Extracts and validates the primary [`TableKey`] targeted by `action` against `schema`.
pub fn extract_transact_action_key(
    action: &TransactWriteAction,
    schema: &TableSchema,
) -> Result<TableKey> {
    action.validate_with_limit(schema.max_item_bytes())?;
    match action {
        TransactWriteAction::ConditionCheck { key, .. }
        | TransactWriteAction::Update { key, .. }
        | TransactWriteAction::Delete { key, .. } => {
            validate_key_schema(key, schema)?;
            Ok(key.clone())
        }
        TransactWriteAction::Put { item, .. } => TableKey::from_item(item, &schema.key_schema),
    }
}

fn validate_key_schema(key: &TableKey, schema: &TableSchema) -> Result<()> {
    if key.pk.kind() != schema.key_schema.partition_key.kind {
        return Err(Error::InvalidArgument("partition key type mismatch".into()));
    }
    match (&key.sk, &schema.key_schema.sort_key) {
        (Some(sk), Some(expected)) if sk.kind() == expected.kind => Ok(()),
        (None, None) => Ok(()),
        _ => Err(Error::InvalidArgument(
            "sort key missing or type mismatch".into(),
        )),
    }
}

/// Stateless canonical 2PC coordinator shared by all Gamja gateways and routers.
pub struct Table2pcCoordinator;

impl Table2pcCoordinator {
    /// Executes `req` under the standard `400 KiB` DynamoDB user item limit.
    pub fn execute(
        resolver: &dyn Tx2pcResolver,
        req: &TransactWriteReq,
    ) -> std::result::Result<TransactWriteResp, Tx2pcError> {
        Self::execute_with_limit(resolver, req, MAX_ITEM_BYTES)
    }

    /// Executes `req` enforcing `max_item_bytes` (`400 KiB` user / `16 MiB` platform).
    pub fn execute_with_limit(
        resolver: &dyn Tx2pcResolver,
        req: &TransactWriteReq,
        max_item_bytes: usize,
    ) -> std::result::Result<TransactWriteResp, Tx2pcError> {
        req.validate_with_limit(max_item_bytes)
            .map_err(|e| Tx2pcError::Validation(e.to_string()))?;

        Self::execute_with_refresh(
            resolver,
            req,
            base_tx_for_request(req)?,
            max_item_bytes,
            None,
        )
    }

    /// Even a co-located guarded request uses the common reservation here.
    /// Re-routing between attempts cannot move a token into a local fast path.
    pub fn execute_before(
        resolver: &dyn Tx2pcResolver,
        req: &TransactWriteReq,
        limit: usize,
        before_ms: u64,
    ) -> Result<()> {
        req.validate_with_limit(limit)?;
        let (base, digest) =
            contracts::table::decision::guarded_identity_with_limit(req, before_ms, limit)?;
        Self::execute_with_refresh(resolver, req, base, limit, Some((digest, before_ms)))
            .map(drop)
            .map_err(Tx2pcError::into_model_error)
    }

    /// Single-use guarded publication. Refreshes and retries need a new
    /// attempt because an external owner can still hold the old decision ID.
    pub fn publish_before(
        resolver: &dyn Tx2pcResolver,
        req: &TransactWriteReq,
        before_ms: u64,
        limit: usize,
        mut prepare: impl FnMut(&contracts::table::decision::Reservation) -> Result<()>,
    ) -> Result<()> {
        req.validate_with_limit(limit)?;
        let (base, digest) =
            contracts::table::decision::guarded_identity_with_limit(req, before_ms, limit)?;
        let resolved = resolver
            .resolve_actions(req)
            .map_err(Tx2pcError::into_model_error)?;
        if resolved.len() != req.items.len() {
            return Err(Error::outcome_unknown("incomplete publication routes"));
        }
        phases::coordinate(
            resolver,
            &mut phases::Attempt::publication(base),
            digest,
            req,
            &resolved,
            Some(before_ms),
            Some(&mut prepare),
        )
        .map(drop)
        .map_err(Tx2pcError::into_model_error)
    }

    fn execute_with_refresh(
        resolver: &dyn Tx2pcResolver,
        req: &TransactWriteReq,
        base: TransactId,
        limit: usize,
        guarded: Option<([u8; 32], u64)>,
    ) -> std::result::Result<TransactWriteResp, Tx2pcError> {
        // Even a request without a client token has one identity across refreshes.
        let mut attempt = phases::Attempt::initial(base);
        let (mut digest, before_ms) = guarded.unzip();
        let mut execute =
            || Self::execute_once(resolver, req, limit, &mut attempt, &mut digest, before_ms);
        match execute() {
            Err(Tx2pcError::PartitionMoved(tables)) => {
                for tid in tables {
                    resolver.refresh_directory(tid);
                }
                execute()
            }
            result => result,
        }
    }

    fn execute_once(
        resolver: &dyn Tx2pcResolver,
        req: &TransactWriteReq,
        limit: usize,
        attempt: &mut phases::Attempt,
        req_digest: &mut Option<[u8; 32]>,
        commit_before_ms: Option<u64>,
    ) -> std::result::Result<TransactWriteResp, Tx2pcError> {
        let resolved = resolver.resolve_actions(req)?;
        if resolved.len() != req.items.len() {
            return Err(Tx2pcError::Internal(
                "2PC resolver returned mismatched action count".into(),
            ));
        }

        // A split can change a tokenized request from local to distributed or back.
        // Both routes must reserve the same row before any participant can write.
        if req.client_request_token.is_none()
            && attempt.is_initial()
            && resolved
                .iter()
                .all(|r| r.participant_key == resolved[0].participant_key)
        {
            let first = &resolved[0];
            return match first.port.transact_write(req) {
                Ok(resp) => Ok(resp),
                Err(err) if is_partition_moved_error(&err) => {
                    Err(Tx2pcError::PartitionMoved(vec![first.table_id]))
                }
                Err(err) => Err(Tx2pcError::SingleParticipant(err)),
            };
        }

        // A directory refresh reuses the original reservation identity.
        let digest = match *req_digest {
            Some(digest) => digest,
            None => {
                let digest = hash_transact_write_req_with_limit(req, limit).map_err(|e| {
                    Tx2pcError::Validation(format!("invalid transaction payload: {e}"))
                })?;
                *req_digest = Some(digest);
                digest
            }
        };
        phases::coordinate(
            resolver,
            attempt,
            digest,
            req,
            &resolved,
            commit_before_ms,
            None,
        )
    }
}

pub fn base_tx_for_request(req: &TransactWriteReq) -> std::result::Result<TransactId, Tx2pcError> {
    match req.client_request_token.as_deref() {
        Some(token) => Ok(TransactId::from_client_token(token)),
        #[cfg(feature = "object")]
        None => TransactId::random().map_err(Tx2pcError::Request),
        // `contracts::table::TransactId::random` is currently gated under `contracts/object`
        // (outside this issue's write list); fail closed instead of inventing a shadow ID.
        #[cfg(not(feature = "object"))]
        None => Err(Tx2pcError::Request(Error::FeatureNotActive)),
    }
}
