//! Standalone COW `volume::Store` persistence for Tier 1 metadata and pending slab shard
//! deletions.

use super::{
    META_KEY, ReplMeta,
    codec::{decode_meta, encode_meta},
};
use crate::WRITE_WAIT;
use contracts::{
    replication::{AuthorityTerm, ReplicaGroupId, ReplicaId},
    storage::{KvDurabilityPort, NoopKvDurabilityPort},
};
use model::{Error, Result};
use std::sync::{Arc, Weak};
use volume::Store;

/// Durable Tier 1 metadata and pending slab shard deletion queue backed by `volume::Store`.
#[derive(Clone)]
pub struct ReplState {
    pub(super) store: Arc<Store>,
    durability: Option<Weak<dyn KvDurabilityPort>>,
}

impl ReplState {
    pub fn new(store: Arc<Store>) -> Self {
        Self {
            store,
            durability: None,
        }
    }

    pub fn with_durability(store: Arc<Store>, durability: Weak<dyn KvDurabilityPort>) -> Self {
        Self {
            store,
            durability: Some(durability),
        }
    }

    pub(super) fn durability(&self) -> Result<Arc<dyn KvDurabilityPort>> {
        let Some(weak) = &self.durability else {
            return Ok(Arc::new(NoopKvDurabilityPort));
        };
        weak.upgrade().ok_or_else(|| {
            Error::OutcomeUnknown(
                "KvDurabilityPort dropped; cannot commit pending shard delete".into(),
            )
        })
    }

    pub fn store(&self) -> &Arc<Store> {
        &self.store
    }

    /// Load durable Tier 1 replica metadata if initialized.
    pub fn load_meta(&self) -> Result<Option<ReplMeta>> {
        let Some(raw) = self.store.get(META_KEY)? else {
            return Ok(None);
        };
        decode_meta(&raw).map(Some)
    }

    /// Initialize Tier 1 metadata if absent, or verify identity and monotonically
    /// advance `current_term` to at least `min_term` in one fsynced COW transaction.
    pub fn ensure_meta(
        &self,
        group: ReplicaGroupId,
        replica: ReplicaId,
        min_term: AuthorityTerm,
    ) -> Result<ReplMeta> {
        group.validate()?;
        replica.validate()?;
        self.store.transaction_wait(WRITE_WAIT, |tx| {
            let (mut meta, fresh) = match tx.get(META_KEY)? {
                Some(raw) => {
                    let existing = decode_meta(&raw)?;
                    if existing.group != group || existing.replica != replica {
                        return Err(Error::Conflict(
                            "Store replication metadata belongs to a different group or replica"
                                .into(),
                        ));
                    }
                    (existing, false)
                }
                None => (
                    ReplMeta {
                        version: ReplMeta::VERSION,
                        group,
                        replica,
                        current_term: min_term,
                        committed_order: 0,
                        committed_term: AuthorityTerm::ZERO,
                        voted_for: None,
                    },
                    true,
                ),
            };
            let changed = meta.observe_term(min_term) || fresh;
            meta.validate()?;
            if changed {
                let encoded = encode_meta(&meta)?;
                tx.put(META_KEY, &encoded)?;
            }
            Ok(meta)
        })
    }

    /// Strictly monotonically advance and durably fsync `current_term`. Never decrements.
    pub fn advance_term(&self, new_term: AuthorityTerm) -> Result<ReplMeta> {
        new_term.validate()?;
        self.store.transaction_wait(WRITE_WAIT, |tx| {
            let raw = tx
                .get(META_KEY)?
                .ok_or_else(|| Error::Conflict("replication metadata not initialized".into()))?;
            let mut meta = decode_meta(&raw)?;
            if meta.observe_term(new_term) {
                meta.validate()?;
                let encoded = encode_meta(&meta)?;
                tx.put(META_KEY, &encoded)?;
            }
            Ok(meta)
        })
    }

    /// Durably decide this replica's single vote for `term` in one fsynced COW transaction.
    ///
    /// A strictly higher `term` is adopted first (clearing any earlier vote). The vote is granted
    /// to `candidate` only when `candidate_up_to_date` holds and this replica has not already
    /// granted `term` to a different candidate; re-requests by the same candidate are idempotent.
    /// A stale `term` is never granted. Returns the resulting metadata and the decision.
    pub fn cast_vote(
        &self,
        term: AuthorityTerm,
        candidate: ReplicaId,
        candidate_up_to_date: bool,
    ) -> Result<(ReplMeta, bool)> {
        term.validate()?;
        candidate.validate()?;
        self.store.transaction_wait(WRITE_WAIT, |tx| {
            let raw = tx
                .get(META_KEY)?
                .ok_or_else(|| Error::Conflict("replication metadata not initialized".into()))?;
            let mut meta = decode_meta(&raw)?;
            if term < meta.current_term {
                return Ok((meta, false));
            }
            let mut changed = meta.observe_term(term);
            let granted =
                candidate_up_to_date && meta.voted_for.is_none_or(|voted| voted == candidate);
            if granted && meta.voted_for.is_none() {
                meta.voted_for = Some(candidate);
                changed = true;
            }
            if changed {
                meta.validate()?;
                let encoded = encode_meta(&meta)?;
                tx.put(META_KEY, &encoded)?;
            }
            Ok((meta, granted))
        })
    }

    /// Monotonically advance `current_term`, `committed_order`, and `committed_term`.
    pub fn record_committed(
        &self,
        term: AuthorityTerm,
        committed_order: u64,
        committed_term: AuthorityTerm,
    ) -> Result<ReplMeta> {
        term.validate()?;
        if (committed_order == 0) != (committed_term == AuthorityTerm::ZERO)
            || committed_term > term
        {
            return Err(Error::InvalidArgument(
                "invalid committed cursor or term for replication state".into(),
            ));
        }
        self.store.transaction_wait(WRITE_WAIT, |tx| {
            let raw = tx
                .get(META_KEY)?
                .ok_or_else(|| Error::Conflict("replication metadata not initialized".into()))?;
            let mut meta = decode_meta(&raw)?;
            if term < meta.current_term {
                return Err(Error::Conflict(
                    "cannot record commit under stale authority term".into(),
                ));
            }
            let mut changed = meta.observe_term(term);
            if committed_order > meta.committed_order {
                meta.committed_order = committed_order;
                meta.committed_term = committed_term;
                changed = true;
            }
            meta.validate()?;
            if changed {
                let encoded = encode_meta(&meta)?;
                tx.put(META_KEY, &encoded)?;
            }
            Ok(meta)
        })
    }
}
