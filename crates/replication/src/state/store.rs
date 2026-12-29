//! Standalone COW `volume::Store` persistence for Tier 1 metadata.

use super::{
    META_KEY, ReplMeta,
    codec::{decode_meta, encode_meta},
};
use crate::WRITE_WAIT;
use contracts::replication::{AuthorityTerm, Configuration, Member, ReplicaGroupId, ReplicaId};
use model::{Error, Result};
use std::sync::Arc;
use volume::Store;

/// Immutable canonical membership row and its digest.
pub(crate) struct Installed {
    pub config: Arc<Configuration>,
    bytes: Vec<u8>,
    id: [u8; 32],
}
impl Installed {
    pub fn new(config: Configuration) -> Result<Self> {
        let bytes = config.encode()?;
        Ok(Self::from_row(config, bytes))
    }
    fn from_row(config: Configuration, bytes: Vec<u8>) -> Self {
        Self {
            config: Arc::new(config),
            id: model::ChunkId::from_bytes(&bytes).0,
            bytes,
        }
    }
    pub fn id(&self) -> [u8; 32] {
        self.id
    }
}
impl std::ops::Deref for Installed {
    type Target = Configuration;
    fn deref(&self) -> &Configuration {
        &self.config
    }
}

struct Verified {
    generation: Option<u64>,
    installed: Arc<Installed>,
}

/// Durable Tier 1 metadata backed by `volume::Store`.
#[derive(Clone)]
pub struct ReplState {
    active: Arc<arc_swap::ArcSwapOption<Verified>>,
    pub(super) store: Arc<Store>,
}

impl ReplState {
    pub fn member(&self, replica: ReplicaId) -> Member {
        Member {
            replica,
            store: self.store.block_container().store_id(),
        }
    }
    pub fn configuration(&self) -> Result<Option<Configuration>> {
        Ok(self.installed()?.map(|active| (*active.config).clone()))
    }
    pub(crate) fn installed(&self) -> Result<Option<Arc<Installed>>> {
        self.installed_at(&self.store.snapshot()?)
    }

    pub(crate) fn authority(&self) -> Result<(ReplMeta, Arc<Installed>)> {
        let snapshot = self.store.snapshot()?;
        let meta = Self::meta_at(&snapshot)?
            .ok_or_else(|| Error::conflict("replica metadata not initialized"))?;
        let current = self
            .installed_at(&snapshot)?
            .ok_or_else(|| Error::conflict("no membership"))?;
        Ok((meta, current))
    }

    fn installed_at(&self, snapshot: &volume::Snapshot) -> Result<Option<Arc<Installed>>> {
        // Only the immutable tree is identified by its generation. An overlay
        // replacement or tombstone must be observed even at the same generation.
        let generation = snapshot
            .key_uses_tree(Configuration::KEY)?
            .then(|| snapshot.generation());
        let cached = self.active.load();
        if let Some(hit) = cached.as_ref()
            && generation.is_some()
            && hit.generation == generation
        {
            return Ok(Some(hit.installed.clone()));
        }
        let Some(raw) = snapshot.get(Configuration::KEY)? else {
            return Ok(None);
        };
        let installed = match cached.as_ref() {
            Some(hit) if hit.installed.bytes.as_slice() == raw.as_ref() => hit.installed.clone(),
            _ => Arc::new(Installed::from_row(
                Configuration::decode(&raw)?,
                raw.to_vec(),
            )),
        };
        self.active.store(Some(Arc::new(Verified {
            generation,
            installed: installed.clone(),
        })));
        Ok(Some(installed))
    }
    pub(crate) fn bootstrap(&self, config: &Configuration) -> Result<()> {
        let bytes = config.encode()?;
        self.store.transaction_wait(WRITE_WAIT, |tx| {
            if let Some(raw) = tx.get(Configuration::KEY)? {
                if raw.as_ref() != bytes.as_slice() {
                    return Err(Error::conflict("replication configuration changed"));
                }
                return Ok(());
            }
            tx.put(Configuration::KEY, &bytes)
        })
    }

    pub fn new(store: Arc<Store>) -> Self {
        Self {
            store,
            active: Default::default(),
        }
    }

    pub fn store(&self) -> &Arc<Store> {
        &self.store
    }

    /// Load durable Tier 1 replica metadata if initialized.
    pub fn load_meta(&self) -> Result<Option<ReplMeta>> {
        Self::meta_at(&self.store.snapshot()?)
    }

    fn meta_at(snapshot: &volume::Snapshot) -> Result<Option<ReplMeta>> {
        let Some(raw) = snapshot.get(META_KEY)? else {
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
                        leader: None,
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

    fn update_authority(
        &self,
        change: impl FnOnce(&mut ReplMeta) -> Result<()>,
    ) -> Result<ReplMeta> {
        self.store.transaction_wait(WRITE_WAIT, |tx| {
            let raw = tx
                .get(META_KEY)?
                .ok_or_else(|| Error::conflict("replication metadata not initialized"))?;
            let previous = decode_meta(&raw)?;
            let mut meta = previous;
            change(&mut meta)?;
            if meta != previous {
                tx.put(META_KEY, &encode_meta(&meta)?)?;
            }
            Ok(meta)
        })
    }

    pub fn advance_term(&self, term: AuthorityTerm) -> Result<ReplMeta> {
        term.validate()?;
        self.update_authority(|meta| {
            meta.observe_term(term);
            Ok(())
        })
    }

    pub(crate) fn bind_leader(&self, term: AuthorityTerm, leader: ReplicaId) -> Result<ReplMeta> {
        term.validate()?;
        leader.validate()?;
        self.update_authority(|meta| {
            meta.observe_term(term);
            if meta.current_term != term || meta.leader.is_some_and(|id| id != leader) {
                return Err(Error::conflict("replica follows another leader"));
            }
            meta.leader = Some(leader);
            Ok(())
        })
    }

    pub(crate) fn cast_vote(
        &self,
        request: &contracts::controller::VoteRequest,
        last: contracts::replication::LogCursor,
    ) -> Result<(ReplMeta, bool)> {
        let mut granted = false;
        let meta = self.update_authority(|meta| {
            let decision =
                crate::evaluate_vote_request(meta.current_term, meta.voted_for, last, request);
            meta.observe_term(decision.term);
            granted = decision.granted && meta.leader.is_none_or(|id| id == request.candidate);
            if granted {
                meta.voted_for = decision.voted_for;
            }
            Ok(())
        })?;
        Ok((meta, granted))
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
        self.update_authority(|meta| {
            if term < meta.current_term {
                return Err(Error::Conflict(
                    "cannot record commit under stale authority term".into(),
                ));
            }
            meta.observe_term(term);
            if committed_order > meta.committed_order {
                meta.committed_order = committed_order;
                meta.committed_term = committed_term;
            }
            Ok(())
        })
    }
}
