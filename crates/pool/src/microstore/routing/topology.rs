//! Immutable shard topology snapshot and BLAKE3 rendezvous selector.
#![forbid(unsafe_code)]

use crate::microstore::MicroStoreShard;
use model::{DatasetId, Error, Result};
use std::{collections::HashMap, sync::Arc};

const DATASET_ROUTE_DOMAIN: &[u8] = b"gamja/microstore/dataset/v1";
const KEY_ROUTE_DOMAIN: &[u8] = b"gamja/microstore/key/v1";

/// Immutable atomic snapshot of mounted shards and durable route pins published via `ArcSwap`.
#[derive(Clone)]
pub(crate) struct RouterTopology {
    pub(crate) shards: Vec<Arc<MicroStoreShard>>,
    // Sorted slots keep maintenance cursors stable across mount order changes
    // without changing the disk order observed by other consumers.
    pub(super) by_id: Arc<[usize]>,
    pub(crate) dataset_routes: HashMap<DatasetId, u32>,
    pub(crate) key_routes: HashMap<Vec<u8>, u32>,
}

impl RouterTopology {
    pub(crate) fn new(
        shards: Vec<Arc<MicroStoreShard>>,
        dataset_routes: HashMap<DatasetId, u32>,
        key_routes: HashMap<Vec<u8>, u32>,
    ) -> Self {
        let mut slots: Vec<_> = (0..shards.len()).collect();
        slots.sort_unstable_by_key(|&slot| shards[slot].shard_id);
        Self {
            by_id: slots.into(),
            shards,
            dataset_routes,
            key_routes,
        }
    }

    pub(crate) fn total_pins(&self) -> usize {
        self.dataset_routes.len() + self.key_routes.len()
    }

    pub(crate) fn shard_by_id(&self, shard_id: u32) -> Option<Arc<MicroStoreShard>> {
        self.position(shard_id)
            .map(|i| Arc::clone(&self.shards[self.by_id[i]]))
    }

    pub(super) fn pinned_shard(&self, shard_id: u32) -> Result<Arc<MicroStoreShard>> {
        self.shard_by_id(shard_id).ok_or_else(|| {
            Error::Conflict(format!("pinned micro-store shard {shard_id} is not mounted").into())
        })
    }

    pub(super) fn position(&self, id: u32) -> Option<usize> {
        self.by_id
            .binary_search_by_key(&id, |&slot| self.shards[slot].shard_id)
            .ok()
    }

    pub(crate) fn resolve_dataset(&self, id: DatasetId) -> Arc<MicroStoreShard> {
        let pin = self.dataset_routes.get(&id).copied();
        self.resolve(pin, DATASET_ROUTE_DOMAIN, &id.0.to_be_bytes())
    }

    pub(crate) fn resolve_key(&self, key: &[u8]) -> Arc<MicroStoreShard> {
        self.resolve(self.key_routes.get(key).copied(), KEY_ROUTE_DOMAIN, key)
    }

    pub(crate) fn resolve_dataset_healthy(&self, id: DatasetId) -> Result<Arc<MicroStoreShard>> {
        let pin = self.dataset_routes.get(&id).copied();
        self.resolve_healthy(pin, DATASET_ROUTE_DOMAIN, &id.0.to_be_bytes())
    }

    pub(crate) fn resolve_key_healthy(&self, key: &[u8]) -> Result<Arc<MicroStoreShard>> {
        self.resolve_healthy(self.key_routes.get(key).copied(), KEY_ROUTE_DOMAIN, key)
    }

    fn resolve(&self, pinned: Option<u32>, domain: &[u8], key: &[u8]) -> Arc<MicroStoreShard> {
        debug_assert!(!self.shards.is_empty());
        pinned
            .and_then(|shard_id| self.shard_by_id(shard_id))
            .or_else(|| rendezvous_select(self.shards.iter(), domain, key))
            .unwrap_or_else(|| Arc::clone(&self.shards[0]))
    }

    fn resolve_healthy(
        &self,
        pin: Option<u32>,
        domain: &[u8],
        key: &[u8],
    ) -> Result<Arc<MicroStoreShard>> {
        if let Some(shard_id) = pin {
            return self.resolve_pinned_healthy(shard_id);
        }
        rendezvous_select(self.shards.iter().filter(|s| !s.is_fenced()), domain, key).ok_or_else(
            || Error::ResourceExhausted("all local micro-store shards are fenced".into()),
        )
    }

    pub(super) fn resolve_pinned_healthy(&self, shard_id: u32) -> Result<Arc<MicroStoreShard>> {
        let shard = self.pinned_shard(shard_id)?;
        shard.check_healthy()?;
        Ok(shard)
    }
}

fn rendezvous_select<'a>(
    shards: impl Iterator<Item = &'a Arc<MicroStoreShard>>,
    domain: &[u8],
    key: &[u8],
) -> Option<Arc<MicroStoreShard>> {
    let mut best: Option<(u64, u32, &'a Arc<MicroStoreShard>)> = None;
    for shard in shards {
        let mut hasher = blake3::Hasher::new();
        hasher.update(domain);
        hasher.update(&shard.shard_id.to_be_bytes());
        hasher.update(key);
        let digest = hasher.finalize();
        let [b0, b1, b2, b3, b4, b5, b6, b7, ..] = *digest.as_bytes();
        let score = u64::from_be_bytes([b0, b1, b2, b3, b4, b5, b6, b7]);
        let rank = (score, shard.shard_id);
        if best.is_none_or(|(bs, bi, _)| rank > (bs, bi)) {
            best = Some((score, shard.shard_id, shard));
        }
    }
    best.map(|(_, _, shard)| Arc::clone(shard))
}
