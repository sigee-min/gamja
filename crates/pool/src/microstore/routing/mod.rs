//! Durable MicroStore shard-route pinning SSOT, per-shard identity codec, and pin mutations.
//!
//! Each shard stores its own stable `shard_id` identity ([`SHARD_SELF_KEY`]) and every
//! `(DatasetId -> shard_id)` / `(key -> shard_id)` route pin owned by that shard inside its own
//! self-contained `volume::Store` under [`ROUTE_PREFIX`]. Keeping pins co-located with their
//! owning shard preserves per-disk failure isolation (fencing Shard `0` never blocks writes or
//! new pins on healthy sibling shards) and prevents disk reordering from retargeting saved pins.
//!
//! Canonical lock ordering inside [`MicroStoreRouter`]:
//! `add_lock` -> `route_lock` -> `registered_disks`.
#![forbid(unsafe_code)]

mod backfill;
mod migrate;

pub use migrate::PROJECTION_ROUTE_MIGRATION_KEY;

pub(crate) use backfill::{
    bootstrap_topology_and_routes, discover_unpinned_routes, persist_discovered_routes,
    persist_shard_identities,
};

use super::{MicroStoreRouter, MicroStoreShard};
use contracts::table::TableId;
use model::{
    DatasetId, Error, Result,
    binary::{Endian, Magic, open_sealed_frame, read_u64_be, seal_versioned_frame},
};
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::Duration,
};
use volume::{KvOp, Store};

pub(crate) const DATASET_ROUTE_DOMAIN: &[u8] = b"gamja/microstore/dataset/v1";
pub(crate) const KEY_ROUTE_DOMAIN: &[u8] = b"gamja/microstore/key/v1";

pub(super) const ROUTE_PREFIX: &[u8] = b"\x80pool/microstore/route/v1/";
pub(super) const DATASET_SUBPREFIX: &[u8] = b"\x80pool/microstore/route/v1/d/";
pub(super) const KEY_SUBPREFIX: &[u8] = b"\x80pool/microstore/route/v1/k/";
pub(super) const SHARD_SELF_KEY: &[u8] = b"\x80pool/microstore/shard/v1/self";
const ROUTE_MAGIC: &[u8; 6] = &Magic::PoolMicroStoreRoute.as_6();
const ROUTE_VERSION: u16 = 1;
pub(super) const ROUTE_COMMIT_WAIT: Duration = Duration::from_secs(10);

/// Prefix shared by SQS queue route keys (`b"SQS1\0" || blake3(queue_pk)[..8]`).
pub(super) const SQS_ROUTE_KEY_PREFIX: &[u8; 5] = b"SQS1\0";

/// Prefix shared by projection route keys (`b"\x82pool/proj/v1/id\0" || projection_id`).
///
/// The 17-byte non-ASCII prefix guarantees projection route keys are strictly longer than
/// raw 4-byte RDB, 8-byte Table, 13-byte SQS, and 16-byte Block volume route keys while
/// keeping every validated `ProjectionId` (`<= 128` bytes) within `MAX_ROUTE_KEY_BYTES` (`256`).
pub(super) const PROJECTION_ROUTE_KEY_PREFIX: &[u8; 17] = b"\x82pool/proj/v1/id\0";

/// Maximum number of durable route pins retained per node (bounded memory and KV footprint).
///
/// The pre-namespace bound was 65,536 pins. Every one of those pins could be a shared-width
/// reservation that must retain its raw route and acquire a projection route. Budget for that
/// worst-case doubling, including partially persisted migrations, under the same bound used for
/// loading, recovery/backfill, and new pins.
pub(crate) const MAX_PINNED_ROUTES: usize = 131_072;
/// Maximum byte length of an arbitrary pinned route key.
pub(crate) const MAX_ROUTE_KEY_BYTES: usize = 256;

/// Canonical 13-byte MicroStore route key for an SQS queue (`b"SQS1\0" || blake3(queue_pk)[..8]`).
///
/// Matches the 8-byte `queue_hash` prefix embedded in persisted SQS KV keys (`SQS1\0{m,d}\0<qhash>`)
/// so cold/live expansion backfill recovers legacy queues with persisted messages.
pub fn sqs_queue_route_key(queue_pk: &[u8]) -> [u8; 13] {
    let digest = blake3::hash(queue_pk);
    let mut out = [0u8; 13];
    out[..5].copy_from_slice(SQS_ROUTE_KEY_PREFIX);
    out[5..].copy_from_slice(&digest.as_bytes()[..8]);
    out
}

/// Canonical MicroStore route key for a projection (`b"\x82pool/proj/v1/id\0" || projection_id`).
///
/// Isolates projection route pins and rollback unpins from raw-key consumers (block volumes,
/// tables, RDBs, SQS) in [`MicroStoreRouter`]'s key route map and matches startup/expansion
/// backfill in `discover_unpinned_routes`.
pub fn projection_route_key(projection_id: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(PROJECTION_ROUTE_KEY_PREFIX.len() + projection_id.len());
    out.extend_from_slice(PROJECTION_ROUTE_KEY_PREFIX);
    out.extend_from_slice(projection_id);
    out
}

/// Immutable atomic snapshot of mounted shards and durable route pins published via `ArcSwap`.
#[derive(Clone)]
pub(crate) struct RouterTopology {
    pub(crate) shards: Vec<Arc<MicroStoreShard>>,
    // Sorted slots keep maintenance cursors stable across mount order changes
    // without changing the disk order observed by other consumers.
    by_id: Arc<[usize]>,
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

    fn position(&self, id: u32) -> Option<usize> {
        self.by_id
            .binary_search_by_key(&id, |&slot| self.shards[slot].shard_id)
            .ok()
    }

    pub(crate) fn resolve_dataset(&self, id: DatasetId) -> Arc<MicroStoreShard> {
        debug_assert!(!self.shards.is_empty());
        if let Some(&shard_id) = self.dataset_routes.get(&id)
            && let Some(shard) = self.shard_by_id(shard_id)
        {
            return shard;
        }
        rendezvous_select(
            self.shards.iter(),
            DATASET_ROUTE_DOMAIN,
            &id.0.to_be_bytes(),
        )
        .unwrap_or_else(|| Arc::clone(&self.shards[0]))
    }

    pub(crate) fn resolve_key(&self, key: &[u8]) -> Arc<MicroStoreShard> {
        debug_assert!(!self.shards.is_empty());
        if let Some(&shard_id) = self.key_routes.get(key)
            && let Some(shard) = self.shard_by_id(shard_id)
        {
            return shard;
        }
        rendezvous_select(self.shards.iter(), KEY_ROUTE_DOMAIN, key)
            .unwrap_or_else(|| Arc::clone(&self.shards[0]))
    }

    pub(crate) fn resolve_dataset_healthy(&self, id: DatasetId) -> Result<Arc<MicroStoreShard>> {
        if let Some(&shard_id) = self.dataset_routes.get(&id) {
            return self.resolve_pinned_healthy(shard_id);
        }
        rendezvous_select(
            self.shards.iter().filter(|s| !s.is_fenced()),
            DATASET_ROUTE_DOMAIN,
            &id.0.to_be_bytes(),
        )
        .ok_or_else(|| Error::ResourceExhausted("all local micro-store shards are fenced".into()))
    }

    pub(crate) fn resolve_key_healthy(&self, key: &[u8]) -> Result<Arc<MicroStoreShard>> {
        if let Some(&shard_id) = self.key_routes.get(key) {
            return self.resolve_pinned_healthy(shard_id);
        }
        rendezvous_select(
            self.shards.iter().filter(|s| !s.is_fenced()),
            KEY_ROUTE_DOMAIN,
            key,
        )
        .ok_or_else(|| Error::ResourceExhausted("all local micro-store shards are fenced".into()))
    }

    fn resolve_pinned_healthy(&self, shard_id: u32) -> Result<Arc<MicroStoreShard>> {
        let shard = self.shard_by_id(shard_id).ok_or_else(|| {
            Error::Conflict(format!("pinned micro-store shard {shard_id} is not mounted").into())
        })?;
        shard.check_healthy()?;
        Ok(shard)
    }
}

pub(crate) fn rendezvous_select<'a>(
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

pub(crate) fn encode_route_entry(shard_id: u32) -> Result<Vec<u8>> {
    seal_versioned_frame(ROUTE_MAGIC, ROUTE_VERSION, Endian::Big, 16, |w| {
        w.write_u32_be(shard_id);
        Ok(())
    })
}

pub(crate) fn decode_route_entry(bytes: &[u8]) -> Result<u32> {
    let mut reader = open_sealed_frame(
        bytes,
        ROUTE_MAGIC,
        ROUTE_VERSION,
        Endian::Big,
        "microstore route pin",
    )?;
    let shard_id = reader.read_u32_be()?;
    reader.finish()?;
    Ok(shard_id)
}

pub(crate) fn read_persisted_shard_id(store: &Store) -> Result<Option<u32>> {
    let snap = store.snapshot()?;
    snap.get_with(SHARD_SELF_KEY, decode_route_entry)
}

pub(super) fn dataset_route_kv_key(id: DatasetId) -> Vec<u8> {
    let mut key = Vec::with_capacity(DATASET_SUBPREFIX.len() + 8);
    key.extend_from_slice(DATASET_SUBPREFIX);
    key.extend_from_slice(&id.0.to_be_bytes());
    key
}

pub(super) fn key_route_kv_key(route_key: &[u8]) -> Result<Vec<u8>> {
    if route_key.is_empty() || route_key.len() > MAX_ROUTE_KEY_BYTES {
        return Err(Error::InvalidArgument(
            format!("microstore route key length must be 1..={MAX_ROUTE_KEY_BYTES}").into(),
        ));
    }
    let mut key = Vec::with_capacity(KEY_SUBPREFIX.len() + route_key.len());
    key.extend_from_slice(KEY_SUBPREFIX);
    key.extend_from_slice(route_key);
    Ok(key)
}

pub(crate) struct PersistedRoutes {
    pub(crate) datasets: HashMap<DatasetId, u32>,
    pub(crate) keys: HashMap<Vec<u8>, u32>,
}

/// Load all persisted durable route pins from every mounted shard's backing `Store`.
pub(crate) fn load_persisted_routes(shards: &[Arc<MicroStoreShard>]) -> Result<PersistedRoutes> {
    let mut dataset_routes: HashMap<DatasetId, u32> = HashMap::new();
    let mut key_routes: HashMap<Vec<u8>, u32> = HashMap::new();
    for shard in shards {
        let persisted_self_id = read_persisted_shard_id(&shard.store)?;
        if let Some(self_id) = persisted_self_id
            && self_id != shard.shard_id
        {
            return Err(Error::Corruption(
                format!(
                    "microstore shard {} has mismatched persisted identity {self_id}",
                    shard.shard_id
                )
                .into(),
            ));
        }
        let snap = shard.store.snapshot()?;
        crate::scan::scan_prefix_paged(&snap, ROUTE_PREFIX).visit(|raw_key, raw_value| {
            if persisted_self_id.is_none() {
                return Err(Error::Corruption(
                    format!(
                        "persisted microstore route found on shard {} without persisted shard identity",
                        shard.shard_id
                    )
                    .into(),
                ));
            }
            let shard_id = decode_route_entry(raw_value)?;
            if shard_id != shard.shard_id {
                return Err(Error::Corruption(
                    format!(
                        "persisted microstore route on shard {} targets mismatched shard {shard_id}",
                        shard.shard_id
                    )
                    .into(),
                ));
            }
            if let Some(rest) = raw_key.strip_prefix(DATASET_SUBPREFIX) {
                if rest.len() != 8 {
                    return Err(Error::Corruption(
                        "invalid microstore dataset route key length".into(),
                    ));
                }
                let dataset = DatasetId(read_u64_be(rest)?);
                if let Some(&prev) = dataset_routes.get(&dataset) {
                    if prev != shard_id {
                        return Err(Error::Corruption(
                            "conflicting persisted microstore dataset route entries".into(),
                        ));
                    }
                    return Ok(());
                }
                if dataset_routes.len() + key_routes.len() >= MAX_PINNED_ROUTES {
                    return Err(Error::Corruption(
                        "persisted microstore route table exceeds maximum entry bound".into(),
                    ));
                }
                dataset_routes.insert(dataset, shard_id);
            } else if let Some(rest) = raw_key.strip_prefix(KEY_SUBPREFIX) {
                if rest.is_empty() || rest.len() > MAX_ROUTE_KEY_BYTES {
                    return Err(Error::Corruption(
                        "invalid microstore key route length".into(),
                    ));
                }
                if let Some(&prev) = key_routes.get(rest) {
                    if prev != shard_id {
                        return Err(Error::Corruption(
                            "conflicting persisted microstore key route entries".into(),
                        ));
                    }
                    return Ok(());
                }
                if dataset_routes.len() + key_routes.len() >= MAX_PINNED_ROUTES {
                    return Err(Error::Corruption(
                        "persisted microstore route table exceeds maximum entry bound".into(),
                    ));
                }
                key_routes.insert(rest.to_vec(), shard_id);
            } else {
                return Err(Error::Corruption(
                    "unknown microstore route key subprefix".into(),
                ));
            }
            Ok(())
        })?;
    }
    Ok(PersistedRoutes {
        datasets: dataset_routes,
        keys: key_routes,
    })
}

pub(super) fn ensure_route_store_writable(shard: &MicroStoreShard) -> Result<()> {
    shard.check_healthy()?;
    if shard.owner.runtime().is_follower() {
        return Err(Error::Conflict(
            "micro-store router cannot persist route assignments while in follower mode".into(),
        ));
    }
    Ok(())
}

impl MicroStoreRouter {
    /// Iterate one topology snapshot in stable ID order, including the
    /// checkpointed shard. A missing checkpoint must never skip a shard.
    pub fn shards_from_id(
        &self,
        start: Option<u32>,
    ) -> Result<impl Iterator<Item = Arc<MicroStoreShard>> + '_> {
        let topology = self.topology.load();
        let first = match start {
            None => 0,
            Some(id) => topology
                .position(id)
                .ok_or_else(|| Error::Conflict("checkpointed shard not mounted".into()))?,
        };
        Ok((first..topology.by_id.len())
            .map(move |i| Arc::clone(&topology.shards[topology.by_id[i]])))
    }

    /// Total number of durable dataset and key route pins currently active in the router.
    pub fn pinned_route_count(&self) -> usize {
        self.topology.load().total_pins()
    }

    /// Resolve and durably pin `id` to its assigned healthy [`MicroStoreShard`] for write paths.
    ///
    /// Fast path is wait-free (`ArcSwap` load + `HashMap` lookup, zero locks, zero disk I/O) once
    /// `id` is pinned. First-ever write serializes under `route_lock` with `add_disk` and persists
    /// the pin inside the owning healthy shard's own `Store` so fencing Shard `0` never blocks
    /// writes on healthy sibling shards.
    pub fn pin_dataset_healthy(&self, id: DatasetId) -> Result<Arc<MicroStoreShard>> {
        let current = self.topology.load();
        if current.dataset_routes.contains_key(&id) {
            return current.resolve_dataset_healthy(id);
        }
        let _route_guard = self.lock_routes()?;
        let current = self.topology.load();
        if current.dataset_routes.contains_key(&id) {
            return current.resolve_dataset_healthy(id);
        }
        let target = current.resolve_dataset_healthy(id)?;
        if current.total_pins() >= MAX_PINNED_ROUTES {
            return Err(Error::ResourceExhausted(
                "microstore route table capacity exceeded".into(),
            ));
        }
        ensure_route_store_writable(&target)?;
        let kv_key = dataset_route_kv_key(id);
        let encoded = encode_route_entry(target.shard_id)?;
        target
            .store
            .commit_kv_ops(&[KvOp::Put(&kv_key, &encoded)], ROUTE_COMMIT_WAIT)?;

        let mut updated = (**current).clone();
        updated.dataset_routes.insert(id, target.shard_id);
        self.topology.store(Arc::new(updated));
        Ok(target)
    }

    /// Rebuild durable routes from every mounted shard's own `Store` after this node gains write
    /// authority (Tier-1 Follower -> Primary promotion).
    ///
    /// Route pins are node-local, so a promoted Follower holds none of the old Primary's pins
    /// while it already holds their replicated data. This re-runs the startup rebuild under
    /// `route_lock`: persisted pins are reloaded, legacy raw projection pins migrated, and every
    /// unpinned dataset/key backfill-pinned durably on the shard that owns its data, so committed
    /// entities keep failing closed on their owning shard instead of drifting to rendezvous.
    pub fn reconcile_routes(&self) -> Result<()> {
        let _route_guard = self.lock_routes()?;
        let shards = self.topology.load().shards.clone();
        let rebuilt = backfill::rebuild_routes(shards)?;
        self.topology.store(Arc::new(rebuilt));
        Ok(())
    }

    /// Snapshot of table route pins owned by writable local shards, including pins whose
    /// descriptors are gone. Table route keys are the existing raw big-endian 8-byte ids.
    pub fn writable_pinned_table_ids(&self) -> Vec<TableId> {
        let topology = self.topology.load();
        let writable: HashSet<_> = topology
            .shards
            .iter()
            .filter(|shard| !shard.is_fenced() && !shard.runtime().is_follower())
            .map(|shard| shard.shard_id)
            .collect();
        topology
            .key_routes
            .iter()
            .filter(|(_, shard_id)| writable.contains(shard_id))
            .filter_map(|(key, _)| {
                let bytes = key.as_slice().try_into().ok()?;
                let id = TableId(u64::from_be_bytes(bytes));
                id.validate().ok().map(|()| id)
            })
            .collect()
    }

    /// Returns `true` if `key` currently has a durable route pin in the router topology.
    pub fn is_key_pinned(&self, key: &[u8]) -> bool {
        self.topology.load().key_routes.contains_key(key)
    }

    /// Resolve and durably pin `key` to its assigned healthy [`MicroStoreShard`] for write paths,
    /// returning `(shard, newly_pinned)` so callers can distinguish a freshly persisted pin from
    /// a pre-existing pin.
    ///
    /// Fast path is wait-free (`ArcSwap` load + `HashMap` lookup, zero locks, zero disk I/O) once
    /// `key` is pinned.
    pub fn pin_key_healthy_with_status(&self, key: &[u8]) -> Result<(Arc<MicroStoreShard>, bool)> {
        self.pin_key_at(key, None)
    }

    /// A durable projection decision overrides rendezvous only on first pin.
    pub fn pin_projection_at(
        &self,
        id: &contracts::unified_view::ProjectionId,
        shard: u32,
    ) -> Result<(Arc<MicroStoreShard>, bool)> {
        self.pin_key_at(&projection_route_key(id.as_bytes()), Some(shard))
    }

    fn pin_key_at(
        &self,
        key: &[u8],
        required: Option<u32>,
    ) -> Result<(Arc<MicroStoreShard>, bool)> {
        let existing = |current: &RouterTopology| {
            if required.is_some_and(|id| current.key_routes.get(key) != Some(&id)) {
                return Err(Error::conflict("projection already pinned elsewhere"));
            }
            current.resolve_key_healthy(key).map(|shard| (shard, false))
        };
        let current = self.topology.load();
        if current.key_routes.contains_key(key) {
            return existing(&current);
        }
        let kv_key = key_route_kv_key(key)?;
        let _route_guard = self.lock_routes()?;
        let current = self.topology.load();
        if current.key_routes.contains_key(key) {
            return existing(&current);
        }
        let target = match required {
            Some(id) => current.resolve_pinned_healthy(id)?,
            None => current.resolve_key_healthy(key)?,
        };
        if current.total_pins() >= MAX_PINNED_ROUTES {
            return Err(Error::ResourceExhausted(
                "microstore route table capacity exceeded".into(),
            ));
        }
        ensure_route_store_writable(&target)?;
        let encoded = encode_route_entry(target.shard_id)?;
        target
            .store
            .commit_kv_ops(&[KvOp::Put(&kv_key, &encoded)], ROUTE_COMMIT_WAIT)?;

        let mut updated = (**current).clone();
        updated.key_routes.insert(key.to_vec(), target.shard_id);
        self.topology.store(Arc::new(updated));
        Ok((target, true))
    }

    /// Resolve and durably pin `key` to its assigned healthy [`MicroStoreShard`] for write paths.
    ///
    /// Fast path is wait-free (`ArcSwap` load + `HashMap` lookup, zero locks, zero disk I/O) once
    /// `key` is pinned.
    pub fn pin_key_healthy(&self, key: &[u8]) -> Result<Arc<MicroStoreShard>> {
        self.pin_key_healthy_with_status(key)
            .map(|(shard, _)| shard)
    }

    /// Remove a durable dataset route pin (e.g. after dataset retirement) with zero residual KV.
    pub fn unpin_dataset(&self, id: DatasetId) -> Result<()> {
        if !self.topology.load().dataset_routes.contains_key(&id) {
            return Ok(());
        }
        let _route_guard = self.lock_routes()?;
        let current = self.topology.load();
        let Some(&shard_id) = current.dataset_routes.get(&id) else {
            return Ok(());
        };
        let owner = current.shard_by_id(shard_id).ok_or_else(|| {
            Error::Conflict(format!("pinned micro-store shard {shard_id} is not mounted").into())
        })?;
        ensure_route_store_writable(&owner)?;
        let kv_key = dataset_route_kv_key(id);
        owner
            .store
            .commit_kv_ops(&[KvOp::Delete(&kv_key)], ROUTE_COMMIT_WAIT)?;

        let mut updated = (**current).clone();
        updated.dataset_routes.remove(&id);
        self.topology.store(Arc::new(updated));
        Ok(())
    }

    /// Remove a durable key route pin (e.g. after table/volume/queue drop) with zero residual KV.
    pub fn unpin_key(&self, key: &[u8]) -> Result<()> {
        self.unpin_at(key, None)
    }

    pub fn unpin_projection_at(
        &self,
        id: &contracts::unified_view::ProjectionId,
        shard: u32,
    ) -> Result<()> {
        self.unpin_at(&projection_route_key(id.as_bytes()), Some(shard))
    }

    fn unpin_at(&self, key: &[u8], required: Option<u32>) -> Result<()> {
        if !self.topology.load().key_routes.contains_key(key) {
            return Ok(());
        }
        let kv_key = key_route_kv_key(key)?;
        let _route_guard = self.lock_routes()?;
        let current = self.topology.load();
        let Some(&shard_id) = current.key_routes.get(key) else {
            return Ok(());
        };
        if required.is_some_and(|id| id != shard_id) {
            return Err(Error::conflict("projection pin changed"));
        }
        let owner = current.shard_by_id(shard_id).ok_or_else(|| {
            Error::Conflict(format!("pinned micro-store shard {shard_id} is not mounted").into())
        })?;
        ensure_route_store_writable(&owner)?;
        owner
            .store
            .commit_kv_ops(&[KvOp::Delete(&kv_key)], ROUTE_COMMIT_WAIT)?;

        let mut updated = (**current).clone();
        updated.key_routes.remove(key);
        self.topology.store(Arc::new(updated));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::binary::contract::{assert_rejects_legacy_json, assert_sealed_codec_contract};

    #[test]
    fn route_entry_codec_satisfies_sealed_contract() {
        assert_sealed_codec_contract(
            &7u32,
            Magic::PoolMicroStoreRoute,
            |&shard_id| encode_route_entry(shard_id),
            decode_route_entry,
        );
        assert_rejects_legacy_json(|bytes| decode_route_entry(bytes).map(|_| ()));
    }

    #[test]
    fn pin_key_healthy_with_status_distinguishes_new_and_existing_pins_across_reopen() -> Result<()>
    {
        use super::super::{DiskSpec, MicroStoreConfig};
        use placement::MediaClass;
        use tempfile::TempDir;

        let tmp = TempDir::new()?;
        let cap = 16 << 20;
        let make_disks = || {
            (0..4)
                .map(|i| DiskSpec {
                    disk_id: format!("disk-{i}"),
                    control_path: tmp.path().join(format!("disk-{i}")),
                    devices: Vec::new(),
                    media_class: MediaClass::Nvme,
                    shards_override: Some(1),
                })
                .collect::<Vec<_>>()
        };

        let key = b"proj-pin-status";
        let expected_shard_id = {
            let router = MicroStoreRouter::open_with_fabric(
                MicroStoreConfig::default(),
                make_disks(),
                cap,
                None,
                contracts::branch::BranchFrameFormatSource::new_gjbr02(),
            )?;
            assert!(!router.is_key_pinned(key));
            assert_eq!(router.pinned_route_count(), 0);

            let (shard1, newly_pinned_1) = router.pin_key_healthy_with_status(key)?;
            assert!(newly_pinned_1);
            assert!(router.is_key_pinned(key));
            assert_eq!(router.pinned_route_count(), 1);

            let (shard2, newly_pinned_2) = router.pin_key_healthy_with_status(key)?;
            assert!(!newly_pinned_2);
            assert_eq!(shard1.shard_id, shard2.shard_id);

            router.unpin_key(key)?;
            assert!(!router.is_key_pinned(key));
            assert_eq!(router.pinned_route_count(), 0);

            let (shard3, newly_pinned_3) = router.pin_key_healthy_with_status(key)?;
            assert!(newly_pinned_3);
            assert_eq!(shard3.shard_id, shard1.shard_id);
            shard3.shard_id
        };

        {
            let reopened = MicroStoreRouter::open_with_fabric(
                MicroStoreConfig::default(),
                make_disks(),
                cap,
                None,
                contracts::branch::BranchFrameFormatSource::new_gjbr02(),
            )?;
            assert!(reopened.is_key_pinned(key));
            let (shard_after_reopen, newly_pinned_after_reopen) =
                reopened.pin_key_healthy_with_status(key)?;
            assert!(!newly_pinned_after_reopen);
            assert_eq!(shard_after_reopen.shard_id, expected_shard_id);

            reopened.unpin_key(key)?;
            assert!(!reopened.is_key_pinned(key));
        }

        let reopened_after_unpin = MicroStoreRouter::open_with_fabric(
            MicroStoreConfig::default(),
            make_disks(),
            cap,
            None,
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        )?;
        assert!(!reopened_after_unpin.is_key_pinned(key));
        assert_eq!(reopened_after_unpin.pinned_route_count(), 0);
        Ok(())
    }

    #[test]
    fn projection_route_key_is_disjoint_and_backfills_existing_projections_without_touching_raw_pins()
    -> Result<()> {
        use super::super::{DiskSpec, MicroStoreConfig};
        use placement::MediaClass;
        use tempfile::TempDir;

        let shared_16b = b"shared-vol-id-16";
        assert_eq!(shared_16b.len(), 16);
        let proj_rk = projection_route_key(shared_16b);
        assert_ne!(proj_rk.as_slice(), shared_16b);
        assert!(proj_rk.len() > 16);
        assert!(
            projection_route_key(&[b'a'; contracts::unified_view::MAX_PROJECTION_ID_BYTES]).len()
                <= MAX_ROUTE_KEY_BYTES
        );

        let tmp = TempDir::new()?;
        let cap = 16 << 20;
        let make_disks = || {
            (0..4)
                .map(|i| DiskSpec {
                    disk_id: format!("disk-{i}"),
                    control_path: tmp.path().join(format!("disk-{i}")),
                    devices: Vec::new(),
                    media_class: MediaClass::Nvme,
                    shards_override: Some(1),
                })
                .collect::<Vec<_>>()
        };

        let (proj_owner_id, raw_owner_id) = {
            let router = MicroStoreRouter::open_with_fabric(
                MicroStoreConfig::default(),
                make_disks(),
                cap,
                None,
                contracts::branch::BranchFrameFormatSource::new_gjbr02(),
            )?;
            let rendezvous_proj = router.shard_for_key_healthy(&proj_rk)?.shard_id;
            let non_rendezvous_proj = (rendezvous_proj + 1) % 4;
            let proj_shard = router
                .shard_by_id(non_rendezvous_proj)
                .expect("non-rendezvous shard");

            // Simulate a pre-existing projection persisted on `non_rendezvous_proj` and a
            // same-bytes raw 16-byte block route pin in `key_routes`.
            let mut proj_kv = crate::projection::keys::PROJ_PREFIX.to_vec();
            proj_kv.extend_from_slice(shared_16b);
            proj_shard
                .store
                .commit_kv_ops(&[KvOp::Put(&proj_kv, b"legacy-proj")], ROUTE_COMMIT_WAIT)?;
            let raw_shard = router.pin_key_healthy(shared_16b)?;
            assert!(!router.is_key_pinned(&proj_rk));
            (non_rendezvous_proj, raw_shard.shard_id)
        };

        // Reopen: startup backfill pins the dedicated projection route to its owning shard while
        // preserving the raw 16-byte block route pin untouched.
        let reopened = MicroStoreRouter::open_with_fabric(
            MicroStoreConfig::default(),
            make_disks(),
            cap,
            None,
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        )?;
        assert!(reopened.is_key_pinned(&proj_rk));
        assert_eq!(
            reopened.shard_for_key_healthy(&proj_rk)?.shard_id,
            proj_owner_id
        );
        assert!(reopened.is_key_pinned(shared_16b));
        assert_eq!(
            reopened.shard_for_key_healthy(shared_16b)?.shard_id,
            raw_owner_id
        );

        // Unpinning the projection route never removes the raw 16-byte route pin.
        reopened.unpin_key(&proj_rk)?;
        assert!(!reopened.is_key_pinned(&proj_rk));
        assert!(reopened.is_key_pinned(shared_16b));
        assert_eq!(
            reopened.shard_for_key_healthy(shared_16b)?.shard_id,
            raw_owner_id
        );
        Ok(())
    }

    #[test]
    fn borrowed_routing_scans_backfill_across_pages_and_reopen() -> Result<()> {
        use super::super::{DiskSpec, MicroStoreConfig};
        use crate::{SCAN_PAGE, filesystem, projection::keys::PROJ_PREFIX};
        use placement::MediaClass;
        use tempfile::TempDir;

        let tmp = TempDir::new()?;
        let open = || {
            MicroStoreRouter::open_with_fabric(
                MicroStoreConfig::default(),
                (0..4)
                    .map(|i| DiskSpec {
                        disk_id: format!("disk-{i}"),
                        control_path: tmp.path().join(format!("disk-{i}")),
                        devices: Vec::new(),
                        media_class: MediaClass::Nvme,
                        shards_override: Some(1),
                    })
                    .collect(),
                32 << 20,
                None,
                contracts::branch::BranchFrameFormatSource::new_gjbr02(),
            )
        };
        let owner = 2;
        let count = SCAN_PAGE + 1;
        let projection_id = |i| format!("proj-{i:04}");
        let projection_key = |i| [PROJ_PREFIX, projection_id(i).as_bytes()].concat();
        let dataset = |i| DatasetId(i as u64 + 1);

        let check_routes = |router: &MicroStoreRouter| {
            let topology = router.topology.load();
            assert_eq!(topology.dataset_routes.len(), count);
            assert_eq!(topology.key_routes.len(), count);
            for i in 0..count {
                assert_eq!(topology.dataset_routes.get(&dataset(i)), Some(&owner));
                assert_eq!(
                    topology
                        .key_routes
                        .get(&projection_route_key(projection_id(i).as_bytes())),
                    Some(&owner)
                );
            }
        };

        {
            let router = open()?;
            let shard = router.shard_by_id(owner).expect("four-shard fixture");
            let mut keys = Vec::new();
            for i in 0..count {
                keys.push((
                    filesystem::catalogue_key(dataset(i)).to_vec(),
                    filesystem::REGISTRATION,
                ));
                // The routing scan has no need to decode or clone this projection payload.
                keys.push((projection_key(i), &[0x5a; 4093][..]));
            }
            // Exact prefix keys are not routes. Neither are keys outside either prefix.
            keys.extend([
                (filesystem::CATALOGUE.to_vec(), b"ignored".as_slice()),
                (
                    [filesystem::CATALOGUE, b"short"].concat(),
                    b"ignored".as_slice(),
                ),
                (PROJ_PREFIX.to_vec(), b"ignored".as_slice()),
            ]);
            for prefix in [filesystem::CATALOGUE, PROJ_PREFIX] {
                let mut neighbor = prefix.to_vec();
                *neighbor.last_mut().expect("nonempty prefix") += 1;
                keys.push((neighbor, b"outside"));
            }
            let ops = keys
                .iter()
                .map(|(key, value)| KvOp::Put(key, value))
                .collect::<Vec<_>>();
            shard.store.commit_kv_ops(&ops, ROUTE_COMMIT_WAIT)?;

            // A following node discovers legacy pins in memory but must not persist them.
            router.set_all_follower_mode();
            router.reconcile_routes()?;
            check_routes(&router);
            let snap = shard.store.snapshot()?;
            assert!(
                crate::scan::scan_prefix_paged(&snap, ROUTE_PREFIX)
                    .next()
                    .is_none()
            );
        }

        // On writable restart, both borrowed backfill scans finish before route pins are written.
        {
            let router = open()?;
            check_routes(&router);
            let shard = router.shard_by_id(owner).expect("persisted owner");
            let snap = shard.store.snapshot()?;
            let mut persisted_count = 0;
            crate::scan::scan_prefix_paged(&snap, ROUTE_PREFIX).visit(|_, value| {
                assert_eq!(decode_route_entry(value)?, owner);
                persisted_count += 1;
                Ok(())
            })?;
            assert_eq!(persisted_count, count * 2);
            drop(snap);

            // Force an error on a later route page after all valid pins were visited.
            let bad_key = key_route_kv_key(&[0xff])?;
            shard
                .store
                .commit_kv_ops(&[KvOp::Put(&bad_key, b"bad")], ROUTE_COMMIT_WAIT)?;
            assert!(matches!(
                router.reconcile_routes(),
                Err(Error::Corruption(_))
            ));
            check_routes(&router);
            // The failed scan must not prevent repair or a subsequent rebuild.
            shard
                .store
                .commit_kv_ops(&[KvOp::Delete(&bad_key)], ROUTE_COMMIT_WAIT)?;
            router.reconcile_routes()?;
            check_routes(&router);
            assert!(shard.store.snapshot()?.get(&bad_key)?.is_none());
        }

        // Persisted route loading must retain exactly the same routes across page boundaries.
        check_routes(&open()?);
        Ok(())
    }

    #[test]
    fn legacy_shared_width_routes_at_old_capacity_migrate_and_reopen_at_new_capacity() -> Result<()>
    {
        use super::super::{DiskSpec, MicroStoreConfig};
        use contracts::unified_view::{
            CreateProjectionReq, MountProjectionSpec, ProjectionId, ProjectionMode,
            ProjectionRbacScope, ProjectionSource,
        };
        use placement::MediaClass;
        use tempfile::TempDir;

        const LEGACY_CAPACITY: usize = 65_536;
        const SHARDS: usize = 4;
        const PINS_PER_SHARD: usize = LEGACY_CAPACITY / SHARDS;
        let tmp = TempDir::new()?;
        let open = || {
            MicroStoreRouter::open_with_fabric(
                MicroStoreConfig::default(),
                (0..SHARDS)
                    .map(|i| DiskSpec {
                        disk_id: format!("disk-{i}"),
                        control_path: tmp.path().join(format!("disk-{i}")),
                        devices: Vec::new(),
                        media_class: MediaClass::Nvme,
                        shards_override: Some(1),
                    })
                    .collect(),
                64 << 20,
                None,
                contracts::branch::BranchFrameFormatSource::new_gjbr02(),
            )
        };
        // Every legacy pin is a valid 8-byte projection ID and a possible raw table reservation.
        // Seed the historical durable layout directly in bounded batches instead of cloning the
        // growing immutable route map for each pin.
        let raw_id = |i: usize| format!("p{i:07}");
        {
            let router = open()?;
            for shard in router.shards().iter() {
                let first = shard.shard_id as usize * PINS_PER_SHARD;
                let entry = encode_route_entry(shard.shard_id)?;
                for start in (first..first + PINS_PER_SHARD).step_by(256) {
                    let keys = (start..start + 256)
                        .map(|i| key_route_kv_key(raw_id(i).as_bytes()))
                        .collect::<Result<Vec<_>>>()?;
                    let ops = keys
                        .iter()
                        .map(|key| KvOp::Put(key, &entry))
                        .collect::<Vec<_>>();
                    shard.store.commit_kv_ops(&ops, ROUTE_COMMIT_WAIT)?;
                }
                // The first reservation on each shard has committed projection-only metadata;
                // the remaining ones have indeterminate ownership.
                let projection_id = ProjectionId::parse(raw_id(first))?;
                shard
                    .pool()
                    .projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02())
                    .create_projection(&CreateProjectionReq::new(MountProjectionSpec {
                        export_path: format!("/exports/{projection_id}"),
                        projection_id,
                        source: ProjectionSource::OciRepositoryTag {
                            repository: "repo/app".into(),
                            reference: "v1".into(),
                        },
                        mode: ProjectionMode::ReadOnly,
                        rbac: ProjectionRbacScope {
                            owner_principal: "root".into(),
                            allowed_principals: Vec::new(),
                            allow_read_roles: Vec::new(),
                            allow_write_roles: Vec::new(),
                            read_only_for_non_owners: true,
                        },
                        entries: Vec::new(),
                    }))?;
                shard.store.commit_kv_ops(
                    &[KvOp::Delete(PROJECTION_ROUTE_MIGRATION_KEY)],
                    ROUTE_COMMIT_WAIT,
                )?;
            }
        }

        // The first boot migrates, and the second loads the expanded durable table without
        // needing any migration. Neither may lose or reroute a single reservation.
        for _ in 0..2 {
            let router = open()?;
            assert_eq!(router.pinned_route_count(), LEGACY_CAPACITY * 2);
            assert_eq!(router.pinned_route_count(), MAX_PINNED_ROUTES);
            let topology = router.topology.load();
            for i in 0..LEGACY_CAPACITY {
                let raw = raw_id(i);
                let expected = (i / PINS_PER_SHARD) as u32;
                assert_eq!(topology.key_routes.get(raw.as_bytes()), Some(&expected));
                assert_eq!(
                    topology
                        .key_routes
                        .get(&projection_route_key(raw.as_bytes())),
                    Some(&expected)
                );
            }
            for shard in router.shards().iter() {
                let snapshot = shard.store.snapshot()?;
                assert_eq!(
                    snapshot.get_with(PROJECTION_ROUTE_MIGRATION_KEY, decode_route_entry)?,
                    Some(shard.shard_id)
                );
                let id = ProjectionId::parse(raw_id(shard.shard_id as usize * PINS_PER_SHARD))?;
                assert_eq!(
                    shard.projection_store().get_projection(&id)?.projection_id,
                    id
                );
            }
            let (existing, newly_pinned) =
                router.pin_key_healthy_with_status(&projection_route_key(raw_id(0).as_bytes()))?;
            assert_eq!(existing.shard_id, 0);
            assert!(!newly_pinned);
            assert!(matches!(
                router.pin_key_healthy(b"new-route"),
                Err(Error::ResourceExhausted(_))
            ));
            assert!(matches!(
                router.pin_dataset_healthy(DatasetId(1)),
                Err(Error::ResourceExhausted(_))
            ));
        }
        Ok(())
    }
}
