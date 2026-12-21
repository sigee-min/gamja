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
mod topology;

pub(crate) use backfill::{
    bootstrap_topology_and_routes, discover_unpinned_routes, persist_discovered_routes,
    persist_shard_identities,
};
pub(crate) use topology::RouterTopology;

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

fn commit_pin(current: &RouterTopology, target: &MicroStoreShard, kv_key: &[u8]) -> Result<()> {
    if current.total_pins() >= MAX_PINNED_ROUTES {
        return Err(Error::ResourceExhausted(
            "microstore route table capacity exceeded".into(),
        ));
    }
    ensure_route_store_writable(target)?;
    let encoded = encode_route_entry(target.shard_id)?;
    target
        .store
        .commit_kv_ops(&[KvOp::Put(kv_key, &encoded)], ROUTE_COMMIT_WAIT)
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
        commit_pin(&current, &target, &dataset_route_kv_key(id))?;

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
    /// `route_lock` to reload persisted pins and pin untracked data on its owning shard.
    /// Committed entities then fail closed on that shard instead of drifting to rendezvous.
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
        commit_pin(&current, &target, &kv_key)?;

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
        let owner = current.pinned_shard(shard_id)?;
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
        let owner = current.pinned_shard(shard_id)?;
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
