//! Startup shard-identity recovery and unbounded backfill discovery for [`MicroStoreRouter`].
#![forbid(unsafe_code)]

use super::{
    MAX_PINNED_ROUTES, MAX_ROUTE_KEY_BYTES, ROUTE_COMMIT_WAIT, RouterTopology, SHARD_SELF_KEY,
    SQS_ROUTE_KEY_PREFIX, dataset_route_kv_key, decode_route_entry, encode_route_entry,
    ensure_route_store_writable, key_route_kv_key, load_persisted_routes, projection_route_key,
    read_persisted_shard_id,
};
use crate::microstore::MicroStoreShard;
use contracts::storage::TABLE_KEY_PREFIX;
use model::{
    DatasetId, Error, Result,
    binary::{read_u32_be, read_u64_be},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
use volume::{KvOp, Snapshot};

const RDB_PREFIXES: [&[u8]; 3] = [b"\x83rdb/r", b"\x83rdb/i", b"\x83rdb/q"];
const SQS_PREFIXES: [&[u8]; 2] = [b"SQS1\0m\0", b"SQS1\0d\0"];

#[derive(Default)]
pub(crate) struct DiscoveredRoutes {
    pub(crate) datasets: BTreeMap<DatasetId, u32>,
    pub(crate) keys: BTreeMap<Vec<u8>, u32>,
}

/// Resolve persisted shard identities across `shards`, assign stable IDs to any new shards,
/// load existing pins, and recover any unpinned legacy data before serving requests.
pub(crate) fn bootstrap_topology_and_routes(
    mut shards: Vec<MicroStoreShard>,
    primary_locked_zero: bool,
) -> Result<(RouterTopology, u32)> {
    let mut persisted_ids: Vec<Option<u32>> = Vec::with_capacity(shards.len());
    let mut used_ids = BTreeSet::new();
    if primary_locked_zero {
        used_ids.insert(0u32);
    }
    for (idx, shard) in shards.iter().enumerate() {
        let persisted = read_persisted_shard_id(&shard.store)?;
        if primary_locked_zero && idx == 0 {
            if let Some(id) = persisted
                && id != 0
            {
                return Err(Error::Conflict(
                    format!("primary micro-store shard has persisted shard_id {id}, expected 0")
                        .into(),
                ));
            }
            persisted_ids.push(Some(0));
            continue;
        }
        if let Some(id) = persisted
            && !used_ids.insert(id)
        {
            return Err(Error::Conflict(
                format!("duplicate persisted micro-store shard_id {id}").into(),
            ));
        }
        persisted_ids.push(persisted);
    }

    let mut next_id = used_ids
        .iter()
        .next_back()
        .map_or(0u32, |&max_id| max_id.saturating_add(1));

    for (shard, persisted) in shards.iter_mut().zip(persisted_ids) {
        let assigned = match persisted {
            Some(id) => id,
            None => {
                let id = next_id;
                next_id = next_id.checked_add(1).ok_or_else(|| {
                    Error::ResourceExhausted("micro-store shard_id overflow".into())
                })?;
                id
            }
        };
        shard.shard_id = assigned;
        shard.owner.runtime().set_shard_id(assigned);
    }

    if !primary_locked_zero {
        shards.sort_by_key(|s| s.shard_id);
        if shards.first().is_none_or(|s| s.shard_id != 0) {
            return Err(Error::Conflict(
                "primary micro-store shard 0 is missing from configured disks".into(),
            ));
        }
    }

    let arc_shards: Vec<Arc<MicroStoreShard>> = shards.into_iter().map(Arc::new).collect();
    Ok((rebuild_routes(arc_shards)?, next_id))
}

/// Load persisted pins, persist missing shard identities and backfill unpinned data
/// on its owning shard. Followers keep recovered routes in memory until promotion.
pub(crate) fn rebuild_routes(shards: Vec<Arc<MicroStoreShard>>) -> Result<RouterTopology> {
    let persisted = load_persisted_routes(&shards)?;
    // Persist every shard's stable numeric identity BEFORE any recovered/backfilled routes
    // can reference those IDs.
    persist_shard_identities(&shards)?;
    let mut topology = RouterTopology::new(shards, persisted.datasets, persisted.keys);

    // Recover any unpinned legacy data across all mounted shards BEFORE serving traffic.
    let discovered = discover_unpinned_routes(&topology)?;
    persist_discovered_routes_startup(&topology, &discovered)?;

    topology.dataset_routes.extend(discovered.datasets);
    topology.key_routes.extend(discovered.keys);
    Ok(topology)
}

/// Persist each shard's stable `shard_id` identity inside its own `Store` if not yet written.
pub(crate) fn persist_shard_identities(shards: &[Arc<MicroStoreShard>]) -> Result<()> {
    for shard in shards {
        if shard.is_fenced() || shard.owner.runtime().is_follower() {
            continue;
        }
        let existing = shard
            .store
            .snapshot()?
            .get_with(SHARD_SELF_KEY, decode_route_entry)?;
        if existing == Some(shard.shard_id) {
            continue;
        }
        let encoded = encode_route_entry(shard.shard_id)?;
        shard
            .store
            .commit_kv_ops(&[KvOp::Put(SHARD_SELF_KEY, &encoded)], ROUTE_COMMIT_WAIT)?;
    }
    Ok(())
}

/// Discover all pre-existing datasets and keyed entities persisted on `current.shards` that are
/// not yet pinned in `current`. Enumerates all distinct candidates without truncation and counts
/// only newly discovered assignments against the remaining route capacity.
pub(crate) fn discover_unpinned_routes(current: &RouterTopology) -> Result<DiscoveredRoutes> {
    let mut discovered = DiscoveredRoutes::default();
    let budget = MAX_PINNED_ROUTES.saturating_sub(current.total_pins());
    for shard in &current.shards {
        let rt = shard.owner.runtime();
        if !shard.is_fenced() && !rt.is_follower() {
            rt.settle_pending(|| Ok(!rt.pending_status()?.is_empty()))?;
        }
        let snap = shard.snapshot()?;
        discover_shard_datasets(&snap, shard.shard_id, current, &mut discovered, budget)?;
        discover_shard_keys(&snap, shard.shard_id, current, &mut discovered, budget)?;
    }
    Ok(discovered)
}

fn record_dataset_pin(
    dataset: DatasetId,
    shard_id: u32,
    current: &RouterTopology,
    discovered: &mut DiscoveredRoutes,
    budget: usize,
) -> Result<()> {
    if current.dataset_routes.contains_key(&dataset) || discovered.datasets.contains_key(&dataset) {
        return Ok(());
    }
    if discovered.datasets.len() + discovered.keys.len() >= budget {
        return Err(Error::ResourceExhausted(
            "microstore route table capacity exceeded during disk expansion".into(),
        ));
    }
    discovered.datasets.insert(dataset, shard_id);
    Ok(())
}

fn record_key_pin(
    key: Vec<u8>,
    shard_id: u32,
    current: &RouterTopology,
    discovered: &mut DiscoveredRoutes,
    budget: usize,
) -> Result<()> {
    if key.is_empty()
        || key.len() > MAX_ROUTE_KEY_BYTES
        || current.key_routes.contains_key(&key)
        || discovered.keys.contains_key(&key)
    {
        return Ok(());
    }
    if discovered.datasets.len() + discovered.keys.len() >= budget {
        return Err(Error::ResourceExhausted(
            "microstore route table capacity exceeded during disk expansion".into(),
        ));
    }
    discovered.keys.insert(key, shard_id);
    Ok(())
}

fn discover_shard_datasets(
    snap: &Snapshot,
    shard_id: u32,
    current: &RouterTopology,
    discovered: &mut DiscoveredRoutes,
    budget: usize,
) -> Result<()> {
    // 1. Metadata namespaces (`metadata` and `system_metadata`) — covers inline & blob objects.
    for namespace in [b"metadata".as_slice(), b"system_metadata".as_slice()] {
        let tx = match volume::kv::Database::read_from_snapshot(snap.try_clone()?, namespace) {
            Ok(tx) => tx,
            Err(Error::NotFound) => continue,
            Err(err) => return Err(err),
        };
        filesystem::metadata::visit_snapshot_datasets(&tx, |dataset| {
            record_dataset_pin(dataset, shard_id, current, discovered, budget)
        })?;
    }

    // 2. Native blob manifests, stages, and shared manifests (O(datasets) seek-jump).
    for kind in [
        crate::blob::keys::MANIFEST,
        crate::blob::keys::STAGE,
        crate::blob::keys::SHARED_MANIFEST,
    ] {
        let prefix = crate::blob::keys::kind_prefix(kind);
        seek_distinct_u64_prefixes(snap, &prefix, |id| {
            record_dataset_pin(DatasetId(id), shard_id, current, discovered, budget)
        })?;
    }

    // 3. Registered filesystems (`crate::filesystem::CATALOGUE`).
    let cat_prefix = crate::filesystem::CATALOGUE;
    crate::scan::scan_prefix_paged(snap, cat_prefix).visit(|key, _| {
        if key.len() == cat_prefix.len() + 8 {
            let dataset = DatasetId(read_u64_be(&key[cat_prefix.len()..])?);
            record_dataset_pin(dataset, shard_id, current, discovered, budget)?;
        }
        Ok(())
    })?;
    // A crash-resumable retirement may have deleted every payload and catalogue row,
    // while its quota counter still belongs to this shard. These replicated residuals
    // also anchor ownership on a promoted follower that has no node-local route pins.
    crate::scan::scan_prefix_paged(snap, contracts::ops::QUOTA_DATASET_BYTES_PREFIX).visit(
        |key, value| {
            let dataset = contracts::ops::decode_quota_dataset_bytes_key(key)
                .ok_or_else(|| Error::corruption("invalid quota dataset key"))?;
            let _ = read_u64_be(value)?;
            record_dataset_pin(dataset, shard_id, current, discovered, budget)
        },
    )?;
    Ok(())
}

fn discover_shard_keys(
    snap: &Snapshot,
    shard_id: u32,
    current: &RouterTopology,
    discovered: &mut DiscoveredRoutes,
    budget: usize,
) -> Result<()> {
    // 1. Table IDs (`\x82tbl/<table_id_be8>/...`, skipping global schema id 0).
    seek_distinct_u64_prefixes(snap, TABLE_KEY_PREFIX, |table_id| {
        if table_id == 0 {
            return Ok(());
        }
        record_key_pin(
            table_id.to_be_bytes().to_vec(),
            shard_id,
            current,
            discovered,
            budget,
        )
    })?;

    // 2. Block volumes (`\x82pool/block/v1/...`), full paginated visitor without 1,024 cap.
    crate::block::visit_live_block_volumes(snap, |volume| {
        record_key_pin(volume.0.to_vec(), shard_id, current, discovered, budget)
    })?;

    // 3. Projections (`\x82proj/<projection_id>`).
    // Confirmed empty reclaimed markers are excluded so disk expansion and startup backfill
    // never resurrect a released pin or fail for route capacity before `List` removes the
    // marker. Mounted, deleting, and reclaimed-with-staging states still require pinning.
    let proj_prefix = crate::projection::keys::PROJ_PREFIX;
    crate::scan::scan_prefix_paged(snap, proj_prefix).visit(|key, value| {
        if let Some(suffix) = key.strip_prefix(proj_prefix)
            && !suffix.is_empty()
            && !crate::projection::is_confirmed_reclaimed_entry(snap, suffix, value)?
        {
            record_key_pin(
                projection_route_key(suffix),
                shard_id,
                current,
                discovered,
                budget,
            )?;
        }
        Ok(())
    })?;

    // 4. RDB root database families (`\x83rdb/{r,i,q}<root_db_id_be4>...`).
    for prefix in RDB_PREFIXES {
        seek_distinct_u32_prefixes(snap, prefix, |root_db_id| {
            record_key_pin(
                root_db_id.to_be_bytes().to_vec(),
                shard_id,
                current,
                discovered,
                budget,
            )
        })?;
    }

    // 5. SQS queue cells & dedup records (`SQS1\0{m,d}\0<qhash_8B>...`).
    for prefix in SQS_PREFIXES {
        seek_distinct_u64_prefixes(snap, prefix, |qhash| {
            let mut route_key = Vec::with_capacity(13);
            route_key.extend_from_slice(SQS_ROUTE_KEY_PREFIX);
            route_key.extend_from_slice(&qhash.to_be_bytes());
            record_key_pin(route_key, shard_id, current, discovered, budget)
        })?;
    }
    Ok(())
}

/// Seek-jump over sorted KV keys starting with `prefix || u64_be`, invoking `visit` once per
/// distinct 8-byte big-endian ID. Runs in O(distinct IDs) B-tree seeks regardless of row count.
fn seek_distinct_u64_prefixes(
    snap: &Snapshot,
    prefix: &[u8],
    mut visit: impl FnMut(u64) -> Result<()>,
) -> Result<()> {
    if !snap.may_contain_prefix(prefix) {
        return Ok(());
    }
    let mut cursor = prefix.to_vec();
    loop {
        let page = snap.scan(Some(cursor.as_slice()), 1)?;
        let Some((key, _)) = page.entries.first() else {
            break;
        };
        if !key.starts_with(prefix) {
            break;
        }
        if key.len() < prefix.len() + 8 {
            cursor = key.to_vec();
            cursor.push(0);
            continue;
        }
        let id = read_u64_be(&key[prefix.len()..prefix.len() + 8])?;
        visit(id)?;
        let Some(next_id) = id.checked_add(1) else {
            break;
        };
        cursor.clear();
        cursor.extend_from_slice(prefix);
        cursor.extend_from_slice(&next_id.to_be_bytes());
    }
    Ok(())
}

/// Seek-jump over sorted KV keys starting with `prefix || u32_be`, invoking `visit` once per
/// distinct 4-byte big-endian ID.
fn seek_distinct_u32_prefixes(
    snap: &Snapshot,
    prefix: &[u8],
    mut visit: impl FnMut(u32) -> Result<()>,
) -> Result<()> {
    if !snap.may_contain_prefix(prefix) {
        return Ok(());
    }
    let mut cursor = prefix.to_vec();
    loop {
        let page = snap.scan(Some(cursor.as_slice()), 1)?;
        let Some((key, _)) = page.entries.first() else {
            break;
        };
        if !key.starts_with(prefix) {
            break;
        }
        if key.len() < prefix.len() + 4 {
            cursor = key.to_vec();
            cursor.push(0);
            continue;
        }
        let id = read_u32_be(&key[prefix.len()..prefix.len() + 4])?;
        visit(id)?;
        let Some(next_id) = id.checked_add(1) else {
            break;
        };
        cursor.clear();
        cursor.extend_from_slice(prefix);
        cursor.extend_from_slice(&next_id.to_be_bytes());
    }
    Ok(())
}

/// Persist all newly discovered pins into each owning shard's `Store` (fail-closed on write error).
pub(crate) fn persist_discovered_routes(
    current: &RouterTopology,
    discovered: &DiscoveredRoutes,
) -> Result<()> {
    persist_discovered_routes_inner(current, discovered, false)
}

fn persist_discovered_routes_startup(
    current: &RouterTopology,
    discovered: &DiscoveredRoutes,
) -> Result<()> {
    persist_discovered_routes_inner(current, discovered, true)
}

fn persist_discovered_routes_inner(
    current: &RouterTopology,
    discovered: &DiscoveredRoutes,
    skip_follower: bool,
) -> Result<()> {
    if discovered.datasets.is_empty() && discovered.keys.is_empty() {
        return Ok(());
    }
    type ShardKvBatch = Vec<(Vec<u8>, Vec<u8>)>;
    let mut by_shard: BTreeMap<u32, ShardKvBatch> = BTreeMap::new();
    for (&dataset, &shard_id) in &discovered.datasets {
        by_shard
            .entry(shard_id)
            .or_default()
            .push((dataset_route_kv_key(dataset), encode_route_entry(shard_id)?));
    }
    for (route_key, &shard_id) in &discovered.keys {
        by_shard
            .entry(shard_id)
            .or_default()
            .push((key_route_kv_key(route_key)?, encode_route_entry(shard_id)?));
    }
    for (shard_id, kv_pairs) in by_shard {
        let shard = current.shard_by_id(shard_id).ok_or_else(|| {
            Error::Conflict(format!("micro-store shard {shard_id} is not mounted").into())
        })?;
        if skip_follower && shard.owner.runtime().is_follower() {
            continue;
        }
        ensure_route_store_writable(&shard)?;
        if read_persisted_shard_id(&shard.store)? != Some(shard.shard_id) {
            return Err(Error::Conflict(
                format!(
                    "micro-store shard {} must persist its shard identity before committing routes",
                    shard.shard_id
                )
                .into(),
            ));
        }
        let ops: Vec<KvOp<'_>> = kv_pairs
            .iter()
            .map(|(k, v)| KvOp::Put(k.as_slice(), v.as_slice()))
            .collect();
        shard.store.commit_kv_ops(&ops, ROUTE_COMMIT_WAIT)?;
    }
    Ok(())
}
