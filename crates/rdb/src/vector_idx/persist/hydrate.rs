//! Read-only snapshot reconstruction and validation for persisted `crates/rdb` `pgvector` indexes.

use super::codec::{
    VectorIndexManifest, VectorIndexMeta, decode_manifest, decode_record, manifest_key,
    posting_prefix, raw_key, record_prefix,
};
use crate::vector_idx::{ExpectedVectorConfig, VectorIndexKey, pk_hash64};
use contracts::{rdb::RdbResult, slab::SlabPort};
use model::Error;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
use vector::spfresh::{CentroidDirectory, NlistTarget, PostingList, PostingListId};
use volume::{Snapshot, Store};

pub(in crate::vector_idx) struct HydratedVectorIndex {
    pub(in crate::vector_idx) manifest: VectorIndexManifest,
    pub(in crate::vector_idx) directory: CentroidDirectory,
    pub(in crate::vector_idx) lists: BTreeMap<PostingListId, Arc<PostingList>>,
    pub(in crate::vector_idx) id_to_pk: BTreeMap<u64, Vec<u8>>,
    pub(in crate::vector_idx) pk_to_meta: BTreeMap<Vec<u8>, (u64, Option<PostingListId>, u64)>,
}

pub(super) fn scan_prefix_entries(
    snap: &Snapshot,
    prefix: &[u8],
) -> RdbResult<Vec<(Vec<u8>, Vec<u8>)>> {
    Ok(snap
        .scan_prefix_iter(prefix, volume::SCAN_PAGE)
        .collect::<model::Result<Vec<_>>>()?)
}

fn check_expected_config(meta: &VectorIndexMeta, expected: ExpectedVectorConfig) -> RdbResult<()> {
    if meta.method != expected.method {
        return Err(Error::corruption(format!(
            "persisted vector index method mismatch (stored {}, expected {})",
            meta.method.as_str(),
            expected.method.as_str()
        ))
        .into());
    }
    if meta.metric != expected.metric {
        return Err(Error::corruption(format!(
            "persisted vector index metric mismatch (stored {:?}, expected {:?})",
            meta.metric, expected.metric
        ))
        .into());
    }
    if let Some(dim) = expected.dim
        && meta.dim != dim
    {
        return Err(Error::corruption(format!(
            "persisted vector index dimension mismatch (stored {}, expected {dim})",
            meta.dim
        ))
        .into());
    }
    Ok(())
}

/// Hydrate a persisted vector index (`CentroidDirectory` from `SlabFabric`, postings & record
/// mappings from `volume::Store`). When `expected` is provided, checks the manifest's method,
/// metric, and explicit dimension before loading directory or posting state. Returns `Ok(None)`
/// when no persisted manifest exists.
pub(in crate::vector_idx) fn hydrate_persisted_index(
    key: VectorIndexKey,
    store: &Store,
    slab: &dyn SlabPort,
    expected: Option<ExpectedVectorConfig>,
) -> RdbResult<Option<HydratedVectorIndex>> {
    let snap = store.snapshot()?;
    let Some(manifest) = snap
        .get_with(&manifest_key(key), |v| Ok(decode_manifest(v)))?
        .transpose()?
    else {
        return Ok(None);
    };
    if let Some(expected) = expected {
        check_expected_config(&manifest.meta, expected)?;
    }
    let dir_bytes = slab.get(&manifest.dir_extent_ptr)?;
    let directory = CentroidDirectory::decode(&dir_bytes)?;

    if directory.config.dim != manifest.meta.dim
        || directory.config.metric != manifest.meta.metric
        || directory.config.nlist_target != NlistTarget::Unconfigured
    {
        return Err(
            Error::corruption("RDB vector directory disagrees with index configuration").into(),
        );
    }

    let p_prefix = posting_prefix(key);
    let mut lists = BTreeMap::new();
    for (k, v) in scan_prefix_entries(&snap, &p_prefix)? {
        if k.len() != p_prefix.len() + 4 {
            return Err(Error::corruption("corrupt vector posting key length").into());
        }
        let lid = u32::from_be_bytes(
            k[p_prefix.len()..]
                .try_into()
                .map_err(|_| Error::corruption("bad list id"))?,
        );
        let mut list = PostingList::decode(&v)?;
        let raw = snap
            .get(&raw_key(key, lid))?
            .ok_or_else(|| Error::corruption("missing RDB posting companion"))?;
        list.restore_raw(raw.to_vec())?;
        lists.insert(lid, Arc::new(list));
    }

    for entry in &directory.entries {
        let list = lists
            .get(&entry.list_id)
            .ok_or_else(|| Error::corruption("missing RDB posting"))?;
        list.check_generation(entry, &directory.config)?;
    }
    if lists.len() != directory.entries.len() {
        return Err(Error::corruption("RDB posting count disagrees with directory").into());
    }

    let r_prefix = record_prefix(key);
    let mut id_to_pk = BTreeMap::new();
    let mut pk_to_meta = BTreeMap::new();
    for (k, v) in scan_prefix_entries(&snap, &r_prefix)? {
        if k.len() != r_prefix.len() + 8 {
            return Err(Error::corruption("corrupt vector record key length").into());
        }
        let rec_id = u64::from_be_bytes(
            k[r_prefix.len()..]
                .try_into()
                .map_err(|_| Error::corruption("bad rec id"))?,
        );
        let rec = decode_record(&v)?;
        id_to_pk.insert(rec_id, rec.pk.clone());
        pk_to_meta.insert(rec.pk, (rec_id, rec.list_id, rec.version));
    }

    Ok(Some(HydratedVectorIndex {
        manifest,
        directory,
        lists,
        id_to_pk,
        pk_to_meta,
    }))
}

/// Validate the persisted configuration of a vector index against `expected` at the shared
/// hydration boundary and return its persisted dimension. Returns `Ok(None)` if no manifest
/// exists.
pub(crate) fn validated_vector_index_dim(
    key: VectorIndexKey,
    store: &Store,
    slab: &dyn SlabPort,
    expected: ExpectedVectorConfig,
) -> RdbResult<Option<usize>> {
    Ok(hydrate_persisted_index(key, store, slab, Some(expected))?.map(|h| h.manifest.meta.dim))
}

/// Verify a persisted vector index internally against `expected` and the exact expected live row
/// PK set, checking configuration agreement, record-map bijection, posting membership, record
/// versions, and real `pk_hash64` values. Returns `Ok(None)` if no manifest exists.
pub(crate) fn verify_persisted_vector_index(
    key: VectorIndexKey,
    store: &Store,
    slab: &dyn SlabPort,
    expected: ExpectedVectorConfig,
    expected_pks: &BTreeSet<Vec<u8>>,
) -> RdbResult<Option<usize>> {
    let Some(hydrated) = hydrate_persisted_index(key, store, slab, Some(expected))? else {
        return Ok(None);
    };
    if hydrated.id_to_pk.len() != hydrated.pk_to_meta.len() {
        return Err(Error::corruption("id_to_pk / pk_to_meta cardinality mismatch").into());
    }
    if hydrated.id_to_pk.len() != expected_pks.len() {
        return Err(Error::corruption(format!(
            "record count mismatch (indexed {}, expected {})",
            hydrated.id_to_pk.len(),
            expected_pks.len()
        ))
        .into());
    }
    for (&rec_id, pk) in &hydrated.id_to_pk {
        let Some(&(mapped_id, _, _)) = hydrated.pk_to_meta.get(pk) else {
            return Err(Error::corruption(format!(
                "missing reverse pk_to_meta for rec_id {rec_id}"
            ))
            .into());
        };
        if mapped_id != rec_id {
            return Err(Error::corruption("id_to_pk <-> pk_to_meta mismatch").into());
        }
        if !expected_pks.contains(pk) {
            return Err(Error::corruption("record pk absent from target table").into());
        }
    }

    let mut seen_in_postings = BTreeSet::new();
    for (&list_id, list) in &hydrated.lists {
        let count = list.record_ids.len();
        if count != list.slot_meta.record_versions.len() || count != list.slot_meta.pk_hashes.len()
        {
            return Err(Error::corruption(format!(
                "posting list {list_id} parallel metadata length mismatch"
            ))
            .into());
        }
        for slot in 0..count {
            let rid = list.record_ids[slot];
            let ver = list.slot_meta.record_versions[slot];
            let stored_hash = list.slot_meta.pk_hashes[slot];
            if !seen_in_postings.insert(rid) {
                return Err(
                    Error::corruption(format!("duplicate rec_id {rid} across postings")).into(),
                );
            }
            let Some(pk) = hydrated.id_to_pk.get(&rid) else {
                return Err(Error::corruption(format!(
                    "posting list {list_id} references missing rec_id {rid}"
                ))
                .into());
            };
            let want_hash = pk_hash64(pk);
            if stored_hash != want_hash {
                return Err(Error::corruption(format!(
                    "posting list {list_id} rec_id {rid} pk_hash mismatch (stored {stored_hash:#x}, expected {want_hash:#x})"
                ))
                .into());
            }
            let Some(&(mapped_id, mapped_list, mapped_ver)) = hydrated.pk_to_meta.get(pk) else {
                return Err(Error::corruption("posting record missing pk_to_meta").into());
            };
            if mapped_id != rid || mapped_list != Some(list_id) || mapped_ver != ver {
                return Err(Error::corruption(format!(
                    "posting list {list_id} rec_id {rid} disagrees with pk_to_meta"
                ))
                .into());
            }
        }
    }
    for (&rid, pk) in &hydrated.id_to_pk {
        let Some(&(_, mapped_list, _)) = hydrated.pk_to_meta.get(pk) else {
            return Err(Error::corruption("missing pk_to_meta entry").into());
        };
        if mapped_list.is_none() || !seen_in_postings.contains(&rid) {
            return Err(Error::corruption(format!(
                "indexed rec_id {rid} absent from posting lists"
            ))
            .into());
        }
    }
    Ok(Some(hydrated.id_to_pk.len()))
}
