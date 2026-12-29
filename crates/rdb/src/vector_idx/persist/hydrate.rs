//! Read-only snapshot reconstruction and validation for persisted `crates/rdb` `pgvector` indexes.

use super::codec::{
    VectorIndexManifest, decode_manifest, decode_record, manifest_key, posting_prefix, raw_key,
    record_prefix,
};
use crate::vector_idx::VectorIndexKey;
use contracts::{rdb::RdbResult, slab::SlabPort};
use model::Error;
use std::{collections::BTreeMap, sync::Arc};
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

/// Hydrate a persisted vector index (`CentroidDirectory` from `SlabFabric`, postings & record
/// mappings from `volume::Store`). Returns `Ok(None)` when no persisted manifest exists.
pub(in crate::vector_idx) fn hydrate_persisted_index(
    key: VectorIndexKey,
    store: &Store,
    slab: &dyn SlabPort,
) -> RdbResult<Option<HydratedVectorIndex>> {
    let snap = store.snapshot()?;
    let Some(manifest) = snap
        .get_with(&manifest_key(key), |v| Ok(decode_manifest(v)))?
        .transpose()?
    else {
        return Ok(None);
    };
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
