use super::cache::{CachedSpfreshIndex, LoadedSearchList};
use crate::{
    engine::{
        TableEngine,
        codec::{SpfreshMapEntry, decode_spfresh_table_key},
    },
    keys,
};
use contracts::table::{TableId, TableKey};
use model::{Error, Result};
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};
use vector::{
    DocBitset, SearchHit,
    spfresh::{PostingListId, VectorRecordId},
};
use volume::Snapshot;

impl TableEngine {
    pub(crate) fn load_search_list_meta(
        &self,
        snap: &Snapshot,
        cached: &CachedSpfreshIndex,
        table_id: TableId,
        vidx_id: u32,
        list_id: PostingListId,
        loaded_meta: &mut HashMap<PostingListId, LoadedSearchList>,
    ) -> Result<Arc<vector::spfresh::PostingList>> {
        if let Some(existing) = loaded_meta.get(&list_id) {
            return Ok(Arc::clone(&existing.list));
        }
        let cold = cached
            .cold_manifest
            .as_ref()
            .filter(|m| m.lists.contains_key(&list_id));
        let list = if let Some(manifest) = cold {
            self.load_cold_posting_list(table_id, vidx_id, manifest, list_id)?
        } else {
            cached.load_hot_list(snap, self.slab_port().as_ref(), table_id, vidx_id, list_id)?
        };
        let entries = &cached.directory.entries;
        let index = entries
            .binary_search_by_key(&list_id, |e| e.list_id)
            .map_err(|_| Error::corruption("posting missing from directory"))?;
        list.check_generation(&entries[index], &cached.directory.config)?;
        loaded_meta.insert(
            list_id,
            LoadedSearchList {
                list: Arc::clone(&list),
                hot_raw_vecs: None,
                is_cold: cold.is_some(),
                cold_raw_chunks: HashMap::new(),
            },
        );
        Ok(list)
    }

    pub(crate) fn fetch_raw_rerank_vectors(
        &self,
        source: (&Snapshot, TableId, u32),
        cached: &CachedSpfreshIndex,
        meta: &mut HashMap<PostingListId, LoadedSearchList>,
        targets: &[(PostingListId, usize, VectorRecordId)],
        out_f32: &mut [f32],
    ) -> Result<()> {
        let dim = cached.directory.config.dim;
        let raw_encoding = cached.directory.config.raw_encoding;
        let raw_stride = raw_encoding.bytes_per_vec(dim);
        let mut hot_targets: Vec<(usize, PostingListId, usize)> = Vec::with_capacity(targets.len());
        let mut cold_targets: Vec<(usize, PostingListId, usize)> = if cached.cold_manifest.is_some()
        {
            Vec::with_capacity(targets.len())
        } else {
            Vec::new()
        };

        for (out_idx, &(list_id, slot, record_id)) in targets.iter().enumerate() {
            let info = meta.get(&list_id).ok_or(Error::NotFound)?;
            if info.list.spec.dim != dim || info.list.spec.raw_encoding != raw_encoding {
                return Err(Error::corruption("posting layout disagrees with directory"));
            }
            if info.list.record_ids.get(slot) != Some(&record_id) {
                return Err(Error::corruption("rerank slot record_id mismatch"));
            }
            if info.is_cold {
                cold_targets.push((out_idx, list_id, slot));
            } else {
                hot_targets.push((out_idx, list_id, slot));
            }
        }

        if !hot_targets.is_empty() {
            hot_targets.sort_unstable_by_key(|&(_, list_id, slot)| (list_id, slot));
            let slab = self.slab_port().as_ref();
            for (out_idx, list_id, slot) in hot_targets {
                let info = meta.get_mut(&list_id).ok_or(Error::NotFound)?;
                let raw_vecs = match &info.hot_raw_vecs {
                    Some(b) => b,
                    None => {
                        let (snap, table_id, vidx_id) = source;
                        let bytes = crate::engine::store_io::load_hot_raw(
                            snap, slab, table_id, vidx_id, &info.list,
                        )?;
                        info.hot_raw_vecs.insert(bytes)
                    }
                };
                let start = slot
                    .checked_mul(raw_stride)
                    .ok_or_else(|| Error::corruption("hot raw vector offset overflow"))?;
                let end = start
                    .checked_add(raw_stride)
                    .filter(|&end| end <= raw_vecs.len())
                    .ok_or_else(|| Error::corruption("hot raw vector slot out of bounds"))?;
                raw_encoding.decode_slice_to_f32(
                    &raw_vecs[start..end],
                    &mut out_f32[out_idx * dim..(out_idx + 1) * dim],
                )?;
            }
        }

        if !cold_targets.is_empty() {
            let cold_manifest = cached.cold_manifest.as_ref().ok_or(Error::NotFound)?;
            cold_targets.sort_unstable_by_key(|&(_, list_id, slot)| (list_id, slot));
            self.fetch_cold_raw_vectors(
                cold_manifest,
                raw_encoding,
                dim,
                meta,
                &cold_targets,
                out_f32,
            )?;
        }

        Ok(())
    }
}

pub(super) fn resolve_shadowed_ids(
    snap: &Snapshot,
    table_id: TableId,
    vidx_id: u32,
    shadowed: &HashSet<TableKey>,
) -> Result<HashSet<VectorRecordId>> {
    if shadowed.is_empty() {
        return Ok(HashSet::new());
    }
    let mut map_keys: Vec<Vec<u8>> = Vec::with_capacity(shadowed.len());
    for key in shadowed {
        let comp_key = key.encode_composite_key()?;
        map_keys.push(keys::spfresh_map_key(table_id, vidx_id, &comp_key)?);
    }
    map_keys.sort_unstable();
    map_keys.dedup();

    let mut ids = HashSet::with_capacity(map_keys.len());
    for chunk in map_keys.chunks(volume::tree::MAX_INLINE_LOOKUPS) {
        let key_refs: Vec<&[u8]> = chunk.iter().map(Vec::as_slice).collect();
        snap.visit_inline_sorted(&key_refs, |_idx, raw| {
            if let Some(raw) = raw {
                let entry = SpfreshMapEntry::decode(raw)?;
                ids.insert(entry.record_id);
            }
            Ok(())
        })?;
    }
    Ok(ids)
}

pub(super) fn resolve_spfresh_key(
    snap: &Snapshot,
    cached: &CachedSpfreshIndex,
    table_id: TableId,
    vidx_id: u32,
    record_id: VectorRecordId,
) -> Result<TableKey> {
    if let Some(key) = cached.record_to_key.get(record_id) {
        return Ok(key.clone());
    }
    let id_key = keys::spfresh_id_key(table_id, vidx_id, record_id)?;
    snap.get_with(&id_key, decode_spfresh_table_key)?
        .ok_or_else(|| Error::corruption("spfresh_id missing vector record"))
}

pub(super) struct RerankCollectCtx<'a> {
    pub(super) snap: &'a Snapshot,
    pub(super) cached: &'a CachedSpfreshIndex,
    pub(super) table_id: TableId,
    pub(super) vidx_id: u32,
    pub(super) hits: &'a [SearchHit],
    pub(super) shadowed: &'a HashSet<TableKey>,
}

fn assign_resolved_slots(
    slots: &[(VectorRecordId, usize)],
    key: TableKey,
    resolved: &mut [Option<TableKey>],
) {
    if let Some((&(_, last), rest)) = slots.split_last() {
        for &(_, slot) in rest {
            resolved[slot] = Some(key.clone());
        }
        resolved[last] = Some(key);
    }
}

fn resolve_id_keys_batch(
    snap: &Snapshot,
    table_id: TableId,
    vidx_id: u32,
    misses: &mut [(VectorRecordId, usize)],
    resolved: &mut [Option<TableKey>],
) -> Result<()> {
    misses.sort_unstable_by_key(|&(id, _)| id);
    let mut unique_keys: Vec<(Vec<u8>, usize, usize)> = Vec::with_capacity(misses.len());
    let mut start = 0usize;
    while start < misses.len() {
        let record_id = misses[start].0;
        let mut end = start + 1;
        while end < misses.len() && misses[end].0 == record_id {
            end += 1;
        }
        let id_key = keys::spfresh_id_key(table_id, vidx_id, record_id)?;
        unique_keys.push((id_key, start, end));
        start = end;
    }
    unique_keys.sort_unstable_by(|a, b| a.0.cmp(&b.0));

    for chunk in unique_keys.chunks(volume::tree::MAX_INLINE_LOOKUPS) {
        let key_refs: Vec<&[u8]> = chunk.iter().map(|(k, _, _)| k.as_slice()).collect();
        match snap.visit_inline_sorted(&key_refs, |idx, raw| {
            let raw_key =
                raw.ok_or_else(|| Error::corruption("spfresh_id missing vector record"))?;
            let key = decode_spfresh_table_key(raw_key)?;
            let (_, m_start, m_end) = chunk[idx];
            assign_resolved_slots(&misses[m_start..m_end], key, resolved);
            Ok(())
        }) {
            Ok(()) => {}
            Err(Error::Corruption(msg)) if msg.contains("overflow value") => {
                for (id_key, m_start, m_end) in chunk {
                    let first_slot = misses[*m_start].1;
                    if resolved[first_slot].is_none() {
                        let key = snap
                            .get_with(id_key, decode_spfresh_table_key)?
                            .ok_or_else(|| Error::corruption("spfresh_id missing vector record"))?;
                        assign_resolved_slots(&misses[*m_start..*m_end], key, resolved);
                    }
                }
            }
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

pub(super) fn collect_hits(
    ctx: RerankCollectCtx<'_>,
    out: &mut Vec<(f32, TableKey)>,
) -> Result<()> {
    if ctx.hits.is_empty() {
        return Ok(());
    }
    let mut resolved: Vec<Option<TableKey>> = vec![None; ctx.hits.len()];
    let mut misses: Vec<(VectorRecordId, usize)> = Vec::new();
    for (idx, hit) in ctx.hits.iter().enumerate() {
        if let Some(key) = ctx.cached.record_to_key.get(hit.id) {
            resolved[idx] = Some(key.clone());
        } else {
            misses.push((hit.id, idx));
        }
    }
    if !misses.is_empty() {
        resolve_id_keys_batch(
            ctx.snap,
            ctx.table_id,
            ctx.vidx_id,
            &mut misses,
            &mut resolved,
        )?;
    }

    out.reserve(ctx.hits.len());
    for (hit, key_opt) in ctx.hits.iter().zip(resolved) {
        let key = key_opt.ok_or_else(|| Error::corruption("spfresh_id missing vector record"))?;
        if !ctx.shadowed.contains(&key) {
            out.push((hit.distance, key));
        }
    }
    Ok(())
}

pub(super) type AllowIdFn = Arc<dyn Fn(u64) -> bool + Send + Sync>;

pub(super) fn build_allow_id(
    cached: &Arc<CachedSpfreshIndex>,
    pk_ord: Option<Vec<u8>>,
    shadowed_ids: Option<HashSet<VectorRecordId>>,
    bitset: Option<Arc<DocBitset>>,
) -> Option<AllowIdFn> {
    if pk_ord.is_none() && shadowed_ids.is_none() && bitset.is_none() {
        return None;
    }
    let cached = Arc::clone(cached);
    Some(Arc::new(move |id| {
        if let Some(excluded) = shadowed_ids.as_ref()
            && excluded.contains(&id)
        {
            return false;
        }
        if let Some(pk) = pk_ord.as_ref()
            && !cached
                .pk_index
                .get(pk)
                .is_some_and(|entry| entry.vec_ids.binary_search(&id).is_ok())
        {
            return false;
        }
        if let Some(bs) = bitset.as_ref()
            && !cached
                .record_to_doc
                .get(id)
                .is_some_and(|doc_id| bs.contains(doc_id))
        {
            return false;
        }
        true
    }))
}

