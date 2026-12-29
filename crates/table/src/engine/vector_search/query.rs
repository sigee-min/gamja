use super::DenseCandidateQuery;
use crate::{
    engine::{
        TableEngine,
        codec::decode_row_with_limit,
        hybrid_search::find_vector_spec,
        projection::{enforce_split_range_snapshot, key_matches_partition},
    },
    expr::CompiledFilter,
    keys,
};
use contracts::table::{
    Item, KeyScalar, TableKey, TableSchema, VectorIndexSpec, VectorQueryReq, VectorQueryResp,
    VectorSearchHit,
};
use model::{Error, Result};
use std::sync::Arc;
use volume::Snapshot;

pub(in crate::engine) struct ResolvedVectorQuery {
    pub(in crate::engine) schema: Arc<TableSchema>,
    pub(in crate::engine) snap: Arc<Snapshot>,
    pub(in crate::engine) target_pk: Option<KeyScalar>,
}

impl TableEngine {
    pub(crate) fn vector_query_impl(&self, req: &VectorQueryReq) -> Result<VectorQueryResp> {
        req.validate()?;
        let _generation = self.read_posting_generation(req.table_id)?;
        let resolved = self.resolve_vector_query_snapshot(req, false)?;
        let vidx = find_vector_spec(&resolved.schema, &req.index_name)?;
        let filter_multiplier = if req.filter.is_some() { 16 } else { 1 };
        let main = self.collect_dense_candidates(
            &resolved.snap,
            DenseCandidateQuery {
                table_id: req.table_id,
                vidx,
                query: &req.vector,
                top_k: req.top_k,
                nprobe: req.nprobe,
                oversample: req.oversample.unwrap_or(4).max(1),
                filter_multiplier,
                target_pk: resolved.target_pk.as_ref(),
                bitset: None,
            },
        )?;
        let hits =
            self.hydrate_vector_hits(&resolved.snap, req, &resolved.schema, vidx, main.candidates)?;
        self.record_vector_query(req.table_id);
        Ok(VectorQueryResp {
            hits,
            probed_lists: main.probed_lists,
        })
    }

    pub(in crate::engine) fn resolve_vector_query_snapshot(
        &self,
        req: &VectorQueryReq,
        require_branchable: bool,
    ) -> Result<ResolvedVectorQuery> {
        let (schema, snap) = self.open_query_snapshot(
            req.table_id,
            req.consistent_read,
            require_branchable,
            |schema| {
                let vidx = find_vector_spec(schema, &req.index_name)?;
                if req.vector.len() != vidx.dimension as usize {
                    return Err(Error::InvalidArgument(
                        "query vector dimension mismatches vector index".into(),
                    ));
                }
                req.partition_key
                    .as_ref()
                    .map(|pk| {
                        pk.as_key_scalar(schema.key_schema.partition_key.kind)?
                            .encode_order_key()
                    })
                    .transpose()
            },
        )?;
        let target_pk = req
            .partition_key
            .as_ref()
            .map(|pk| pk.as_key_scalar(schema.key_schema.partition_key.kind))
            .transpose()?;
        if let Some(pk) = target_pk.as_ref() {
            enforce_split_range_snapshot(&snap, req.table_id, pk)?;
        }
        Ok(ResolvedVectorQuery {
            schema,
            snap,
            target_pk,
        })
    }

    fn hydrate_vector_hits(
        &self,
        snap: &Snapshot,
        req: &VectorQueryReq,
        schema: &TableSchema,
        vidx: &VectorIndexSpec,
        candidates: Vec<(f32, TableKey)>,
    ) -> Result<Vec<VectorSearchHit>> {
        let filter = req
            .filter
            .as_ref()
            .map(CompiledFilter::compile)
            .transpose()?;
        let mut hits = Vec::with_capacity(req.top_k);
        for (score, key) in candidates {
            if let Some(pk_filter) = &req.partition_key
                && !key_matches_partition(&key.pk, pk_filter, schema.key_schema.partition_key.kind)?
            {
                continue;
            }
            let r_key = keys::row_key(req.table_id, &key)?;
            if !req.include_item && filter.is_none() {
                hits.push(VectorSearchHit {
                    key,
                    item: None,
                    score,
                });
                if hits.len() >= req.top_k {
                    break;
                }
                continue;
            }
            self.cold_runtime.perf().record_item_hydration_read();
            let Some(item) = snap.get_with(&r_key, |raw_row| {
                decode_row_with_limit(
                    self.slab_port().as_ref(),
                    raw_row,
                    contracts::table::MAX_ITEM_BYTES,
                )
            })?
            else {
                continue;
            };
            if let Some(f) = &filter
                && !f.eval(&item)?
            {
                continue;
            }
            let out_item = format_dense_item(item, req, vidx);
            hits.push(VectorSearchHit {
                key,
                item: out_item,
                score,
            });
            if hits.len() >= req.top_k {
                break;
            }
        }
        Ok(hits)
    }
}

pub(in crate::engine) fn format_dense_item(
    mut item: Item,
    req: &VectorQueryReq,
    vidx: &VectorIndexSpec,
) -> Option<Item> {
    if !req.include_item {
        return None;
    }
    if !req.include_vector {
        item.remove(&vidx.vector_attr);
    }
    Some(item)
}
