#![forbid(unsafe_code)]
//! Secondary index (`LSI` and `GSI`) cursor start resolution and snapshot query execution.

use super::{PageCollector, PreparedQuery, ResolvedIndex, gsi_sk_bounds, lsi_sk_bounds};
use crate::{
    engine::{
        TableEngine,
        branch_view::ReadView,
        codec::decode_row_from_snapshot_with_limit,
        pipeline::decode_and_project_row,
        projection::{
            GsiCandidate, GsiPage, check_split_range, current_gsi_projection,
            index_projection_names, load_split_state_snapshot, resolve_lsi_value,
            validate_key_against_schema,
        },
        store_io::scan_snapshot_range,
    },
    keys,
};
use contracts::table::{
    GlobalSecondaryIndex, KeyScalar, LocalSecondaryIndex, QueryReq, QueryResp, QuerySelection,
    TableKey,
};
use model::{Error, Result};
use volume::Snapshot;

// Both snapshot and overlay scans exclude the exact physical entry in either direction.
pub(crate) fn secondary_start_after<'a>(
    req: &'a QueryReq,
    prepared: &PreparedQuery<'_>,
    index_id: u32,
) -> Result<Option<&'a [u8]>> {
    let Some(cursor) = &req.exclusive_start_key else {
        return Ok(None);
    };
    let invalid = || Error::InvalidArgument("invalid secondary continuation key".into());
    let Some(KeyScalar::Binary(position)) = &cursor.sk else {
        return Err(invalid());
    };
    if !cursor.pk.eq_canonical(&prepared.parsed.pk)? {
        return Err(invalid());
    }
    let base = match prepared.index() {
        ResolvedIndex::Lsi(lsi) => {
            let (pk, sk, base_sk) =
                keys::decode_lsi_key(req.table_id, index_id, position).map_err(|_| invalid())?;
            if !pk.eq_canonical(&cursor.pk)? || sk.kind() != lsi.sort_key.kind {
                return Err(invalid());
            }
            TableKey {
                pk: cursor.pk.clone(),
                sk: Some(sk),
            }
            .validate()?;
            TableKey {
                pk,
                sk: Some(base_sk),
            }
        }
        ResolvedIndex::Gsi(gsi) => {
            let (pk, sk, base) =
                keys::decode_gsi_key(req.table_id, index_id, position).map_err(|_| invalid())?;
            if !pk.eq_canonical(&cursor.pk)? {
                return Err(invalid());
            }
            validate_key_against_schema(&TableKey { pk, sk }, &gsi.key_schema)?;
            base
        }
        ResolvedIndex::Primary => return Err(invalid()),
    };
    validate_key_against_schema(&base, &prepared.schema.key_schema)?;
    Ok(Some(position))
}

pub(super) fn execute_lsi_query(
    snap: &Snapshot,
    view: &ReadView,
    slab: &dyn contracts::slab::SlabPort,
    req: &QueryReq,
    prepared: &PreparedQuery<'_>,
    lsi: &LocalSecondaryIndex,
) -> Result<QueryResp> {
    let lsi_id = keys::deterministic_index_id(&lsi.name);
    let prefix = keys::lsi_pk_prefix(req.table_id, lsi_id, &prepared.parsed.pk)?;
    let (range_start, range_end) = lsi_sk_bounds(&prefix, prepared.parsed.sk.as_ref())?;
    let start_after = secondary_start_after(req, prepared, lsi_id)?;
    let max_item_bytes = prepared.schema.max_item_bytes();
    let mut page = PageCollector::new(req.limit, prepared.filter.as_ref(), prepared.proj.as_ref());

    let expand = match &req.selection {
        QuerySelection::Declared => false,
        QuerySelection::All => true,
        QuerySelection::Specific(_) => {
            index_projection_names(&prepared.schema, &[&lsi.sort_key.name], &lsi.projection)
                .is_some_and(|names| {
                    prepared
                        .proj
                        .as_ref()
                        .is_some_and(|p| p.roots().any(|root| !names.contains(root)))
                })
        }
    };

    view.scan_range(
        snap,
        &range_start,
        range_end.as_deref(),
        start_after,
        req.scan_index_forward,
        |k, v| {
            let (row_pk, _, base_sk) = keys::decode_lsi_key(req.table_id, lsi_id, k)?;
            let base_key = TableKey {
                pk: row_pk,
                sk: Some(base_sk),
            };
            let row_key = keys::row_key(req.table_id, &base_key)?;
            Ok(view
                .with_live_row(snap, &row_key, |raw| {
                    if !page.has_budget() {
                        return Ok(false);
                    }
                    if let Some(item) = resolve_lsi_value(
                        &prepared.schema,
                        lsi,
                        v,
                        expand,
                        || decode_row_from_snapshot_with_limit(snap, slab, raw, max_item_bytes),
                        |image| page.evaluate_secondary(base_key.pk, image, |_| Ok(k.to_vec())),
                    )? {
                        page.push(item);
                    }
                    Ok(true)
                })?
                .unwrap_or(true))
        },
    )?;

    Ok(page.into_query_resp())
}

pub(super) fn execute_gsi_query(
    snap: &Snapshot,
    engine: &TableEngine,
    req: &QueryReq,
    prepared: &PreparedQuery<'_>,
    gsi: &GlobalSecondaryIndex,
    route: &dyn GsiPage,
) -> Result<QueryResp> {
    let gsi_id = keys::deterministic_index_id(&gsi.name);
    let prefix = keys::gsi_pk_prefix(req.table_id, gsi_id, &prepared.parsed.pk)?;
    let (range_start, range_end) = gsi_sk_bounds(&prefix, prepared.parsed.sk.as_ref())?;
    let start_after = secondary_start_after(req, prepared, gsi_id)?;
    let mut page = PageCollector::new(req.limit, prepared.filter.as_ref(), prepared.proj.as_ref());

    let schema = &prepared.schema;
    let now_secs = (engine.now_ms)() / 1000;
    if schema.has_async_gsi() {
        crate::engine::split::gsi::check_epoch(snap, schema.id, route.epoch())?;
    }
    let split = load_split_state_snapshot(snap, schema.id)?;
    let local = |key: &TableKey| {
        check_split_range(&split, schema.id, &key.pk)?;
        snap.get_with(&keys::row_key(schema.id, key)?, |raw| {
            decode_and_project_row(
                snap,
                engine.slab_port().as_ref(),
                raw,
                None,
                schema.max_item_bytes(),
            )
        })
        .map(Option::flatten)
    };
    // Reserve room for framing even when every owner row is at the schema limit.
    let batch_size = (contracts::table::MAX_WIRE_FRAME_BYTES / 2 / schema.max_item_bytes())
        .clamp(1, contracts::table::MAX_BATCH_GET_ITEMS)
        .min(req.limit.max(1));
    let mut candidates = Vec::with_capacity(batch_size);
    let consume = |page: &mut PageCollector<'_>, batch: &mut Vec<GsiCandidate>| -> Result<bool> {
        let rows = route.resolve(schema, batch, &local)?;
        if rows.len() != batch.len() {
            return Err(Error::corruption(
                "GSI resolver returned wrong batch length",
            ));
        }
        for (candidate, row) in batch.drain(..).zip(rows) {
            if let Some(row) = row
                && let Some(item) = current_gsi_projection(schema, gsi, &candidate, row, now_secs)?
            {
                if !page.has_budget() {
                    return Ok(false);
                }
                let TableKey { pk, sk } = candidate.index;
                page.accept_secondary(pk, item, |pk| {
                    keys::gsi_key(req.table_id, gsi_id, pk, sk.as_ref(), &candidate.base)
                })?;
            }
        }
        Ok(true)
    };
    scan_snapshot_range(
        snap,
        &range_start,
        range_end.as_deref(),
        start_after,
        req.scan_index_forward,
        |k, _| {
            let (pk, sk, base) = keys::decode_gsi_key(req.table_id, gsi_id, k)?;
            candidates.push(GsiCandidate {
                index: TableKey { pk, sk },
                base,
            });
            Ok(candidates.len() < batch_size || consume(&mut page, &mut candidates)?)
        },
    )?;
    if !candidates.is_empty() {
        consume(&mut page, &mut candidates)?;
    }
    route.revalidate()?;
    Ok(page.into_query_resp())
}
