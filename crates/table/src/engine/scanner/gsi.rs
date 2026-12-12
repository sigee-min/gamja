#![forbid(unsafe_code)]
//! Secondary index (`LSI` and `GSI`) cursor start resolution and snapshot query execution.

use super::{PageCollector, PreparedQuery, gsi_sk_bounds, lsi_sk_bounds};
use crate::{
    engine::{
        TableEngine,
        cdc_gate::has_async_gsi,
        pipeline::decode_and_project_row,
        projection::{
            GsiCandidate, LocalGsiResolver, check_split_range, current_gsi_projection,
            load_split_state_snapshot, resolve_lsi_item_from_snap, validate_key_against_schema,
        },
        store_io::scan_snapshot_range,
    },
    keys,
};
use contracts::table::{
    GlobalSecondaryIndex, KeyScalar, LocalSecondaryIndex, QueryReq, QueryResp, TableKey,
};
use model::{Error, Result};
use volume::Snapshot;

fn secondary_sk_start_after(
    prefix: &[u8],
    sk: &KeyScalar,
    scan_index_forward: bool,
) -> Result<Option<Vec<u8>>> {
    let mut key_prefix = prefix.to_vec();
    key_prefix.extend_from_slice(&sk.encode_order_key()?);
    key_prefix.push(b'/');
    if scan_index_forward {
        Ok(keys::prefix_end(&key_prefix).map(|_| {
            key_prefix.extend_from_slice(&[0xFF; 8]);
            key_prefix
        }))
    } else {
        Ok(Some(key_prefix))
    }
}

pub(crate) fn lsi_query_start_after(
    prefix: &[u8],
    lsi: &LocalSecondaryIndex,
    pk: &KeyScalar,
    exclusive_start_key: Option<&TableKey>,
    scan_index_forward: bool,
) -> Result<Option<Vec<u8>>> {
    let Some(k) = exclusive_start_key else {
        return Ok(None);
    };
    k.validate()?;
    if !k.pk.eq_canonical(pk)? {
        return Err(Error::InvalidArgument(
            "exclusive_start_key partition key mismatches KeyCondition".into(),
        ));
    }
    let lsi_sk = k.sk.as_ref().ok_or(Error::InvalidArgument(
        "exclusive_start_key on LSI query must include sort key".into(),
    ))?;
    if lsi_sk.kind() != lsi.sort_key.kind {
        return Err(Error::InvalidArgument(
            "exclusive_start_key sort key type mismatches LSI sort key".into(),
        ));
    }
    secondary_sk_start_after(prefix, lsi_sk, scan_index_forward)
}

/// Branch views use logical index keys and their own visibility rules.
pub(crate) fn gsi_query_start_after(
    prefix: &[u8],
    gsi: &GlobalSecondaryIndex,
    pk: &KeyScalar,
    exclusive_start_key: Option<&TableKey>,
    scan_index_forward: bool,
) -> Result<Option<Vec<u8>>> {
    let Some(k) = exclusive_start_key else {
        return Ok(None);
    };
    validate_key_against_schema(k, &gsi.key_schema)?;
    if !k.pk.eq_canonical(pk)? {
        return Err(Error::InvalidArgument(
            "exclusive_start_key partition key mismatches KeyCondition".into(),
        ));
    }
    match &k.sk {
        Some(gsi_sk) => secondary_sk_start_after(prefix, gsi_sk, scan_index_forward),
        None => Ok(None),
    }
}

pub(super) fn execute_lsi_query(
    snap: &Snapshot,
    slab: &dyn contracts::slab::SlabPort,
    req: &QueryReq,
    prepared: &PreparedQuery<'_>,
    lsi: &LocalSecondaryIndex,
) -> Result<QueryResp> {
    let lsi_id = keys::deterministic_index_id(&lsi.name);
    let prefix = keys::lsi_pk_prefix(req.table_id, lsi_id, &prepared.parsed.pk)?;
    let (range_start, range_end) = lsi_sk_bounds(&prefix, prepared.parsed.sk.as_ref())?;
    let start_after = lsi_query_start_after(
        &prefix,
        lsi,
        &prepared.parsed.pk,
        req.exclusive_start_key.as_ref(),
        req.scan_index_forward,
    )?;
    let mut page = PageCollector::new(req.limit, prepared.filter.as_ref(), prepared.proj.as_ref());

    scan_snapshot_range(
        snap,
        &range_start,
        range_end.as_deref(),
        start_after.as_deref(),
        req.scan_index_forward,
        |k, v| {
            if !page.has_budget() {
                return Ok(false);
            }
            let (row_pk, lsi_sk, base_sk) = keys::decode_lsi_key(req.table_id, lsi_id, k)?;
            let base_key = TableKey {
                pk: row_pk.clone(),
                sk: Some(base_sk),
            };
            let Some(item) =
                resolve_lsi_item_from_snap(snap, slab, &prepared.schema, lsi, &base_key, v)?
            else {
                return Ok(true);
            };
            page.accept(
                TableKey {
                    pk: row_pk,
                    sk: Some(lsi_sk),
                },
                item,
            )?;
            Ok(true)
        },
    )?;

    Ok(page.into_query_resp())
}

// A logical GSI key identifies a group, not a row. Keep the partition
// routable and carry the exact physical position in the opaque cursor.
fn gsi_resume_position<'a>(
    req: &'a QueryReq,
    prepared: &PreparedQuery<'_>,
    gsi: &GlobalSecondaryIndex,
    gsi_id: u32,
) -> Result<Option<&'a [u8]>> {
    let Some(cursor) = &req.exclusive_start_key else {
        return Ok(None);
    };
    let invalid = || Error::InvalidArgument("invalid GSI continuation key".into());
    let Some(KeyScalar::Binary(position)) = &cursor.sk else {
        return Err(invalid());
    };
    let (pk, sk, base) =
        keys::decode_gsi_key(req.table_id, gsi_id, position).map_err(|_| invalid())?;
    if !cursor.pk.eq_canonical(&prepared.parsed.pk)? || !pk.eq_canonical(&cursor.pk)? {
        return Err(invalid());
    }
    validate_key_against_schema(&TableKey { pk, sk }, &gsi.key_schema)?;
    validate_key_against_schema(&base, &prepared.schema.key_schema)?;
    Ok(Some(position))
}

pub(super) fn execute_gsi_query(
    snap: &Snapshot,
    engine: &TableEngine,
    req: &QueryReq,
    prepared: &PreparedQuery<'_>,
    gsi: &GlobalSecondaryIndex,
) -> Result<QueryResp> {
    let gsi_id = keys::deterministic_index_id(&gsi.name);
    let prefix = keys::gsi_pk_prefix(req.table_id, gsi_id, &prepared.parsed.pk)?;
    let (range_start, range_end) = gsi_sk_bounds(&prefix, prepared.parsed.sk.as_ref())?;
    let start_after = gsi_resume_position(req, prepared, gsi, gsi_id)?;
    let mut page = PageCollector::new(req.limit, prepared.filter.as_ref(), prepared.proj.as_ref());

    let schema = &prepared.schema;
    let now_secs = (engine.now_ms)() / 1000;
    // Synchronous platform indexes are always written alongside the base row.
    let resolver = if has_async_gsi(schema) {
        engine.gsi_resolver.as_ref()
    } else {
        &LocalGsiResolver
    };
    let route = resolver.begin(schema.id, &gsi.name, &prepared.parsed.pk)?;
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
    let mut last_base = None;
    let mut consume = |page: &mut PageCollector<'_>,
                       batch: &mut Vec<GsiCandidate>|
     -> Result<bool> {
        let rows = route.resolve(schema, batch, &local)?;
        if rows.len() != batch.len() {
            return Err(Error::corruption(
                "GSI resolver returned wrong batch length",
            ));
        }
        for (candidate, row) in batch.drain(..).zip(rows) {
            if !page.has_budget() {
                return Ok(false);
            }
            if let Some(row) = row
                && let Some(item) = current_gsi_projection(schema, gsi, &candidate, row, now_secs)?
            {
                page.accept(candidate.index, item)?;
                last_base = Some(candidate.base);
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
            if !page.has_budget() {
                return Ok(false);
            }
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
    let mut response = page.into_query_resp();
    if let Some(cursor) = &mut response.last_evaluated_key {
        let base = last_base.ok_or_else(|| Error::corruption("missing GSI cursor base key"))?;
        cursor.sk = Some(KeyScalar::Binary(keys::gsi_key(
            req.table_id,
            gsi_id,
            &cursor.pk,
            cursor.sk.as_ref(),
            &base,
        )?));
    }
    route.revalidate()?;
    Ok(response)
}
