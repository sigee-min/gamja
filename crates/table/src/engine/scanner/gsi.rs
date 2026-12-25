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
            GsiOwner, GsiPage, check_split_range, current_gsi_projection, index_projection_names,
            load_split_state_snapshot, resolve_lsi_value, validate_key_against_schema,
        },
        store_io::scan_snapshot_range,
    },
    keys,
};
use contracts::table::{
    BatchGetReq, BatchGetTableKeys, GlobalSecondaryIndex, Item, KeyScalar, LocalSecondaryIndex,
    MAX_BATCH_GET_ITEMS, MAX_WIRE_FRAME_BYTES, PartitionRange, QueryReq, QueryResp, QuerySelection,
    TableId, TableKey, TablePort, TableSchema,
};
use model::{Error, Result};
use std::collections::BTreeMap;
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
    route: &GsiPage<'_>,
    page: &mut PageCollector<'_>,
) -> Result<()> {
    let gsi_id = keys::deterministic_index_id(&gsi.name);
    let prefix = keys::gsi_pk_prefix(req.table_id, gsi_id, &prepared.parsed.pk)?;
    let (range_start, range_end) = gsi_sk_bounds(&prefix, prepared.parsed.sk.as_ref())?;
    let start_after = secondary_start_after(req, prepared, gsi_id)?;
    let schema = &prepared.schema;
    let now_secs = (engine.now_ms)() / 1000;
    if schema.has_async_gsi() {
        crate::engine::split::gsi::check_epoch(snap, schema.id, route.dir.epoch)?;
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

    let batch_size = gsi_batch_size(schema).min(req.limit.max(1));
    let mut candidates = Vec::with_capacity(batch_size);
    let mut consume = |batch: &mut Vec<GsiCandidate>| {
        route.hydrate(batch, |range, group| {
            if let Some(router) = route.router
                && let Some(peer) = router.remote(range)?
            {
                return fetch_owner(peer.as_ref(), schema, group);
            }
            for c in group {
                c.row = local(&c.base)?;
            }
            Ok(())
        })?;
        page.accept_gsi(schema, gsi, batch, now_secs, None)
    };
    scan_snapshot_range(
        snap,
        &range_start,
        range_end.as_deref(),
        start_after,
        req.scan_index_forward,
        |k, _| {
            candidates.push(GsiCandidate::decode(req.table_id, gsi_id, k)?);
            Ok(candidates.len() < batch_size || consume(&mut candidates)?)
        },
    )?;
    if !candidates.is_empty() {
        consume(&mut candidates)?;
    }
    route.revalidate()
}

// Reserve room for framing even when every owner row is at the schema limit.
pub(crate) fn gsi_batch_size(schema: &TableSchema) -> usize {
    (MAX_WIRE_FRAME_BYTES / 2 / schema.max_item_bytes()).clamp(1, MAX_BATCH_GET_ITEMS)
}

pub(crate) struct GsiCandidate {
    index: TableKey,
    pub base: TableKey,
    pub row: Option<Item>,
}
impl GsiCandidate {
    pub fn decode(table: TableId, id: u32, key: &[u8]) -> Result<Self> {
        let (pk, sk, base) = keys::decode_gsi_key(table, id, key)?;
        Ok(Self {
            index: TableKey { pk, sk },
            base,
            row: None,
        })
    }
}
impl GsiPage<'_> {
    // Owners fill slots in place. The scanner's order never changes.
    pub(in crate::engine) fn hydrate(
        &self,
        batch: &mut [GsiCandidate],
        mut read: impl FnMut(&PartitionRange, Vec<&mut GsiCandidate>) -> Result<()>,
    ) -> Result<()> {
        let mut groups = BTreeMap::new();
        for c in batch {
            let range = GsiOwner::Base(&c.base).locate(&self.dir)?;
            groups
                .entry(range.group_id)
                .or_insert_with(|| (range, Vec::new()))
                .1
                .push(c);
        }
        for (range, group) in groups.into_values() {
            read(range, group)?;
        }
        Ok(())
    }
}

impl PageCollector<'_> {
    pub(in crate::engine) fn accept_gsi(
        &mut self,
        schema: &TableSchema,
        gsi: &GlobalSecondaryIndex,
        batch: &mut Vec<GsiCandidate>,
        now: u64,
        revision: Option<blake3::Hash>,
    ) -> Result<bool> {
        for c in batch.drain(..) {
            if let Some(row) = c.row
                && let Some(item) = current_gsi_projection(schema, gsi, &c.index, row, now)?
            {
                if !self.has_budget() {
                    return Ok(false);
                }
                self.accept_secondary(c.index.pk, item, |pk| {
                    let key = keys::gsi_key(
                        schema.id,
                        keys::deterministic_index_id(&gsi.name),
                        pk,
                        c.index.sk.as_ref(),
                        &c.base,
                    )?;
                    Ok(match revision {
                        Some(hash) => [hash.as_bytes().as_slice(), &key].concat(),
                        None => key,
                    })
                })?;
            }
        }
        Ok(true)
    }
}

fn fetch_owner(
    peer: &dyn TablePort,
    schema: &TableSchema,
    group: Vec<&mut GsiCandidate>,
) -> Result<()> {
    // Stale entries can share a base key. Request it once and fill every slot.
    let mut positions = BTreeMap::<_, Vec<_>>::new();
    let mut keys = Vec::new();
    for c in group {
        let slots = positions.entry(c.base.encode_composite_key()?).or_default();
        if slots.is_empty() {
            keys.push(c.base.clone());
        }
        slots.push(&mut c.row);
    }
    let request = BatchGetReq {
        page_bytes: None,
        tables: vec![BatchGetTableKeys {
            table_id: schema.id,
            keys,
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        }],
    };
    let mut reply = peer
        .with_schema_fences(&[(schema.id, schema.incarnation_fingerprint())])
        .ok_or_else(|| Error::conflict("GSI owner cannot enforce schema fence"))?
        .batch_get(&request)?;
    let Some(table) = reply
        .tables
        .pop()
        .filter(|t| t.table_id == schema.id && reply.tables.is_empty())
    else {
        return Err(Error::corruption("unexpected GSI BatchGet response table"));
    };
    if !table.unprocessed_keys.is_empty() {
        return Err(Error::resource_exhausted(
            "GSI owner deferred keys, retry the page",
        ));
    }
    for item in table.items {
        let key = TableKey::from_item(&item, &schema.key_schema)?.encode_composite_key()?;
        let mut slots = positions
            .remove(&key)
            .ok_or_else(|| Error::corruption("unexpected GSI BatchGet response key"))?;
        if let Some((last, others)) = slots.split_last_mut() {
            for slot in others {
                **slot = Some(item.clone());
            }
            **last = Some(item);
        }
    }
    Ok(())
}
