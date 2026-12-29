//! Atomic single-item transition projection across Primary Row, LSIs, TTL, `vec_delta`, and CDC.

mod gsi;
mod preimage;
mod split_fence;

pub(super) use gsi::GsiPage;
pub(super) use gsi::project_gsi_entries;
pub use gsi::{GsiOwner, GsiResolver};
pub(crate) use preimage::{RowPreimage, load_row_preimage_tx, load_row_tx};
pub(crate) use split_fence::{
    check_split_range, enforce_split_range_snapshot, enforce_split_range_tx,
    load_split_state_snapshot, load_split_state_tx,
};

use crate::{
    engine::{
        cdc_gate::{CdcEmission, maybe_emit_cdc_tx},
        codec::{
            TableCounters, decode_lsi_value_with_limit, encode_lsi_value_with_limit,
            encode_row_for_write_tx_with_limit, encode_vec_delta_live, encode_vec_delta_tombstone,
            stored_row_logical_bytes,
        },
        write_tx::TableWriteTx,
    },
    keys,
};
use contracts::table::{
    AttributeType, AttributeValue, GlobalSecondaryIndex, Item, KeyScalar, LocalSecondaryIndex,
    MISSING_SORT_KEY, PartitionId, Projection, TableId, TableKey, TableSchema, UNEXPECTED_SORT_KEY,
};
use model::{Error, Result};
use std::{borrow::Cow, collections::BTreeSet};

/// Reads a `TableSchema` from an active `TableWriteTx`.
pub(crate) fn load_schema_tx(tx: &TableWriteTx, table_id: TableId) -> Result<TableSchema> {
    let key = keys::meta_key(table_id, b"schema")?;
    tx.with_value(&key, contracts::table::decode_table_schema)?
        .ok_or(Error::NotFound)
}

/// Input parameters for [`apply_item_transition`].
pub(crate) struct ItemTransition<'a> {
    pub(crate) schema: &'a TableSchema,
    pub(crate) partition_id: PartitionId,
    pub(crate) key: &'a TableKey,
    pub(crate) old: &'a RowPreimage,
    pub(crate) new_item: Option<&'a Item>,
    /// Optional pre-encoded zero-copy Slab row (`ROW_TAG_SLAB*`) from partition split import.
    /// When `Some`, persists these exact bytes without re-uploading or re-pinning Slab chunks
    /// while projecting secondary indexes from `new_item`.
    pub(crate) preencoded_raw: Option<&'a [u8]>,
    pub(crate) timestamp_ms: u64,
    pub(crate) cdc: CdcEmission,
}

/// Synchronous projections only. User GSIs are maintained asynchronously via CDC.
#[derive(Default, PartialEq)]
pub(super) struct SecondaryProjections<'a> {
    lsi: bool,
    sync_gsi: bool,
    ttl_attr: Option<&'a str>,
    vector: bool,
    hybrid: bool,
}

impl<'a> SecondaryProjections<'a> {
    pub(super) fn for_schema(schema: &'a TableSchema) -> Self {
        let ttl = schema.ttl.as_ref().filter(|ttl| ttl.enabled);
        Self {
            lsi: !schema.lsis.is_empty(),
            sync_gsi: schema.is_platform_managed() && !schema.gsis.is_empty(),
            ttl_attr: ttl.map(|ttl| ttl.attr_name.as_str()),
            vector: !schema.vector_indexes.is_empty(),
            hybrid: !schema.sparse_indexes.is_empty()
                || !schema.payload_indexes.is_empty()
                || !schema.multi_vector_indexes.is_empty(),
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// Atomically applies an item transition (`old -> new`) across Primary row, LSIs, TTL,
/// `vec_delta`, table counters, and demand-gated `/cdc/` outbox inside `tx`.
pub(crate) fn apply_item_transition(
    tx: &mut TableWriteTx,
    transition: ItemTransition<'_>,
) -> Result<()> {
    project_transition(tx, transition, TransitionKind::Logical, None)
}

/// Same as [`apply_item_transition`], reusing a `row_key` already encoded for
/// `(transition.schema.id, transition.key)` within the same transaction.
pub(super) fn apply_item_transition_with_row_key(
    tx: &mut TableWriteTx,
    transition: ItemTransition<'_>,
    row_key: Vec<u8>,
) -> Result<()> {
    project_transition(tx, transition, TransitionKind::Logical, Some(row_key))
}

enum TransitionKind {
    Logical,
    SplitRemoval,
}

/// Split cleanup may already have purged the watermark on an earlier page.
/// Keep physical projections and extent releases independent of root retirement.
pub(super) fn remove_split_row(
    tx: &mut TableWriteTx,
    transition: ItemTransition<'_>,
) -> Result<()> {
    project_transition(tx, transition, TransitionKind::SplitRemoval, None)
}

fn project_transition(
    tx: &mut TableWriteTx,
    transition: ItemTransition<'_>,
    kind: TransitionKind,
    row_key: Option<Vec<u8>>,
) -> Result<()> {
    let schema = transition.schema;
    tx.record_table_schema(schema);
    let key = transition.key;
    let old_item = transition.old.item.as_ref();
    let old_logical_bytes = transition.old.logical_bytes;
    let new_item = transition.new_item;
    let table_id = schema.id;
    let r_key = match row_key {
        Some(r_key) => r_key,
        None => {
            #[cfg(test)]
            ROW_KEY_ENCODES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            keys::row_key(table_id, key)?
        }
    };
    let retirement = super::kv_retirement::owns(schema);
    let acquired = transition
        .old
        .descriptor
        .as_deref()
        .is_some_and(contracts::slab::acquisition::row::owned);
    if retirement {
        if !acquired {
            super::kv_retirement::release_preimage(tx, &transition, &r_key)?;
        }
        if matches!(kind, TransitionKind::Logical) {
            super::kv_retirement::project(tx, &transition)?;
        }
    }
    let max_item_bytes = schema.max_item_bytes();
    let new_logical_bytes = if let Some(item) = new_item {
        validate_platform_key_not_reserved(schema, key)?;
        let extracted = TableKey::from_item(item, &schema.key_schema)?;
        if &extracted != key {
            return Err(Error::InvalidArgument(
                "item primary key attributes do not match target key".into(),
            ));
        }
        let encoded = match transition.preencoded_raw {
            Some(raw) => raw.to_vec(),
            None => encode_row_for_write_tx_with_limit(tx, item, None, max_item_bytes)?,
        };
        let logical = stored_row_logical_bytes(&encoded)?;
        if retirement && !contracts::slab::acquisition::row::owned(&encoded) {
            super::kv_retirement::record_pin(tx, &transition, &encoded)?;
        }
        tx.stage_projected_row(r_key, Some(encoded), transition.old)?;
        logical
    } else {
        if old_item.is_some() {
            tx.stage_projected_row(r_key, None, transition.old)?;
        }
        0
    };

    if !retirement && !acquired {
        transition.old.schedule_releases(tx);
    }

    let projections = SecondaryProjections::for_schema(schema);
    if projections.lsi {
        project_lsis(tx, schema, key, old_item, new_item)?;
    }
    validate_gsi_key_types(schema, new_item)?;
    if projections.sync_gsi {
        crate::engine::platform::project_gsis_sync(tx, schema, key, old_item, new_item)?;
    }
    if let Some(attr) = projections.ttl_attr {
        project_ttl(tx, table_id, attr, key, old_item, new_item)?;
    }
    if projections.vector {
        project_vec_deltas(tx, schema, key, new_item)?;
    }
    if projections.hybrid {
        crate::engine::hybrid::proj::project_hybrid_indexes_tx(tx, schema, key, new_item)?;
    }

    if old_item.is_none() && new_item.is_none() {
        return Ok(());
    }

    let mut counters = load_counters_tx(tx, table_id)?;
    match (old_item.is_some(), new_item.is_some()) {
        (false, true) => counters.item_count = counters.item_count.saturating_add(1),
        (true, false) => counters.item_count = counters.item_count.saturating_sub(1),
        _ => {}
    }
    counters.total_bytes = counters
        .total_bytes
        .saturating_sub(old_logical_bytes as u64)
        .saturating_add(new_logical_bytes as u64);

    if maybe_emit_cdc_tx(tx, &transition)? {
        counters.cdc_events_pending = counters.cdc_events_pending.saturating_add(1);
    }

    save_counters_tx(tx, table_id, &counters)?;
    Ok(())
}

pub(crate) fn project_lsis(
    tx: &mut TableWriteTx,
    schema: &TableSchema,
    key: &TableKey,
    old_item: Option<&Item>,
    new_item: Option<&Item>,
) -> Result<()> {
    project_lsi_entries(schema, key, old_item, new_item, |k, v| match v {
        Some(bytes) => tx.put_owned(k, bytes),
        None => tx.delete(&k),
    })
}

pub(in crate::engine) fn project_lsi_entries(
    schema: &TableSchema,
    key: &TableKey,
    old_item: Option<&Item>,
    new_item: Option<&Item>,
    mut emit: impl FnMut(Vec<u8>, Option<Vec<u8>>) -> Result<()>,
) -> Result<()> {
    if schema.lsis.is_empty() {
        return Ok(());
    }
    let base_sk = key
        .sk
        .as_ref()
        .ok_or_else(|| Error::InvalidArgument("table with LSIs requires a base sort key".into()))?;
    for lsi in &schema.lsis {
        let lsi_id = keys::deterministic_index_id(&lsi.name);
        let old_sk = old_item.and_then(|item| extract_lsi_sk(item, lsi).ok().flatten());
        let new_sk = match new_item {
            Some(item) => extract_lsi_sk(item, lsi)?,
            None => None,
        };
        let old_k = old_sk
            .as_ref()
            .map(|sk| keys::lsi_key(schema.id, lsi_id, &key.pk, sk, base_sk))
            .transpose()?;
        let new_k = new_sk
            .as_ref()
            .map(|sk| keys::lsi_key(schema.id, lsi_id, &key.pk, sk, base_sk))
            .transpose()?;
        if let Some(ok) = old_k
            && new_k.as_ref() != Some(&ok)
        {
            emit(ok, None)?;
        }
        if let (Some(nk), Some(item)) = (new_k, new_item) {
            let projected = project_lsi_item(Cow::Borrowed(item), schema, lsi);
            let encoded = encode_lsi_value_with_limit(&projected, schema.max_item_bytes())?;
            emit(nk, Some(encoded))?;
        }
    }
    Ok(())
}

fn extract_lsi_sk(item: &Item, lsi: &LocalSecondaryIndex) -> Result<Option<KeyScalar>> {
    match item.get(&lsi.sort_key.name) {
        None => Ok(None),
        Some(val) => Ok(Some(val.as_key_scalar(lsi.sort_key.kind)?)),
    }
}

pub(super) fn index_projection_names<'a>(
    schema: &'a TableSchema,
    index_keys: &[&'a str],
    projection: &'a Projection,
) -> Option<BTreeSet<&'a str>> {
    let extra = match projection {
        Projection::All => return None,
        Projection::KeysOnly => &[][..],
        Projection::Include(extra) => extra.as_slice(),
    };
    let mut names = BTreeSet::from([schema.key_schema.partition_key.name.as_str()]);
    if let Some(sk) = &schema.key_schema.sort_key {
        names.insert(sk.name.as_str());
    }
    names.extend(index_keys.iter().copied());
    names.extend(extra.iter().map(String::as_str));
    Some(names)
}

fn project_index_item<'a>(
    item: Cow<'a, Item>,
    schema: &TableSchema,
    index_keys: &[&str],
    projection: &Projection,
) -> Cow<'a, Item> {
    let Some(names) = index_projection_names(schema, index_keys, projection) else {
        return item;
    };
    Cow::Owned(match item {
        Cow::Borrowed(item) => names
            .into_iter()
            .filter_map(|n| item.get(n).map(|v| (n.to_owned(), v.clone())))
            .collect(),
        Cow::Owned(mut item) => {
            item.retain(|name, _| names.contains(name.as_str()));
            item
        }
    })
}

fn project_lsi_item<'a>(
    item: Cow<'a, Item>,
    schema: &TableSchema,
    lsi: &LocalSecondaryIndex,
) -> Cow<'a, Item> {
    project_index_item(item, schema, &[lsi.sort_key.name.as_str()], &lsi.projection)
}

pub(super) fn validate_gsi_key_types(schema: &TableSchema, new_item: Option<&Item>) -> Result<()> {
    let Some(item) = new_item else {
        return Ok(());
    };
    for gsi in &schema.gsis {
        if let Some(val) = item.get(&gsi.key_schema.partition_key.name) {
            val.as_key_scalar(gsi.key_schema.partition_key.kind)?;
        }
        if let Some(sk) = &gsi.key_schema.sort_key
            && let Some(val) = item.get(&sk.name)
        {
            val.as_key_scalar(sk.kind)?;
        }
    }
    Ok(())
}

/// Extracts `(gsi_pk, optional gsi_sk)` from `item` when all required GSI key attributes are present.
///
/// Follows DynamoDB sparse GSI semantics: if the GSI partition key (or configured GSI sort key)
/// is absent from `item`, returns `Ok(None)`.
pub fn extract_gsi_keys(
    item: &Item,
    gsi: &GlobalSecondaryIndex,
) -> Result<Option<(KeyScalar, Option<KeyScalar>)>> {
    let Some(pk_val) = item.get(&gsi.key_schema.partition_key.name) else {
        return Ok(None);
    };
    let gsi_pk = pk_val.as_key_scalar(gsi.key_schema.partition_key.kind)?;
    let gsi_sk = match &gsi.key_schema.sort_key {
        None => None,
        Some(sk_attr) => match item.get(&sk_attr.name) {
            None => return Ok(None),
            Some(sk_val) => Some(sk_val.as_key_scalar(sk_attr.kind)?),
        },
    };
    Ok(Some((gsi_pk, gsi_sk)))
}

pub fn project_gsi_item<'a>(
    item: &'a Item,
    schema: &TableSchema,
    gsi: &GlobalSecondaryIndex,
) -> Cow<'a, Item> {
    let pk = gsi.key_schema.partition_key.name.as_str();
    let keys: &[&str] = match &gsi.key_schema.sort_key {
        Some(sk) => &[pk, sk.name.as_str()],
        None => &[pk],
    };
    project_index_item(Cow::Borrowed(item), schema, keys, &gsi.projection)
}

fn project_ttl(
    tx: &mut TableWriteTx,
    table_id: TableId,
    attr: &str,
    key: &TableKey,
    old_item: Option<&Item>,
    new_item: Option<&Item>,
) -> Result<()> {
    let old_ts = old_item.and_then(|item| parse_ttl_secs(item, attr).ok().flatten());
    let new_ts = match new_item {
        Some(item) => parse_ttl_secs(item, attr)?,
        None => None,
    };
    if old_ts != new_ts {
        if let Some(ots) = old_ts {
            tx.delete(&keys::ttl_key(table_id, ots, key)?)?;
        }
        if let Some(nts) = new_ts {
            tx.put(&keys::ttl_key(table_id, nts, key)?, &[1])?;
        }
    }
    Ok(())
}

/// Parses a numeric TTL epoch-seconds attribute from an item, ignoring non-numeric values on old items.
pub(crate) fn parse_ttl_secs(item: &Item, attr_name: &str) -> Result<Option<u64>> {
    let Some(val) = item.get(attr_name) else {
        return Ok(None);
    };
    let AttributeValue::N(raw) = val else {
        return Err(Error::InvalidArgument(
            "TTL attribute must be a Number epoch timestamp in seconds".into(),
        ));
    };
    let trimmed = raw.trim();
    if let Ok(int_val) = trimmed.parse::<i128>() {
        return Ok(Some(int_val.max(0).min(u64::MAX as i128) as u64));
    }
    let f_val = trimmed
        .parse::<f64>()
        .map_err(|_| Error::InvalidArgument("invalid numeric TTL attribute".into()))?;
    if !f_val.is_finite() {
        return Err(Error::InvalidArgument(
            "TTL timestamp must be finite".into(),
        ));
    }
    if f_val <= 0.0 {
        Ok(Some(0))
    } else if f_val >= u64::MAX as f64 {
        Ok(Some(u64::MAX))
    } else {
        Ok(Some(f_val.floor() as u64))
    }
}

fn project_vec_deltas(
    tx: &mut TableWriteTx,
    schema: &TableSchema,
    key: &TableKey,
    new_item: Option<&Item>,
) -> Result<()> {
    for vidx in &schema.vector_indexes {
        let vidx_id = keys::deterministic_index_id(&vidx.name);
        let vd_key = keys::vec_delta_key(schema.id, vidx_id, key)?;
        let new_vec = match new_item.and_then(|item| item.get(&vidx.vector_attr)) {
            Some(AttributeValue::V(vec)) => {
                if vec.len() != vidx.dimension as usize {
                    return Err(Error::InvalidArgument(
                        "vector attribute dimension does not match index spec".into(),
                    ));
                }
                Some(vec.as_slice())
            }
            Some(_) => {
                return Err(Error::InvalidArgument(
                    "vector attribute must have type AttributeValue::V".into(),
                ));
            }
            None => None,
        };
        if let Some(vec) = new_vec {
            tx.put_owned(vd_key, encode_vec_delta_live(vec)?)?;
            tx.record_vec_delta_touch(schema.id, vidx_id);
        } else {
            let comp_key = key.encode_composite_key()?;
            let in_spfresh = {
                let map = keys::spfresh_map_key(schema.id, vidx_id, &comp_key)?;
                // A split publication can have collected this delta before
                // staging its map. Keep a tombstone until that plan settles.
                tx.contains_key(&map)?
                    || (tx.contains_key(&vd_key)?
                        && tx.contains_key(&keys::lire_commit_key(schema.id)?)?)
            };
            if in_spfresh {
                tx.put(&vd_key, &encode_vec_delta_tombstone())?;
                tx.record_vec_delta_touch(schema.id, vidx_id);
            } else if tx.contains_key(&vd_key)? {
                tx.delete_owned(vd_key)?;
                tx.record_vec_delta_touch(schema.id, vidx_id);
            }
        }
    }
    Ok(())
}

pub(crate) fn load_counters_tx(tx: &TableWriteTx, table_id: TableId) -> Result<TableCounters> {
    let key = keys::meta_key(table_id, b"counters")?;
    tx.with_value(&key, TableCounters::decode)?
        .ok_or_else(|| Error::corruption("missing table counters"))
}

pub(crate) fn save_counters_tx(
    tx: &mut TableWriteTx,
    table_id: TableId,
    counters: &TableCounters,
) -> Result<()> {
    let key = keys::meta_key(table_id, b"counters")?;
    tx.put(&key, &counters.encode())
}

/// Reserved key prefix rejected on platform-managed table writes to prevent key smuggling.
const PLATFORM_RESERVED_KEY_PREFIX: &str = "__";

/// Fail-closed rejector for `"__*"` reserved-sentinel partition or sort keys on platform-managed
/// tables (`schema.is_platform_managed()`).
pub(crate) fn validate_platform_key_not_reserved(
    schema: &TableSchema,
    key: &TableKey,
) -> Result<()> {
    if !schema.is_platform_managed() {
        return Ok(());
    }
    if matches!(&key.pk, KeyScalar::String(s) if s.starts_with(PLATFORM_RESERVED_KEY_PREFIX)) {
        return Err(Error::InvalidArgument(
            "platform table partition key must not start with reserved '__' prefix".into(),
        ));
    }
    if matches!(&key.sk, Some(KeyScalar::String(s)) if s.starts_with(PLATFORM_RESERVED_KEY_PREFIX))
    {
        return Err(Error::InvalidArgument(
            "platform table sort key must not start with reserved '__' prefix".into(),
        ));
    }
    Ok(())
}

/// Validates a `TableKey` against `KeySchema` attribute types and presence of sort key.
pub(crate) fn validate_key_against_schema(
    key: &TableKey,
    schema: &contracts::table::KeySchema,
) -> Result<()> {
    key.validate()?;
    if key.pk.kind() != schema.partition_key.kind {
        return Err(Error::InvalidArgument(
            "partition key scalar type does not match table schema".into(),
        ));
    }
    match (&key.sk, &schema.sort_key) {
        (Some(sk), Some(expected)) if sk.kind() == expected.kind => Ok(()),
        (None, None) => Ok(()),
        (Some(_), None) => Err(Error::InvalidArgument(UNEXPECTED_SORT_KEY.into())),
        (None, Some(_)) => Err(Error::InvalidArgument(MISSING_SORT_KEY.into())),
        (Some(_), Some(_)) => Err(Error::InvalidArgument(
            "sort key scalar type does not match table schema".into(),
        )),
    }
}

/// Filters see the declared image. Only matching inline entries need an
/// additional decode, and a pointer can reuse its already loaded row.
pub(super) fn resolve_lsi_value(
    schema: &TableSchema,
    lsi: &LocalSecondaryIndex,
    raw: &[u8],
    expand: bool,
    load: impl FnOnce() -> Result<Item>,
    accept: impl FnOnce(&Item) -> Result<bool>,
) -> Result<Option<Item>> {
    if let Some(image) = decode_lsi_value_with_limit(raw, schema.max_item_bytes())? {
        if !accept(&image)? {
            return Ok(None);
        }
        return Ok(Some(if expand { load()? } else { image }));
    }
    let row = load()?;
    if expand {
        let image = project_lsi_item(Cow::Borrowed(&row), schema, lsi);
        Ok(accept(&image)?.then_some(row))
    } else {
        let image = project_lsi_item(Cow::Owned(row), schema, lsi).into_owned();
        Ok(accept(&image)?.then_some(image))
    }
}

/// Discovery is eventual. Only the current owner image determines membership and payload.
pub(super) fn current_gsi_projection(
    schema: &TableSchema,
    gsi: &GlobalSecondaryIndex,
    index: &TableKey,
    item: Item,
    now_secs: u64,
) -> Result<Option<Item>> {
    if let Some(ttl) = schema.ttl.as_ref().filter(|ttl| ttl.enabled)
        && parse_ttl_secs(&item, &ttl.attr_name)?.is_some_and(|ts| ts <= now_secs)
    {
        return Ok(None);
    }
    let Some((pk, sk)) = extract_gsi_keys(&item, gsi)? else {
        return Ok(None);
    };
    let current = TableKey { pk, sk };
    if current.encode_composite_key()? != index.encode_composite_key()? {
        return Ok(None);
    }
    Ok(Some(match project_gsi_item(&item, schema, gsi) {
        Cow::Borrowed(_) => item,
        Cow::Owned(projected) => projected,
    }))
}

/// Checks if a `TableKey`'s PK matches an optional `AttributeValue` partition key filter.
pub(crate) fn key_matches_partition(
    pk: &KeyScalar,
    filter_pk: &AttributeValue,
    pk_type: AttributeType,
) -> Result<bool> {
    let expected = filter_pk.as_key_scalar(pk_type)?;
    Ok(pk == &expected)
}

#[cfg(test)]
pub(super) static ROW_KEY_ENCODES: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
