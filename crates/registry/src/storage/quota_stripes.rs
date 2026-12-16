use super::uploads::{load_upload_kv, put, upload_key};
use super::{Counters, RegistryTables, map_table_err};
use crate::{
    server::State,
    upload::{Binding, Upload},
    wire::{Error, Result},
};
use serde::{Deserialize, Serialize};
mod leases;
#[cfg(test)]
mod tests;
use contracts::table::{
    AttributeValue, BatchGetReq, BatchGetTableKeys, ConditionExpr, KeyScalar, TableId, TableKey,
    TransactWriteAction, UpdateExpr,
};
#[cfg(test)]
pub(crate) use leases::bucket;
pub(crate) use leases::{charge, drain, recover, settle, tracked};
use std::{
    collections::BTreeMap,
    sync::atomic::{AtomicUsize, Ordering},
};

pub(crate) const QUOTA_STRIPES: usize = 64;
pub(crate) const QUOTA_SK: &str = "counters";
const MAX_QUOTA_CAS_RETRIES: usize = 12;
const BYTE_STRIPE_UNIT: u64 = 64 * 1024;
static UPLOAD_STRIPE_CURSOR: AtomicUsize = AtomicUsize::new(0);
static BYTE_STRIPE_CURSOR: AtomicUsize = AtomicUsize::new(0);

#[inline]
pub(crate) fn quota_stripe_pk(stripe: usize) -> String {
    debug_assert!(stripe < QUOTA_STRIPES);
    format!("quota#{stripe:02}")
}

#[inline]
pub(crate) fn quota_stripe_key(stripe: usize) -> TableKey {
    TableKey {
        pk: KeyScalar::String(quota_stripe_pk(stripe)),
        sk: Some(KeyScalar::String(QUOTA_SK.to_owned())),
    }
}

#[inline]
fn active_upload_stripes(max_uploads: u64) -> usize {
    usize::try_from(max_uploads)
        .unwrap_or(QUOTA_STRIPES)
        .clamp(1, QUOTA_STRIPES)
}

#[inline]
fn active_byte_stripes(max_spool_bytes: u64) -> usize {
    usize::try_from(max_spool_bytes / BYTE_STRIPE_UNIT)
        .unwrap_or(QUOTA_STRIPES)
        .clamp(1, QUOTA_STRIPES)
}

#[inline]
fn stripe_cap(max_total: u64, active: usize, stripe: usize) -> u64 {
    if stripe >= active {
        return 0;
    }
    let active_u64 = active as u64;
    let base = max_total / active_u64;
    let rem = max_total % active_u64;
    base + u64::from((stripe as u64) < rem)
}

fn parse_stripe_index(pk: &str) -> Option<usize> {
    let raw = pk.strip_prefix("quota#")?;
    let idx = raw.parse::<usize>().ok()?;
    (idx < QUOTA_STRIPES).then_some(idx)
}

fn decode_u64(value: &AttributeValue, attr: &str) -> Result<u64> {
    match value {
        AttributeValue::N(raw) if !raw.is_empty() && raw.bytes().all(|b| b.is_ascii_digit()) => {
            raw.parse::<u64>().map_err(|_| {
                map_table_err(model::Error::corruption(format!(
                    "invalid registry quota {attr}"
                )))
            })
        }
        _ => Err(map_table_err(model::Error::corruption(format!(
            "corrupt registry quota {attr}"
        )))),
    }
}

fn read_required_u64(item: &contracts::table::Item, attr: &str) -> Result<u64> {
    let value = item.get(attr).ok_or_else(|| {
        map_table_err(model::Error::corruption(format!(
            "missing registry quota {attr}"
        )))
    })?;
    decode_u64(value, attr)
}

fn read_optional_u64(item: &contracts::table::Item, attr: &str) -> Result<u64> {
    match item.get(attr) {
        None => Ok(0),
        Some(value) => decode_u64(value, attr),
    }
}

fn snapshot(tables: &RegistryTables, uploads_id: TableId) -> Result<Snapshot> {
    #[cfg(test)]
    tables.quota_reads.fetch_add(1, Ordering::Relaxed);
    let keys = (0..QUOTA_STRIPES)
        .map(quota_stripe_key)
        .chain((0..leases::COUNT).map(|i| upload_key(&leases::address(i))))
        .collect();
    let resp = tables.client.tables().batch_get(&BatchGetReq {
        page_bytes: None,
        tables: vec![BatchGetTableKeys {
            table_id: uploads_id,
            keys,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: true,
        }],
    })?;
    let [entry] = <[_; 1]>::try_from(resp.tables).map_err(|_| {
        map_table_err(model::Error::corruption(
            "invalid registry quota snapshot table count",
        ))
    })?;
    if entry.table_id != uploads_id {
        return Err(map_table_err(model::Error::corruption(
            "mismatched registry quota snapshot table",
        )));
    }
    if !entry.unprocessed_keys.is_empty() {
        return Err(Error::busy());
    }
    let mut leases = Vec::new();
    let mut revisions = [0; QUOTA_STRIPES];
    let mut stripes = [(0u64, 0u64); QUOTA_STRIPES];
    for item in entry.items {
        let Some(AttributeValue::S(pk)) = item.get("record_kind") else {
            continue;
        };
        let Some(idx) = parse_stripe_index(pk) else {
            let (lease, rev) = super::extract_val::<leases::Lease>(&item)?;
            leases.push((format!("{pk}/balance"), lease, rev));
            continue;
        };
        revisions[idx] = read_required_u64(&item, "quota_revision")?;
        stripes[idx] = (
            read_optional_u64(&item, "uploads")?,
            read_optional_u64(&item, "bytes")?,
        );
    }
    leases.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    Ok(Snapshot {
        stripes,
        revisions,
        leases,
    })
}

#[derive(PartialEq)]
struct Snapshot {
    revisions: [u64; QUOTA_STRIPES],
    stripes: [(u64, u64); QUOTA_STRIPES],
    leases: Vec<(String, leases::Lease, model::ChunkId)>,
}

impl Snapshot {
    fn gross(&self) -> Counters {
        let mut total = Counters::default();
        for &(uploads, bytes) in &self.stripes {
            total.uploads = total.uploads.saturating_add(uploads);
            total.bytes = total.bytes.saturating_add(bytes);
        }
        total
    }
}

// Include slots on formerly active stripes after a limit reduction. The
// conditional stripe increment in create_upload_tx enforces concurrent admission.
pub(crate) fn check_upload_slot(state: &State) -> Result<()> {
    let view = snapshot(&state.tables, state.tables.uploads()?)?;
    if view.gross().uploads >= state.config.max_uploads {
        return Err(Error::busy());
    }
    Ok(())
}

// Count even unspent lease grants against preflight if the body still fits.
// Only reclaim that headroom from a coherent view. The intent transaction
// independently enforces the durable byte limit across gateways.
pub(crate) fn preflight_bytes(state: &State, body: u64) -> Result<u64> {
    let tid = state.tables.uploads()?;
    let first = snapshot(&state.tables, tid)?;
    let gross = first.gross().bytes;
    if gross
        .checked_add(state.inflight_bytes())
        .and_then(|used| used.checked_add(body))
        .is_some_and(|used| used <= state.config.max_spool_bytes)
    {
        return Ok(gross);
    }
    Ok(exact_counters(&state.tables, tid, first)?.bytes)
}

// BatchGet is consistent per partition only. Two equal outer reads fence
// the middle read with monotonic stripe revisions and unique lease epochs.
// Check the middle too: an absent lease can be granted before the first
// stripe read and reclaimed after the last, missing both outer lease reads.
// Only aggregate readers need this validation. Writers guard their plans
// with per-row conditions in the transaction.
fn stable_snapshot(
    tables: &RegistryTables,
    tid: TableId,
    mut previous: Snapshot,
) -> Result<Snapshot> {
    const MAX_READS: usize = 6;
    let mut matches = 1;
    for _ in 1..MAX_READS {
        let current = snapshot(tables, tid)?;
        if current == previous {
            matches += 1;
            if matches == 3 {
                return Ok(current);
            }
        } else {
            matches = 1;
        }
        previous = current;
    }
    Err(Error::busy())
}

pub(crate) fn load_counters(tables: &RegistryTables) -> Result<Counters> {
    let Some(uploads_id) = tables.uploads_opt().map_err(map_table_err)? else {
        return Ok(Counters::default());
    };
    exact_counters(tables, uploads_id, snapshot(tables, uploads_id)?)
}

fn exact_counters(tables: &RegistryTables, tid: TableId, first: Snapshot) -> Result<Counters> {
    let view = stable_snapshot(tables, tid, first)?;
    let spare = view
        .leases
        .iter()
        .try_fold(0u64, |sum, (_, lease, _)| sum.checked_add(lease.free))
        .ok_or_else(Error::unknown)?;
    let mut total = view.gross();
    total.bytes = total.bytes.checked_sub(spare).ok_or_else(Error::busy)?;
    Ok(total)
}

// Advance the stripe revision even when later credits undo this delta.
fn stripe_update(field: &str, delta: impl ToString) -> UpdateExpr {
    UpdateExpr {
        expression: format!("ADD {field} :delta, quota_revision :one"),
        expr_attr_names: BTreeMap::new(),
        expr_attr_values: BTreeMap::from([
            (":delta".to_owned(), AttributeValue::N(delta.to_string())),
            (":one".to_owned(), AttributeValue::N("1".into())),
        ]),
    }
}

pub(super) fn upload_inc_action(
    uploads_id: TableId,
    stripe: usize,
    cap: u64,
) -> TransactWriteAction {
    TransactWriteAction::Update {
        table_id: uploads_id,
        key: quota_stripe_key(stripe),
        update: stripe_update("uploads", 1),
        condition: Some(ConditionExpr {
            expression: "attribute_not_exists(uploads) OR uploads < :max".to_owned(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::from([(
                ":max".to_owned(),
                AttributeValue::N(cap.to_string()),
            )]),
        }),
    }
}

pub(super) fn upload_dec_action(uploads_id: TableId, stripe: usize) -> TransactWriteAction {
    TransactWriteAction::Update {
        table_id: uploads_id,
        key: quota_stripe_key(stripe),
        update: stripe_update("uploads", -1),
        condition: Some(ConditionExpr {
            expression: "uploads >= :one".to_owned(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::from([(":one".to_owned(), AttributeValue::N("1".into()))]),
        }),
    }
}

// The expiry entry doubles as the slot reservation and terminal receipt.
// Never select a release stripe from an aggregate counter snapshot.
#[derive(Serialize, Deserialize)]
struct Slot {
    binding: Binding,
    stripe: usize,
    settled: bool,
}
pub(super) fn expiry(value: &Upload) -> String {
    format!("expiry/{:020}/{}", value.expires, value.binding.id)
}

pub(super) fn transact_with_upload_slot_inc(
    state: &State,
    value: &Upload,
    max_uploads: u64,
    extra: Vec<TransactWriteAction>,
) -> Result<()> {
    let tid = state.tables.uploads()?;
    let active = active_upload_stripes(max_uploads);
    let start = UPLOAD_STRIPE_CURSOR.fetch_add(1, Ordering::Relaxed) % active;
    let mut target = start;
    for attempt in 0..MAX_QUOTA_CAS_RETRIES {
        let cap = stripe_cap(max_uploads, active, target);
        if cap == 0 {
            return Err(Error::busy());
        }
        let mut items = extra.clone();
        items.push(upload_inc_action(tid, target, cap));
        items.push(put(
            state,
            &expiry(value),
            &Slot {
                binding: value.binding.clone(),
                stripe: target,
                settled: false,
            },
            None,
        )?);
        match state.tables.transact_upload(items) {
            Ok(()) => return Ok(()),
            Err(model::Error::Conflict(_)) => {}
            Err(e) => return Err(e.into()),
        }
        let stripes = snapshot(&state.tables, tid)?.stripes;
        if stripes[target].0 < cap {
            return Err(model::Error::conflict("upload changed").into());
        }
        target = (0..active)
            .map(|i| (start + attempt + i) % active)
            .find(|&i| stripes[i].0 < stripe_cap(max_uploads, active, i))
            .ok_or_else(Error::busy)?;
    }
    Err(Error::busy())
}

pub(super) fn transact_with_upload_slot_dec(
    state: &State,
    value: &Upload,
    mut actions: Vec<TransactWriteAction>,
) -> Result<()> {
    let key = expiry(value);
    let (mut slot, rev) = load_upload_kv::<Slot>(state, &key)?.ok_or_else(Error::unknown)?;
    if slot.binding != value.binding || slot.settled || slot.stripe >= QUOTA_STRIPES {
        return Err(Error::unknown());
    }
    slot.settled = true;
    actions.push(upload_dec_action(state.tables.uploads()?, slot.stripe));
    actions.push(put(state, &key, &slot, Some(rev))?);
    state.tables.transact_upload(actions).map_err(map_table_err)
}

fn byte_add_update(grant: u64, max_pre: u64) -> (UpdateExpr, ConditionExpr) {
    (
        stripe_update("bytes", grant),
        ConditionExpr {
            expression: "attribute_not_exists(bytes) OR bytes <= :cap".to_owned(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::from([(
                ":cap".to_owned(),
                AttributeValue::N(max_pre.to_string()),
            )]),
        },
    )
}

fn byte_sub_update(returned: u64) -> (UpdateExpr, ConditionExpr) {
    (
        stripe_update("bytes", format!("-{returned}")),
        ConditionExpr {
            expression: "bytes >= :min".to_owned(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::from([(
                ":min".to_owned(),
                AttributeValue::N(returned.to_string()),
            )]),
        },
    )
}
