//! Atomic single-transaction multipart quota stripe accounting, intent recovery, and reaping.

use std::{
    collections::BTreeMap,
    sync::atomic::{AtomicUsize, Ordering},
};

use contracts::table::{
    AttributeValue, ConditionExpr, MAX_QUERY_LIMIT, MAX_TRANSACT_WRITE_ITEMS, TransactWriteAction,
    UpdateExpr,
};
use model::quota::QuotaStripes;
use s3s::S3Result;

use super::{records::*, *};

const MAX_QUOTA_CAS_RETRIES: usize = 12;
const MAX_REFUND_FINALIZE_ACTIONS: usize = 3;
static STRIPE_CURSOR: AtomicUsize = AtomicUsize::new(0);

// Every stripe charge or refund fits in one atomic TransactWrite alongside its owning mutations.
const _: () =
    assert!(QUOTA_STRIPES + super::combiner::MAX_BATCH_MUTATIONS <= MAX_TRANSACT_WRITE_ITEMS);
const _: () = assert!(QUOTA_STRIPES + MAX_REFUND_FINALIZE_ACTIONS <= MAX_TRANSACT_WRITE_ITEMS);

pub(super) fn available_creates(state: &crate::server::State) -> S3Result<usize> {
    let (slots, bytes) = read_quota(&state.s3_tables).map_err(error)?;
    let avail_slots = state
        .config
        .multipart
        .max_multipart_uploads
        .saturating_sub(slots as usize);
    let avail_bytes = state.config.limits.max_spool_bytes.saturating_sub(bytes);
    let avail_by_bytes = usize::try_from(avail_bytes / SESSION_CHARGE).unwrap_or(usize::MAX);
    Ok(avail_slots.min(avail_by_bytes))
}

fn delete_data(
    state: &crate::server::State,
    dataset: u64,
    upload: &str,
    data: &str,
) -> S3Result<()> {
    crate::server::safe_id(upload)?;
    crate::server::safe_id(data)?;
    match state.config.multipart.persistent_state.parts.delete_object(
        model::DatasetId(dataset),
        &data_key(upload, data),
        model::ObjectCondition::Any,
    ) {
        Ok(()) | Err(model::Error::NotFound) => Ok(()),
        Err(failure) => Err(error(failure)),
    }
}

fn build_stripe_add_action(
    table_id: contracts::table::TableId,
    stripe: usize,
    slots: i128,
    bytes: i128,
    max_pre_slots: Option<u64>,
    max_pre_bytes: Option<u64>,
) -> TransactWriteAction {
    let mut add_parts = Vec::new();
    let mut update_vals = BTreeMap::new();
    let mut cond_parts = Vec::new();
    let mut cond_vals = BTreeMap::new();

    if slots != 0 {
        add_parts.push("slots :ds");
        update_vals.insert(":ds".to_owned(), AttributeValue::N(slots.to_string()));
        if slots > 0 {
            let bound = max_pre_slots.unwrap_or(0);
            cond_parts.push("(attribute_not_exists(slots) OR slots <= :ms)".to_owned());
            cond_vals.insert(":ms".to_owned(), AttributeValue::N(bound.to_string()));
        } else {
            cond_parts.push("slots >= :ns".to_owned());
            cond_vals.insert(":ns".to_owned(), AttributeValue::N((-slots).to_string()));
        }
    }
    if bytes != 0 {
        add_parts.push("bytes :db");
        update_vals.insert(":db".to_owned(), AttributeValue::N(bytes.to_string()));
        if bytes > 0 {
            let bound = max_pre_bytes.unwrap_or(0);
            cond_parts.push("(attribute_not_exists(bytes) OR bytes <= :mb)".to_owned());
            cond_vals.insert(":mb".to_owned(), AttributeValue::N(bound.to_string()));
        } else {
            cond_parts.push("bytes >= :nb".to_owned());
            cond_vals.insert(":nb".to_owned(), AttributeValue::N((-bytes).to_string()));
        }
    }

    TransactWriteAction::Update {
        table_id,
        key: multipart_key(&quota_stripe_pk(stripe), QUOTA_SK),
        update: UpdateExpr {
            expression: format!("ADD {}", add_parts.join(", ")),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: update_vals,
        },
        condition: (!cond_parts.is_empty()).then(|| ConditionExpr {
            expression: cond_parts.join(" AND "),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: cond_vals,
        }),
    }
}

fn plan_charge_stripes(
    stripes: &[(u64, u64); QUOTA_STRIPES],
    need_slots: u64,
    need_bytes: u64,
    s_quota: &QuotaStripes,
    b_quota: &QuotaStripes,
    offset: usize,
) -> Option<Vec<(usize, u64, u64)>> {
    let mut rem_s = need_slots;
    let mut rem_b = need_bytes;
    let mut alloc: BTreeMap<usize, (u64, u64)> = BTreeMap::new();

    for i in 0..QUOTA_STRIPES {
        if rem_s == 0 && rem_b == 0 {
            break;
        }
        let idx = (offset + i) % QUOTA_STRIPES;
        let avail_s = s_quota.cap(idx).saturating_sub(stripes[idx].0);
        let avail_b = b_quota.cap(idx).saturating_sub(stripes[idx].1);
        let take_s = avail_s.min(rem_s);
        let take_b = avail_b.min(rem_b);
        if take_s > 0 || take_b > 0 {
            alloc.insert(idx, (take_s, take_b));
            rem_s -= take_s;
            rem_b -= take_b;
        }
    }
    if rem_s > 0 || rem_b > 0 {
        return None;
    }
    Some(alloc.into_iter().map(|(idx, (s, b))| (idx, s, b)).collect())
}

fn plan_refund_stripes(
    stripes: &[(u64, u64); QUOTA_STRIPES],
    mut need_slots: u64,
    mut need_bytes: u64,
) -> Vec<(usize, u64, u64)> {
    let mut order: Vec<usize> = (0..QUOTA_STRIPES).collect();
    order.sort_unstable_by(|&a, &b| {
        stripes[b]
            .1
            .cmp(&stripes[a].1)
            .then_with(|| stripes[b].0.cmp(&stripes[a].0))
    });
    let mut plan = Vec::new();
    for idx in order {
        if need_slots == 0 && need_bytes == 0 {
            break;
        }
        let take_s = stripes[idx].0.min(need_slots);
        let take_b = stripes[idx].1.min(need_bytes);
        if take_s > 0 || take_b > 0 {
            plan.push((idx, take_s, take_b));
            need_slots -= take_s;
            need_bytes -= take_b;
        }
    }
    plan
}

pub(super) fn charge(
    state: &crate::server::State,
    slots: u64,
    bytes: u64,
    extra: Vec<TransactWriteAction>,
) -> S3Result<()> {
    let max_slots = state.config.multipart.max_multipart_uploads as u64;
    let max_bytes = state.config.limits.max_spool_bytes;
    if slots > max_slots || bytes > max_bytes {
        return Err(s3s::s3_error!(SlowDown, "Native multipart quota exceeded"));
    }
    if slots == 0 && bytes == 0 {
        return transact(state, extra).map_err(error);
    }
    if extra.len() + QUOTA_STRIPES > MAX_TRANSACT_WRITE_ITEMS {
        return Err(s3s::s3_error!(InternalError));
    }

    let s_quota = QuotaStripes::new(max_slots, QUOTA_STRIPES, 1);
    let b_quota = QuotaStripes::new(max_bytes, QUOTA_STRIPES, SESSION_CHARGE);
    let active_for_fast = if slots > 0 && bytes > 0 {
        s_quota.active().min(b_quota.active())
    } else if slots > 0 {
        s_quota.active()
    } else {
        b_quota.active()
    };
    let start = STRIPE_CURSOR.fetch_add(1, Ordering::Relaxed) % active_for_fast;

    // Fast path: 0-read single-stripe conditional update within static fair-share bounds.
    let fast_s_cap = s_quota.cap(start);
    let fast_b_cap = b_quota.cap(start);
    if (slots == 0 || slots <= fast_s_cap) && (bytes == 0 || bytes <= fast_b_cap) {
        let mut actions = Vec::with_capacity(extra.len() + 1);
        actions.push(build_stripe_add_action(
            state.s3_tables.multipart,
            start,
            slots as i128,
            bytes as i128,
            (slots > 0).then(|| fast_s_cap - slots),
            (bytes > 0).then(|| fast_b_cap - bytes),
        ));
        actions.extend(extra.iter().cloned());
        match transact(state, actions) {
            Ok(()) => return Ok(()),
            Err(model::Error::Conflict(_)) => {}
            Err(failure) => return Err(error(failure)),
        }
    }

    // Multi-stripe / retry path: read all 64 stripes in one BatchGetReq and commit the entire
    // stripe allocation together with `extra` in one atomic transaction.
    let mut last_snapshot: Option<Vec<(usize, u64, u64)>> = None;
    for attempt in 0..MAX_QUOTA_CAS_RETRIES {
        let stripes = read_quota_stripes(&state.s3_tables).map_err(error)?;
        let (total_slots, total_bytes) = sum_stripes(&stripes);
        if (slots > 0 && total_slots.saturating_add(slots) > max_slots)
            || (bytes > 0 && total_bytes.saturating_add(bytes) > max_bytes)
        {
            return Err(s3s::s3_error!(SlowDown, "Native multipart quota exceeded"));
        }
        if let Some(prev) = &last_snapshot
            && !extra.is_empty()
            && prev.iter().all(|&(idx, s, b)| stripes[idx] == (s, b))
        {
            return Err(s3s::s3_error!(OperationAborted));
        }
        let offset = (start + attempt) % QUOTA_STRIPES;
        let Some(plan) = plan_charge_stripes(&stripes, slots, bytes, &s_quota, &b_quota, offset)
        else {
            return Err(s3s::s3_error!(SlowDown, "Native multipart quota exceeded"));
        };
        let snap: Vec<(usize, u64, u64)> = plan
            .iter()
            .map(|&(idx, _, _)| (idx, stripes[idx].0, stripes[idx].1))
            .collect();

        let mut actions = Vec::with_capacity(plan.len() + extra.len());
        for &(idx, ds, db) in &plan {
            actions.push(build_stripe_add_action(
                state.s3_tables.multipart,
                idx,
                ds as i128,
                db as i128,
                (ds > 0).then(|| s_quota.cap(idx) - ds),
                (db > 0).then(|| b_quota.cap(idx) - db),
            ));
        }
        actions.extend(extra.iter().cloned());
        debug_assert!(actions.len() <= MAX_TRANSACT_WRITE_ITEMS);

        match transact(state, actions) {
            Ok(()) => {
                if plan.len() > 1 {
                    STRIPE_CURSOR.fetch_add(plan.len() - 1, Ordering::Relaxed);
                }
                return Ok(());
            }
            Err(model::Error::Conflict(_)) => {
                last_snapshot = Some(snap);
            }
            Err(failure) => return Err(error(failure)),
        }
    }

    Err(s3s::s3_error!(OperationAborted))
}

struct RefundPlan {
    slots: u64,
    bytes: u64,
    finalize_actions: Vec<TransactWriteAction>,
}

fn refund_atomic(
    state: &crate::server::State,
    mut plan: RefundPlan,
    mut reload: impl FnMut() -> S3Result<Option<RefundPlan>>,
) -> S3Result<bool> {
    for _ in 0..MAX_QUOTA_CAS_RETRIES {
        let stripes_plan = if plan.slots == 0 && plan.bytes == 0 {
            Vec::new()
        } else {
            let stripes = read_quota_stripes(&state.s3_tables).map_err(error)?;
            let (total_slots, total_bytes) = sum_stripes(&stripes);
            if total_slots < plan.slots || total_bytes < plan.bytes {
                // A concurrent cleaner may have finalized or updated this record after we loaded
                // it and before we read the stripes. Reload to distinguish stale state from
                // genuine quota underflow.
                let Some(next) = reload()? else {
                    return Ok(false);
                };
                if (next.slots, next.bytes) != (plan.slots, plan.bytes) {
                    plan = next;
                    continue;
                }
                return Err(s3s::s3_error!(
                    InternalError,
                    "Native multipart quota underflow"
                ));
            }
            plan_refund_stripes(&stripes, plan.slots, plan.bytes)
        };

        let mut actions = Vec::with_capacity(stripes_plan.len() + plan.finalize_actions.len());
        for &(idx, s, b) in &stripes_plan {
            actions.push(build_stripe_add_action(
                state.s3_tables.multipart,
                idx,
                -(s as i128),
                -(b as i128),
                None,
                None,
            ));
        }
        actions.extend(plan.finalize_actions.iter().cloned());
        debug_assert!(actions.len() <= MAX_TRANSACT_WRITE_ITEMS);

        let _durable_op = state.quota.begin_durable_op();
        match transact(state, actions) {
            Ok(()) => {
                if plan.bytes > 0 {
                    state.quota.release_durable(plan.bytes);
                }
                return Ok(true);
            }
            Err(model::Error::Conflict(_)) => {
                let Some(next) = reload()? else {
                    return Ok(false);
                };
                plan = next;
            }
            Err(failure) => return Err(error(failure)),
        }
    }

    Err(s3s::s3_error!(OperationAborted))
}

fn intent_refund_plan(
    state: &crate::server::State,
    record_key: &str,
    intent: Loaded<Intent>,
) -> S3Result<Option<RefundPlan>> {
    if record_key != intent_sk(&intent.value.upload, &intent.value.id)
        || !(1..=10000).contains(&intent.value.part)
    {
        return Err(s3s::s3_error!(InternalError));
    }
    let Some(upload) = load_upload_raw(state, &intent.value.upload)? else {
        if load_intent(state, record_key)?.is_none() {
            return Ok(None);
        }
        return Err(s3s::s3_error!(InternalError, "Orphaned multipart intent"));
    };
    if intent.value.dataset != upload.value.dataset
        || intent.value.new_charge < PART_CHARGE
        || intent
            .value
            .old_data
            .as_ref()
            .is_some_and(|old| old == &intent.value.new_data)
        || intent.value.old_data.is_none() && intent.value.old_charge != 0
        || intent.value.old_data.is_some() && intent.value.old_charge < PART_CHARGE
    {
        return Err(s3s::s3_error!(
            InternalError,
            "Invalid native multipart intent identity/charge"
        ));
    }
    let total_refund = if intent.value.published {
        if let Some(old) = &intent.value.old_data {
            if load_part(state, &upload.value, intent.value.part)?
                .is_some_and(|current| current.value.part.data == *old)
            {
                return Err(s3s::s3_error!(
                    InternalError,
                    "Cleanup attempted to delete current part"
                ));
            }
            delete_data(state, intent.value.dataset, &intent.value.upload, old)?;
        }
        intent.value.old_charge
    } else {
        if load_part(state, &upload.value, intent.value.part)?
            .is_some_and(|part| part.value.part.data == intent.value.new_data)
        {
            return Err(s3s::s3_error!(
                InternalError,
                "Prepared intent is already visible"
            ));
        }
        delete_data(
            state,
            intent.value.dataset,
            &intent.value.upload,
            &intent.value.new_data,
        )?;
        if upload.value.inflight.as_deref() != Some(&intent.value.id) {
            if load_intent(state, record_key)?.is_none() {
                return Ok(None);
            }
            return Err(s3s::s3_error!(
                InternalError,
                "Multipart intent ownership mismatch"
            ));
        }
        intent.value.new_charge
    };

    let mut finalize_actions = vec![TransactWriteAction::Delete {
        table_id: state.s3_tables.multipart,
        key: multipart_key(MP_PK_INTENT, record_key),
        condition: Some(rev_cond(intent.rev)),
    }];
    if !intent.value.published {
        let mut next_upload = upload.value;
        next_upload.inflight = None;
        next_upload.sequence = next_upload
            .sequence
            .checked_add(1)
            .ok_or_else(|| s3s::s3_error!(InternalError))?;
        let ttl = upload_ttl_secs(&next_upload, state);
        let (upload_item, _) = build_upload_item(&next_upload, ttl)?;
        finalize_actions.push(TransactWriteAction::Put {
            table_id: state.s3_tables.uploads,
            item: upload_item,
            condition: Some(rev_cond(upload.rev)),
        });
    }
    Ok(Some(RefundPlan {
        slots: 0,
        bytes: total_refund,
        finalize_actions,
    }))
}

fn part_refund_plan(
    state: &crate::server::State,
    upload: &Upload,
    part: &Loaded<PartRecord>,
) -> S3Result<RefundPlan> {
    if part.value.dataset != upload.dataset
        || part.value.part.version != 1
        || !(1..=10000).contains(&part.value.part.number)
        || part.value.part.bytes > state.config.limits.max_object_bytes
    {
        return Err(s3s::s3_error!(InternalError));
    }
    let total_refund = part
        .value
        .part
        .bytes
        .checked_add(PART_CHARGE)
        .ok_or_else(|| s3s::s3_error!(InternalError))?;
    Ok(RefundPlan {
        slots: 0,
        bytes: total_refund,
        finalize_actions: vec![TransactWriteAction::Delete {
            table_id: state.s3_tables.parts,
            key: part_table_key(&upload.id, part.value.part.number),
            condition: Some(rev_cond(part.rev)),
        }],
    })
}

fn upload_refund_plan(
    state: &crate::server::State,
    upload: &Loaded<Upload>,
) -> S3Result<RefundPlan> {
    if !matches!(upload.value.phase, Phase::Aborting) {
        return Err(s3s::s3_error!(
            InternalError,
            "Invalid native multipart upload refund progress"
        ));
    }
    Ok(RefundPlan {
        slots: 1,
        bytes: SESSION_CHARGE,
        finalize_actions: vec![
            TransactWriteAction::Delete {
                table_id: state.s3_tables.uploads,
                key: upload_table_key(&upload.value.id),
                condition: Some(rev_cond(upload.rev)),
            },
            TransactWriteAction::Delete {
                table_id: state.s3_tables.multipart,
                key: multipart_key(MP_PK_TTL, &ttl_sk(&upload.value)),
                condition: None,
            },
            TransactWriteAction::Delete {
                table_id: state.s3_tables.multipart,
                key: multipart_key(MP_PK_GC, &upload.value.id),
                condition: None,
            },
        ],
    })
}

pub(super) fn recover_intent(state: &crate::server::State, record_key: &str) -> S3Result<bool> {
    let Some(intent) = load_intent(state, record_key)? else {
        return Ok(false);
    };
    let Some(plan) = intent_refund_plan(state, record_key, intent)? else {
        return Ok(false);
    };
    refund_atomic(state, plan, || {
        let Some(intent) = load_intent(state, record_key)? else {
            return Ok(None);
        };
        intent_refund_plan(state, record_key, intent)
    })
}

pub(super) fn recover_inflight(
    state: &crate::server::State,
    upload: &Loaded<Upload>,
) -> S3Result<()> {
    if let Some(intent) = &upload.value.inflight {
        recover_intent(state, &intent_sk(&upload.value.id, intent))?;
    }
    Ok(())
}

/// Returns true once all payloads and the replay/session record have been removed.
pub(super) fn reap_upload(
    state: &crate::server::State,
    id: &str,
    remaining: &mut usize,
) -> S3Result<bool> {
    let Some(upload) = load_upload_raw(state, id)? else {
        return Ok(true);
    };
    if !matches!(upload.value.phase, Phase::Aborting | Phase::Done) {
        return Ok(false);
    }
    let (pending_keys, _) =
        query_multipart_keys(state, MP_PK_INTENT, Some(&format!("{id}/")), None, 1)?;
    if let Some(rk) = pending_keys.first() {
        if *remaining == 0 {
            return Ok(false);
        }
        *remaining -= 1;
        recover_intent(state, rk)?;
        return Ok(false);
    }
    let limit = (*remaining).clamp(1, MAX_QUERY_LIMIT.min(128));
    let page = query_upload_parts(state, id, None, limit)?;
    for item in page.items {
        if *remaining == 0 {
            return Ok(false);
        }
        *remaining -= 1;
        let part = decode_item::<PartRecord>(&item)?;
        let part_number = part.value.part.number;
        let plan = part_refund_plan(state, &upload.value, &part)?;
        delete_data(state, part.value.dataset, id, &part.value.part.data)?;
        refund_atomic(state, plan, || {
            let Some(reloaded) = load_part_by_number(state, id, part_number)? else {
                return Ok(None);
            };
            part_refund_plan(state, &upload.value, &reloaded).map(Some)
        })?;
    }
    let still_has_parts = !query_upload_parts(state, id, None, 1)?.items.is_empty();
    if still_has_parts {
        return Ok(false);
    }
    // Completed replay remains until TTL; abort tombstones can be removed after payload cleanup.
    if matches!(upload.value.phase, Phase::Done) {
        delete_multipart_item(state, MP_PK_GC, id)?;
        return Ok(false);
    }
    let plan = upload_refund_plan(state, &upload)?;
    refund_atomic(state, plan, || {
        let Some(reloaded) = load_upload_raw(state, id)? else {
            return Ok(None);
        };
        upload_refund_plan(state, &reloaded).map(Some)
    })?;
    Ok(true)
}
