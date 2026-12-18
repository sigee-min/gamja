use std::{
    collections::BTreeMap,
    sync::atomic::{AtomicUsize, Ordering},
};

use contracts::table::{
    AttributeValue, ConditionExpr, MAX_TRANSACT_WRITE_ITEMS, TransactWriteAction, UpdateExpr,
};
use s3s::S3Result;

use super::{records::*, *};
use crate::{object::now, server::random_id};

pub(super) const MAX_QUOTA_CAS_RETRIES: usize = 12;
static STRIPE_CURSOR: AtomicUsize = AtomicUsize::new(0);

struct ActiveChargeGuard<'a> {
    state: &'a crate::server::State,
    id: String,
}

impl<'a> ActiveChargeGuard<'a> {
    fn new(state: &'a crate::server::State, id: String) -> Self {
        state.mark_charge_reservation_active(&id);
        Self { state, id }
    }
}

impl Drop for ActiveChargeGuard<'_> {
    fn drop(&mut self) {
        self.state.unmark_charge_reservation_active(&self.id);
    }
}

#[inline]
fn active_slot_stripes(max_slots: u64) -> usize {
    usize::try_from(max_slots)
        .unwrap_or(QUOTA_STRIPES)
        .clamp(1, QUOTA_STRIPES)
}

#[inline]
fn active_byte_stripes(max_bytes: u64) -> usize {
    usize::try_from(max_bytes / SESSION_CHARGE)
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

pub(super) fn build_stripe_add_action(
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

pub(super) fn sum_stripes(stripes: &[(u64, u64); QUOTA_STRIPES]) -> (u64, u64) {
    let mut slots = 0u64;
    let mut bytes = 0u64;
    for &(s, b) in stripes {
        slots = slots.saturating_add(s);
        bytes = bytes.saturating_add(b);
    }
    (slots, bytes)
}

fn plan_charge_stripes(
    stripes: &[(u64, u64); QUOTA_STRIPES],
    need_slots: u64,
    need_bytes: u64,
    max_slots: u64,
    max_bytes: u64,
    offset: usize,
) -> Option<Vec<(usize, u64, u64)>> {
    let s_active = active_slot_stripes(max_slots);
    let b_active = active_byte_stripes(max_bytes);
    let mut rem_s = need_slots;
    let mut rem_b = need_bytes;
    let mut alloc: BTreeMap<usize, (u64, u64)> = BTreeMap::new();

    for i in 0..QUOTA_STRIPES {
        if rem_s == 0 && rem_b == 0 {
            break;
        }
        let idx = (offset + i) % QUOTA_STRIPES;
        let s_cap = stripe_cap(max_slots, s_active, idx);
        let b_cap = stripe_cap(max_bytes, b_active, idx);
        let avail_s = s_cap.saturating_sub(stripes[idx].0);
        let avail_b = b_cap.saturating_sub(stripes[idx].1);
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

fn charge_reservation_ttl(state: &crate::server::State, touched: u64) -> u64 {
    touched.saturating_add(state.config.multipart.multipart_ttl.as_secs())
}

fn build_charge_reservation_put(
    state: &crate::server::State,
    res: &ChargeReservation,
    expected_rev: Option<model::ChunkId>,
) -> S3Result<(TransactWriteAction, model::ChunkId)> {
    let ttl = charge_reservation_ttl(state, res.touched);
    let (item, rev) = build_multipart_item(MP_PK_CHARGE, &res.id, &encode(res)?, Some(ttl))?;
    let condition = Some(match expected_rev {
        Some(prev) => rev_cond(prev),
        None => missing_cond("pk"),
    });
    Ok((
        TransactWriteAction::Put {
            table_id: state.s3_tables.multipart,
            item,
            condition,
        },
        rev,
    ))
}

fn reservation_still_owned(
    state: &crate::server::State,
    reservation: &Loaded<ChargeReservation>,
) -> S3Result<bool> {
    let Some(current) = load_charge_reservation(state, &reservation.value.id)? else {
        return Ok(false);
    };
    Ok(current.rev == reservation.rev && current.value.refunded.is_zero())
}

fn rollback_reservation(
    state: &crate::server::State,
    reservation: Option<Loaded<ChargeReservation>>,
    max_tx_items: usize,
) {
    if let Some(res) = reservation {
        let _ = quota::rollback_charge_reservation(state, res, max_tx_items);
    }
}

pub(super) fn charge(
    state: &crate::server::State,
    slots: u64,
    bytes: u64,
    extra: Vec<TransactWriteAction>,
) -> S3Result<()> {
    charge_with_tx_limit(state, slots, bytes, extra, MAX_TRANSACT_WRITE_ITEMS)
}

pub(super) fn charge_with_tx_limit(
    state: &crate::server::State,
    slots: u64,
    bytes: u64,
    extra: Vec<TransactWriteAction>,
    max_tx_items: usize,
) -> S3Result<()> {
    let max_slots = state.config.multipart.max_multipart_uploads as u64;
    let max_bytes = state.config.limits.max_spool_bytes;
    if slots > max_slots || bytes > max_bytes {
        return Err(s3s::s3_error!(SlowDown, "Native multipart quota exceeded"));
    }
    if slots == 0 && bytes == 0 {
        return transact(state, extra).map_err(error);
    }

    let s_active = active_slot_stripes(max_slots);
    let b_active = active_byte_stripes(max_bytes);
    let active_for_fast = if slots > 0 && bytes > 0 {
        s_active.min(b_active)
    } else if slots > 0 {
        s_active
    } else {
        b_active
    };
    let start = STRIPE_CURSOR.fetch_add(1, Ordering::Relaxed) % active_for_fast;

    // Fast path: 0-read single-stripe conditional update within static fair-share bounds.
    let fast_s_cap = stripe_cap(max_slots, s_active, start);
    let fast_b_cap = stripe_cap(max_bytes, b_active, start);
    if extra.len() < max_tx_items
        && (slots == 0 || slots <= fast_s_cap)
        && (bytes == 0 || bytes <= fast_b_cap)
    {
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

    // Multi-stripe / retry path: read all 64 stripes in one BatchGetReq and allocate strictly
    // within per-stripe fair-share caps (`sum(cap) == max_total` exact invariant). Every
    // intermediate chunk is durably journaled in `MP_PK_CHARGE` so crashes never leak quota.
    let mut reservation: Option<Loaded<ChargeReservation>> = None;
    let mut _active_guard: Option<ActiveChargeGuard<'_>> = None;
    let mut rem_slots = slots;
    let mut rem_bytes = bytes;
    let mut last_snapshot: Option<Vec<(usize, u64, u64)>> = None;
    let mut conflicts = 0usize;
    let max_iterations = MAX_QUOTA_CAS_RETRIES + QUOTA_STRIPES * 2;

    for attempt in 0..max_iterations {
        if conflicts >= MAX_QUOTA_CAS_RETRIES {
            break;
        }
        let final_extra_items = extra.len() + usize::from(reservation.is_some());
        if final_extra_items > max_tx_items {
            rollback_reservation(state, reservation, max_tx_items);
            return Err(s3s::s3_error!(InternalError));
        }
        let max_stripes_in_final = max_tx_items - final_extra_items;

        let (plan, snap) = if rem_slots == 0 && rem_bytes == 0 {
            (Vec::new(), Vec::new())
        } else {
            let stripes = match read_quota_stripes(&state.s3_tables) {
                Ok(s) => s,
                Err(failure) => {
                    rollback_reservation(state, reservation, max_tx_items);
                    return Err(error(failure));
                }
            };
            let (total_slots, total_bytes) = sum_stripes(&stripes);
            if (rem_slots > 0 && total_slots.saturating_add(rem_slots) > max_slots)
                || (rem_bytes > 0 && total_bytes.saturating_add(rem_bytes) > max_bytes)
            {
                rollback_reservation(state, reservation, max_tx_items);
                return Err(s3s::s3_error!(SlowDown, "Native multipart quota exceeded"));
            }
            if let Some(prev) = &last_snapshot
                && !extra.is_empty()
                && prev.iter().all(|&(idx, s, b)| stripes[idx] == (s, b))
            {
                rollback_reservation(state, reservation, max_tx_items);
                return Err(s3s::s3_error!(OperationAborted));
            }
            let offset = (start + attempt) % QUOTA_STRIPES;
            let Some(plan) =
                plan_charge_stripes(&stripes, rem_slots, rem_bytes, max_slots, max_bytes, offset)
            else {
                rollback_reservation(state, reservation, max_tx_items);
                return Err(s3s::s3_error!(SlowDown, "Native multipart quota exceeded"));
            };
            let snap: Vec<(usize, u64, u64)> = plan
                .iter()
                .map(|&(idx, _, _)| (idx, stripes[idx].0, stripes[idx].1))
                .collect();
            (plan, snap)
        };

        let push_stripe_charges =
            |entries: &[(usize, u64, u64)], actions: &mut Vec<TransactWriteAction>| {
                let (mut got_s, mut got_b) = (0u64, 0u64);
                for &(idx, ds, db) in entries {
                    let s_cap = stripe_cap(max_slots, s_active, idx);
                    let b_cap = stripe_cap(max_bytes, b_active, idx);
                    actions.push(build_stripe_add_action(
                        state.s3_tables.multipart,
                        idx,
                        ds as i128,
                        db as i128,
                        (ds > 0).then(|| s_cap - ds),
                        (db > 0).then(|| b_cap - db),
                    ));
                    got_s += ds;
                    got_b += db;
                }
                (got_s, got_b)
            };

        let is_intermediate = plan.len() > max_stripes_in_final;
        let (actions, intermediate_commit) = if is_intermediate {
            if max_tx_items < 2 || extra.len() + 1 > max_tx_items {
                rollback_reservation(state, reservation, max_tx_items);
                return Err(s3s::s3_error!(InternalError));
            }
            let max_chunk_stripes = max_tx_items - 1;
            let leave_for_final = usize::from(max_tx_items > extra.len() + 1);
            let chunk_len = max_chunk_stripes
                .min(plan.len().saturating_sub(leave_for_final))
                .max(1);
            let chunk = &plan[..chunk_len];
            let mut actions = Vec::with_capacity(chunk.len() + 1);
            let (got_s, got_b) = push_stripe_charges(chunk, &mut actions);
            let lease_expires_ms =
                model::time::now_ms().saturating_add(CHARGE_RESERVATION_LEASE_MS);
            let (next_res, expected_rev) = match &reservation {
                Some(existing) => {
                    let mut updated = existing.value.clone();
                    updated.slots = updated.slots.saturating_add(got_s);
                    updated.bytes = updated.bytes.saturating_add(got_b);
                    updated.touched = now();
                    updated.lease_expires_ms = lease_expires_ms;
                    (updated, Some(existing.rev))
                }
                None => {
                    let id = match random_id() {
                        Ok(id) => id,
                        Err(err) => {
                            rollback_reservation(state, reservation, max_tx_items);
                            return Err(err);
                        }
                    };
                    _active_guard = Some(ActiveChargeGuard::new(state, id.clone()));
                    (
                        ChargeReservation {
                            id,
                            slots: got_s,
                            bytes: got_b,
                            touched: now(),
                            owner: state.instance_id().to_owned(),
                            lease_expires_ms,
                            refunded: RefundProgress::default(),
                        },
                        None,
                    )
                }
            };
            let (res_put, next_rev) =
                match build_charge_reservation_put(state, &next_res, expected_rev) {
                    Ok(built) => built,
                    Err(err) => {
                        rollback_reservation(state, reservation, max_tx_items);
                        return Err(err);
                    }
                };
            actions.push(res_put);
            (actions, Some((next_res, next_rev, got_s, got_b)))
        } else {
            let mut actions = Vec::with_capacity(plan.len() + final_extra_items);
            push_stripe_charges(&plan, &mut actions);
            actions.extend(extra.iter().cloned());
            if let Some(existing) = &reservation {
                actions.push(TransactWriteAction::Delete {
                    table_id: state.s3_tables.multipart,
                    key: multipart_key(MP_PK_CHARGE, &existing.value.id),
                    condition: Some(rev_cond(existing.rev)),
                });
            }
            (actions, None)
        };
        debug_assert!(actions.len() <= max_tx_items);

        match transact(state, actions) {
            Ok(()) => {
                if let Some((next_res, next_rev, got_s, got_b)) = intermediate_commit {
                    reservation = Some(Loaded {
                        value: next_res,
                        rev: next_rev,
                    });
                    rem_slots -= got_s;
                    rem_bytes -= got_b;
                    last_snapshot = None;
                    conflicts = 0;
                    continue;
                }
                if plan.len() > 1 {
                    STRIPE_CURSOR.fetch_add(plan.len() - 1, Ordering::Relaxed);
                }
                return Ok(());
            }
            Err(model::Error::Conflict(_)) => {
                if let Some(existing) = &reservation {
                    match reservation_still_owned(state, existing) {
                        Ok(true) => {}
                        Ok(false) => return Err(s3s::s3_error!(OperationAborted)),
                        Err(err) => return Err(err),
                    }
                } else if is_intermediate {
                    _active_guard = None;
                }
                last_snapshot = (!is_intermediate).then_some(snap);
                conflicts += 1;
                continue;
            }
            Err(failure) => {
                rollback_reservation(state, reservation, max_tx_items);
                return Err(error(failure));
            }
        }
    }

    rollback_reservation(state, reservation, max_tx_items);
    Err(s3s::s3_error!(OperationAborted))
}
