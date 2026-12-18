use contracts::table::{MAX_QUERY_LIMIT, MAX_TRANSACT_WRITE_ITEMS};
use s3s::S3Result;

use super::{
    quota_refund::{RefundOutcome, refund_with_tx_limit},
    quota_targets::{
        ChargeReservationRefundTarget, IntentRefundTarget, PartRefundTarget, UploadRefundTarget,
        prepare_intent_state, validate_aborting_upload_refund, validate_charge_reservation,
        validate_reap_part,
    },
    records::*,
    *,
};

pub(super) use super::quota_stripes::charge;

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

pub(super) fn delete_data(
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

fn should_reclaim_charge_reservation(
    state: &crate::server::State,
    res: &ChargeReservation,
    now_ms: u64,
) -> bool {
    if state.is_charge_reservation_active(&res.id) {
        return false;
    }
    if !res.refunded.is_zero() {
        return true;
    }
    if !res.owner.is_empty() && res.owner == state.instance_id() {
        return true;
    }
    now_ms >= res.lease_expires_ms
}

pub(super) fn rollback_charge_reservation(
    state: &crate::server::State,
    res: Loaded<ChargeReservation>,
    max_tx_items: usize,
) -> S3Result<bool> {
    validate_charge_reservation(&res.value)?;
    let mut target = ChargeReservationRefundTarget {
        state,
        res,
        release_mem: false,
    };
    Ok(refund_with_tx_limit(state, &mut target, max_tx_items)? == RefundOutcome::Completed)
}

pub(super) fn recover_charge_reservation_at(
    state: &crate::server::State,
    id: &str,
    now_ms: u64,
    max_tx_items: usize,
) -> S3Result<bool> {
    let Some(res) = load_charge_reservation(state, id)? else {
        return Ok(false);
    };
    if res.value.id != id {
        return Err(s3s::s3_error!(
            InternalError,
            "Invalid native multipart charge reservation identity"
        ));
    }
    validate_charge_reservation(&res.value)?;
    if !should_reclaim_charge_reservation(state, &res.value, now_ms) {
        return Ok(false);
    }
    let mut target = ChargeReservationRefundTarget {
        state,
        res,
        release_mem: true,
    };
    Ok(refund_with_tx_limit(state, &mut target, max_tx_items)? == RefundOutcome::Completed)
}

pub(super) fn recover_intent(state: &crate::server::State, record_key: &str) -> S3Result<bool> {
    recover_intent_with_tx_limit(state, record_key, MAX_TRANSACT_WRITE_ITEMS)
}

pub(super) fn recover_intent_with_tx_limit(
    state: &crate::server::State,
    record_key: &str,
    max_tx_items: usize,
) -> S3Result<bool> {
    let Some(intent) = load_intent(state, record_key)? else {
        return Ok(false);
    };
    let Some((upload, total_refund)) = prepare_intent_state(state, record_key, &intent)? else {
        return Ok(false);
    };
    let mut target = IntentRefundTarget {
        state,
        record_key,
        intent,
        upload,
        total_refund,
    };
    Ok(refund_with_tx_limit(state, &mut target, max_tx_items)? == RefundOutcome::Completed)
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
    reap_upload_with_tx_limit(state, id, remaining, MAX_TRANSACT_WRITE_ITEMS)
}

pub(super) fn reap_upload_with_tx_limit(
    state: &crate::server::State,
    id: &str,
    remaining: &mut usize,
    max_tx_items: usize,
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
        recover_intent_with_tx_limit(state, rk, max_tx_items)?;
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
        let total_refund = validate_reap_part(state, &upload.value, &part.value)?;
        delete_data(state, part.value.dataset, id, &part.value.part.data)?;
        let mut target = PartRefundTarget {
            state,
            upload: &upload.value,
            part,
            total_refund,
        };
        refund_with_tx_limit(state, &mut target, max_tx_items)?;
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
    validate_aborting_upload_refund(&upload.value)?;
    let mut target = UploadRefundTarget { state, upload };
    refund_with_tx_limit(state, &mut target, max_tx_items)?;
    Ok(true)
}
