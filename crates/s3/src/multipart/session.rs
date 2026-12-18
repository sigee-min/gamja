use s3s::{S3Request, S3Response, S3Result, dto::*};

use super::combiner::CreateParams;
use super::common::{create_output, validate_create_request};
use super::{records::*, *};
use crate::{Gateway, authentication::authorize, object::now};

pub(crate) async fn create(
    gateway: &Gateway,
    req: S3Request<CreateMultipartUploadInput>,
) -> S3Result<S3Response<CreateMultipartUploadOutput>> {
    let request_lease = crate::authentication::lease(&req);
    let web = req
        .extensions
        .get::<crate::multipart::web::Identity>()
        .and_then(|i| i.metadata.clone());
    let principal = crate::authentication::owner(&gateway.state, &req)?;
    let dataset = authorize(&gateway.state, &req, &req.input.bucket, true)?;
    let metadata: BTreeMap<String, String> =
        req.input.metadata.unwrap_or_default().into_iter().collect();
    let content_encoding = validate_create_request(
        &req.headers,
        &req.input.key,
        req.input.content_encoding.as_deref(),
        &metadata,
    )?;
    let branch = request_branch_scope()?;
    let params = CreateParams {
        bucket: req.input.bucket,
        key: req.input.key,
        principal,
        dataset,
        web,
        content_type: req.input.content_type,
        content_encoding,
        metadata,
        checksum_algorithm: req.input.checksum_algorithm,
        branch,
    };
    let (bucket, key, id) = gateway
        .state
        .create_combiner
        .execute(gateway, params, request_lease)
        .await?;
    Ok(create_output(bucket, key, id))
}

pub(crate) async fn abort(
    gateway: &Gateway,
    req: S3Request<AbortMultipartUploadInput>,
) -> S3Result<S3Response<AbortMultipartUploadOutput>> {
    let principal = crate::authentication::owner(&gateway.state, &req)?;
    authorize(&gateway.state, &req, &req.input.bucket, true)?;
    crate::server::safe_id(&req.input.upload_id)?;
    let lock = gateway.state.lock_upload(&req.input.upload_id).await;
    let state = gateway.state.clone();
    gateway
        .blocking(move || {
            let _lock = lock;
            let mut upload = load_upload(
                &state,
                &req.input.upload_id,
                &req.input.bucket,
                &req.input.key,
                &principal,
            )?;
            if matches!(upload.value.phase, Phase::Done) {
                return Err(s3s::s3_error!(NoSuchUpload));
            }
            let branch = upload.value.session.branch.clone();
            with_upload_branch(branch.as_ref(), || {
                mark_aborting(&state, &mut upload)?;
                // A durable abort is visible immediately; bounded reclamation may continue in maintenance.
                let _ = quota::reap_upload(&state, &req.input.upload_id, &mut 32);
                Ok(())
            })
        })
        .await?;
    Ok(S3Response::new(AbortMultipartUploadOutput::default()))
}

/// Caller owns a storage-worker permit. The listener must never wait for this scan.
pub(crate) fn cleanup_state(state: &crate::server::State) -> S3Result<usize> {
    cleanup_at(state, 128, model::time::now_ms())
}

pub(super) fn reconcile_durable_quota(state: &crate::server::State) -> bool {
    let Some(epoch) = state.quota.begin_reconcile() else {
        return false;
    };
    let Ok((_, durable_bytes)) = read_quota(&state.s3_tables) else {
        return false;
    };
    state.quota.finish_reconcile(epoch, durable_bytes)
}

fn cleanup_at(state: &crate::server::State, limit: usize, now_ms: u64) -> S3Result<usize> {
    let _cleanup_guard = state.lock_cleanup();
    let mut remaining = limit.clamp(1, 128);
    let mut removed = 0;
    let cursors = state.cleanup_cursors();
    recover_pending_charges(
        state,
        cursors.pending_charges.as_deref(),
        &mut remaining,
        now_ms,
    )?;
    if remaining == 0 {
        reconcile_durable_quota(state);
        return Ok(removed);
    }
    recover_pending_intents(state, cursors.pending_intents.as_deref(), &mut remaining)?;
    if remaining == 0 {
        reconcile_durable_quota(state);
        return Ok(removed);
    }
    removed += reap_gc_jobs(state, cursors.gc_jobs.as_deref(), &mut remaining)?;
    if remaining == 0 {
        reconcile_durable_quota(state);
        return Ok(removed);
    }
    removed += expire_stale_uploads(state, cursors.ttl_uploads.as_deref(), &mut remaining)?;
    reconcile_durable_quota(state);
    Ok(removed)
}

fn mark_aborting(state: &crate::server::State, upload: &mut Loaded<Upload>) -> S3Result<()> {
    if matches!(upload.value.phase, Phase::Aborting) {
        return Ok(());
    }
    let old_ttl = ttl_sk(&upload.value);
    upload.value.phase = Phase::Aborting;
    let (gc_item, _) =
        build_multipart_item(MP_PK_GC, &upload.value.id, upload.value.id.as_bytes(), None)?;
    let work = contracts::table::TransactWriteAction::Put {
        table_id: state.s3_tables.multipart,
        item: gc_item,
        condition: None,
    };
    save_upload(state, upload, &old_ttl, vec![work])
}

fn recover_pending_charges(
    state: &crate::server::State,
    after: Option<&str>,
    remaining: &mut usize,
    now_ms: u64,
) -> S3Result<()> {
    let (keys, next_cursor) =
        query_multipart_keys(state, MP_PK_CHARGE, None, after, (*remaining).min(64))?;
    for key in &keys {
        if *remaining == 0 {
            break;
        }
        *remaining -= 1;
        if state.is_charge_reservation_active(key) {
            continue;
        }
        quota::recover_charge_reservation_at(
            state,
            key,
            now_ms,
            contracts::table::MAX_TRANSACT_WRITE_ITEMS,
        )?;
    }
    state.set_pending_charge_cursor(next_cursor);
    Ok(())
}

fn recover_pending_intents(
    state: &crate::server::State,
    after: Option<&str>,
    remaining: &mut usize,
) -> S3Result<()> {
    let (keys, next_cursor) =
        query_multipart_keys(state, MP_PK_INTENT, None, after, (*remaining).min(64))?;
    for key in &keys {
        if *remaining == 0 {
            break;
        }
        *remaining -= 1;
        let Some(intent) = load_intent(state, key)? else {
            continue;
        };
        let Some(_lock) = state.try_lock_upload(&intent.value.upload) else {
            continue;
        };
        quota::recover_intent(state, key)?;
    }
    state.set_pending_intent_cursor(next_cursor);
    Ok(())
}

fn reap_gc_jobs(
    state: &crate::server::State,
    after: Option<&str>,
    remaining: &mut usize,
) -> S3Result<usize> {
    let (keys, next_cursor) =
        query_multipart_keys(state, MP_PK_GC, None, after, (*remaining).min(32))?;
    let mut removed = 0;
    for id in &keys {
        if *remaining == 0 {
            break;
        }
        *remaining -= 1;
        crate::server::safe_id(id)?;
        let Some(_lock) = state.try_lock_upload(id) else {
            continue;
        };
        if quota::reap_upload(state, id, remaining)? {
            removed += 1;
        }
    }
    state.set_gc_job_cursor(next_cursor);
    Ok(removed)
}

fn expire_stale_uploads(
    state: &crate::server::State,
    after: Option<&str>,
    remaining: &mut usize,
) -> S3Result<usize> {
    let (keys, next_cursor) =
        query_multipart_keys(state, MP_PK_TTL, None, after, (*remaining).min(64))?;
    let cutoff = now().saturating_sub(state.config.multipart.multipart_ttl.as_secs());
    let mut removed = 0;
    let mut last = None;
    let mut future = false;
    for key in &keys {
        if *remaining == 0 {
            break;
        }
        *remaining -= 1;
        last = Some(key.clone());
        let (touched, id) = parse_ttl_sk(key)?;
        if touched > cutoff {
            future = true;
            break;
        }
        let Some(_lock) = state.try_lock_upload(id) else {
            continue;
        };
        let Some(mut upload) = load_upload_raw(state, id)? else {
            continue;
        };
        if upload
            .value
            .web
            .as_ref()
            .is_some_and(|w| w.completion.is_some())
            && !matches!(upload.value.phase, Phase::Done | Phase::Aborting)
        {
            continue;
        }
        if ttl_sk(&upload.value) != *key {
            continue;
        }
        mark_aborting(state, &mut upload)?;
        if quota::reap_upload(state, id, remaining)? {
            removed += 1;
        }
    }
    state.set_ttl_upload_cursor(if future || next_cursor.is_none() {
        None
    } else {
        last
    });
    Ok(removed)
}

fn parse_ttl_sk(key: &str) -> S3Result<(u64, &str)> {
    let Some((touched_raw, id)) = key.split_once('/') else {
        return Err(s3s::s3_error!(InternalError));
    };
    let touched = touched_raw
        .parse::<u64>()
        .map_err(|_| s3s::s3_error!(InternalError))?;
    crate::server::safe_id(id)?;
    Ok((touched, id))
}
