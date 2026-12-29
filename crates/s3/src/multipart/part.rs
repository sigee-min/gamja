use std::collections::BTreeMap;

use s3s::{S3Request, S3Response, S3Result, dto::*};

use super::common::{upload_part_output, validate_staged_part, validate_upload_part_request};
use super::{records::*, *};
use crate::{
    Gateway,
    authentication::authorize,
    object::now,
    server::{StagedBody, State, random_id},
};

pub(super) struct PartCommitMeta {
    pub(super) id: String,
    pub(super) bucket: String,
    pub(super) key: String,
    pub(super) principal: String,
    pub(super) part_number: i32,
    pub(super) data: String,
    pub(super) bytes: u64,
    pub(super) etag: String,
    pub(super) checksums: BTreeMap<String, String>,
}

pub(super) struct PartCommit {
    pub(super) meta: PartCommitMeta,
    pub(super) staged: StagedBody,
}

enum ReserveOutcome {
    Replay,
    Reserved {
        dataset: u64,
        intent_id: String,
        previous: Box<Option<Loaded<PartRecord>>>,
        branch: Option<contracts::branch::BranchSelector>,
    },
}

pub(crate) async fn upload(
    gateway: &Gateway,
    req: S3Request<UploadPartInput>,
) -> S3Result<S3Response<UploadPartOutput>> {
    let principal = crate::authentication::owner(&gateway.state, &req)?;
    authorize(&gateway.state, &req, &req.input.bucket, true)?;
    validate_upload_part_request(&req)?;
    let dataset = recover_before_stage(
        gateway,
        &req.input.upload_id,
        &req.input.bucket,
        &req.input.key,
        &principal,
    )
    .await?;
    let data = random_id()?;
    let staging_key = data_key(&req.input.upload_id, &data);
    let mut staged = gateway
        .receive_part(
            req.input.body,
            &req.headers,
            req.input.content_length,
            (dataset, &staging_key),
        )
        .await?;
    let (etag, checksums) = match validate_staged_part(
        &staged,
        req.input.content_length,
        &req.headers,
        req.trailing_headers,
    ) {
        Ok(validated) => validated,
        Err(err) => {
            staged.cleanup_uncommitted(gateway).await;
            return Err(err);
        }
    };
    let bytes = staged.bytes;
    let output = checksums.clone();
    let response_etag = etag.clone();
    let commit = PartCommit {
        meta: PartCommitMeta {
            id: req.input.upload_id,
            bucket: req.input.bucket,
            key: req.input.key,
            principal,
            part_number: req.input.part_number,
            data,
            bytes,
            etag,
            checksums,
        },
        staged,
    };
    commit_staged_part(gateway, commit).await?;
    Ok(upload_part_output(response_etag, &output))
}

pub(super) async fn commit_staged_part(gateway: &Gateway, mut commit: PartCommit) -> S3Result<()> {
    let lock = gateway.state.lock_upload(&commit.meta.id).await;
    let state = gateway.state.clone();
    let meta = PartCommitMeta {
        id: commit.meta.id.clone(),
        bucket: commit.meta.bucket.clone(),
        key: commit.meta.key.clone(),
        principal: commit.meta.principal.clone(),
        part_number: commit.meta.part_number,
        data: commit.meta.data.clone(),
        bytes: commit.meta.bytes,
        etag: commit.meta.etag.clone(),
        checksums: commit.meta.checksums.clone(),
    };
    let reserve_res = gateway
        .blocking(move || prepare_part_commit(&state, &meta))
        .await;
    let (dataset, intent_id, previous, branch) = match reserve_res {
        Ok(ReserveOutcome::Replay) => {
            drop(lock);
            commit.staged.cleanup_uncommitted(gateway).await;
            return Ok(());
        }
        Ok(ReserveOutcome::Reserved {
            dataset,
            intent_id,
            previous,
            branch,
        }) => (dataset, intent_id, *previous, branch),
        Err(err) => {
            drop(lock);
            commit.staged.cleanup_uncommitted(gateway).await;
            return Err(err);
        }
    };
    // Once durable reservation exists, Drop must not refund a possibly committed private body.
    commit.staged.handoff();
    publish_part_payload(
        gateway,
        dataset,
        &commit.meta.id,
        &commit.meta.data,
        commit.meta.bytes,
        commit.staged,
        branch.clone(),
    )
    .await?;
    let state = gateway.state.clone();
    let meta = commit.meta;
    gateway
        .blocking(move || {
            let _lock = lock;
            with_upload_branch(branch.as_ref(), || {
                finalize_part_commit(&state, dataset, &intent_id, &previous, meta)
            })
        })
        .await
}

/// Recover a prior unacknowledged reservation before accepting another potentially large body.
pub(super) async fn recover_before_stage(
    gateway: &Gateway,
    upload_id: &str,
    bucket: &str,
    key: &str,
    principal: &str,
) -> S3Result<model::DatasetId> {
    let prelock = gateway.state.lock_upload(upload_id).await;
    let state = gateway.state.clone();
    let pre = (
        upload_id.to_owned(),
        bucket.to_owned(),
        key.to_owned(),
        principal.to_owned(),
    );
    gateway
        .blocking(move || {
            let _lock = prelock;
            let upload = load_upload(&state, &pre.0, &pre.1, &pre.2, &pre.3)?;
            if upload
                .value
                .web
                .as_ref()
                .is_some_and(|w| w.completion.is_some())
                || !matches!(upload.value.phase, Phase::Open)
            {
                return Err(s3s::s3_error!(NoSuchUpload));
            }
            let dataset = model::DatasetId(upload.value.dataset);
            with_upload_branch(upload.value.session.branch.as_ref(), || {
                quota::recover_inflight(&state, &upload)?;
                Ok(dataset)
            })
        })
        .await
}

fn prepare_part_commit(state: &State, meta: &PartCommitMeta) -> S3Result<ReserveOutcome> {
    let mut upload = load_upload(state, &meta.id, &meta.bucket, &meta.key, &meta.principal)?;
    if !matches!(upload.value.phase, Phase::Open) || upload.value.inflight.is_some() {
        return Err(s3s::s3_error!(OperationAborted));
    }
    let branch = upload.value.session.branch.clone();
    with_upload_branch(branch.as_ref(), || {
        let previous = load_part(state, &upload.value, meta.part_number)?;
        if previous.as_ref().is_some_and(|old| {
            old.value.part.bytes == meta.bytes
                && old.value.part.etag == meta.etag
                && old.value.part.checksums.get("sha256") == meta.checksums.get("sha256")
        }) {
            return Ok(ReserveOutcome::Replay);
        }
        let dataset = upload.value.dataset;
        let intent_id = reserve_part_intent(
            state,
            &mut upload,
            meta.part_number,
            meta.bytes,
            meta.bytes,
            &previous,
            &meta.data,
        )?;
        Ok(ReserveOutcome::Reserved {
            dataset,
            intent_id,
            previous: Box::new(previous),
            branch: branch.clone(),
        })
    })
}

pub(super) fn reserve_part_intent(
    state: &State,
    upload: &mut Loaded<Upload>,
    part_number: i32,
    bytes: u64,
    staged_payload_bytes: u64,
    previous: &Option<Loaded<PartRecord>>,
    data: &str,
) -> S3Result<String> {
    let id = &upload.value.id;
    let intent_id = random_id()?;
    let charge = bytes
        .checked_add(PART_CHARGE)
        .ok_or_else(|| s3s::s3_error!(EntityTooLarge))?;
    let owned_inflight = staged_payload_bytes
        .checked_add(PART_CHARGE)
        .filter(|owned| *owned <= charge)
        .ok_or_else(|| s3s::s3_error!(InternalError))?;
    let intent = Intent {
        id: intent_id.clone(),
        upload: id.clone(),
        part: part_number,
        dataset: upload.value.dataset,
        new_data: data.to_owned(),
        new_charge: charge,
        old_data: previous.as_ref().map(|old| old.value.part.data.clone()),
        old_charge: previous
            .as_ref()
            .map(|old| old.value.part.bytes + PART_CHARGE)
            .unwrap_or(0),
        published: false,
        refunded: RefundProgress::default(),
    };
    upload.value.inflight = Some(intent_id.clone());
    upload.value.sequence = upload
        .value
        .sequence
        .checked_add(1)
        .ok_or_else(|| s3s::s3_error!(InternalError))?;
    state.quota.reserve(PART_CHARGE)?;
    let ttl = upload_ttl_secs(&upload.value, state);
    let (intent_item, _) = build_multipart_item(
        MP_PK_INTENT,
        &intent_sk(id, &intent_id),
        &encode(&intent)?,
        Some(ttl),
    )?;
    let (upload_item, _) = build_upload_item(&upload.value, ttl)?;
    let reserved = vec![
        contracts::table::TransactWriteAction::Put {
            table_id: state.s3_tables.uploads,
            item: upload_item,
            condition: Some(rev_cond(upload.rev)),
        },
        contracts::table::TransactWriteAction::Put {
            table_id: state.s3_tables.multipart,
            item: intent_item,
            condition: Some(missing_cond("pk")),
        },
    ];
    let _durable_op = state.quota.begin_durable_op();
    if let Err(failure) = quota::charge(state, 0, charge, reserved) {
        state.quota.release(PART_CHARGE);
        return Err(failure);
    }
    state.quota.commit_durable(owned_inflight, charge);
    Ok(intent_id)
}

async fn publish_part_payload(
    gateway: &Gateway,
    dataset: u64,
    upload_id: &str,
    data: &str,
    bytes: u64,
    mut staged: StagedBody,
    branch: Option<contracts::branch::BranchSelector>,
) -> S3Result<()> {
    if staged.is_uploaded_part() {
        return Ok(());
    }
    if let Some(session) = staged.take_prepared() {
        let verified = contracts::puts::VerifiedPut {
            condition: model::ObjectCondition::Missing,
            metadata: Vec::new(),
            hold: Box::new((staged, crate::server::request_trace())),
        };
        let info = session
            .publish(verified, gateway)
            .await
            .map_err(error)?
            .into_info();
        if info.size != bytes {
            return Err(s3s::s3_error!(
                InternalError,
                "Private part length mismatch"
            ));
        }
        return Ok(());
    }
    let state = gateway.state.clone();
    let upload_id = upload_id.to_owned();
    let data = data.to_owned();
    gateway
        .blocking(move || {
            with_upload_branch(branch.as_ref(), || {
                write_part_payload(&state, dataset, &upload_id, &data, bytes, &mut staged)
            })
        })
        .await
}

fn write_part_payload(
    state: &State,
    dataset: u64,
    upload_id: &str,
    data: &str,
    bytes: u64,
    staged: &mut StagedBody,
) -> S3Result<()> {
    let key = data_key(upload_id, data);
    let parts = &state.config.multipart.persistent_state.parts;
    let payload = if let Some(buffer) = staged.take_buffered() {
        buffer
            .publish(
                parts.as_ref(),
                model::DatasetId(dataset),
                &key,
                model::ObjectCondition::Missing,
                &[],
            )
            .map_err(error)?
    } else if let Some(raw) = staged.take_in_memory() {
        parts
            .put_object_bytes(
                model::DatasetId(dataset),
                &key,
                &raw,
                model::ObjectCondition::Missing,
                &[],
            )
            .map_err(error)?
            .into_info()
    } else {
        let mut input = staged.reader()?;
        parts
            .put_object(
                model::DatasetId(dataset),
                &key,
                &mut input,
                model::ObjectCondition::Missing,
                &[],
            )
            .map_err(error)?
            .into_info()
    };
    if payload.size != bytes {
        return Err(s3s::s3_error!(
            InternalError,
            "Private part length mismatch"
        ));
    }
    Ok(())
}

pub(super) fn finalize_part_commit(
    state: &State,
    dataset: u64,
    intent_id: &str,
    previous: &Option<Loaded<PartRecord>>,
    meta: PartCommitMeta,
) -> S3Result<()> {
    let mut reserved_upload =
        load_upload_raw(state, &meta.id)?.ok_or_else(|| s3s::s3_error!(InternalError))?;
    if reserved_upload.value.inflight.as_deref() != Some(intent_id)
        || !matches!(reserved_upload.value.phase, Phase::Open)
    {
        return Err(s3s::s3_error!(OperationAborted));
    }
    let intent_key = intent_sk(&meta.id, intent_id);
    let persisted_intent =
        load_intent(state, &intent_key)?.ok_or_else(|| s3s::s3_error!(InternalError))?;
    if !persisted_intent.value.refunded.is_zero() {
        return Err(s3s::s3_error!(OperationAborted));
    }
    let mut intent = persisted_intent.value;
    intent.published = true;
    let record = PartRecord {
        dataset,
        part: StoredPart {
            version: 1,
            number: meta.part_number,
            data: meta.data,
            bytes: meta.bytes,
            etag: meta.etag,
            modified: now(),
            checksums: meta.checksums,
        },
        refunded: RefundProgress::default(),
    };
    let old_ttl = ttl_sk(&reserved_upload.value);
    reserved_upload.value.inflight = None;
    reserved_upload.value.session.touched = now();
    let ttl = upload_ttl_secs(&reserved_upload.value, state);
    let (part_item, _) = build_part_item(&meta.id, &record, ttl)?;
    let (intent_item, _) =
        build_multipart_item(MP_PK_INTENT, &intent_key, &encode(&intent)?, Some(ttl))?;
    let part_cond = match previous {
        Some(old) => rev_cond(old.rev),
        None => missing_cond("upload_id"),
    };
    save_upload(
        state,
        &mut reserved_upload,
        &old_ttl,
        vec![
            contracts::table::TransactWriteAction::Put {
                table_id: state.s3_tables.parts,
                item: part_item,
                condition: Some(part_cond),
            },
            contracts::table::TransactWriteAction::Put {
                table_id: state.s3_tables.multipart,
                item: intent_item,
                condition: Some(rev_cond(persisted_intent.rev)),
            },
        ],
    )?;
    let _ = quota::recover_intent(state, &intent_key);
    Ok(())
}
