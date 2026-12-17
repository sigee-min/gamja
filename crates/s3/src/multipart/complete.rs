use std::{collections::BTreeMap, sync::Arc};

use s3s::{S3Request, S3Response, S3Result, dto::*};
use sha2::Digest;

use super::common::{
    CompositeEtag, RequestChecksums, checksum_selection, complete_output, completion_signature,
    extract_completed_parts,
};
use super::{reader::PartsReader, records::*, *};
use crate::{
    Gateway,
    authentication::authorize,
    object::{
        ObjectCondition, encode_meta, full_checksums_for, now, read_meta,
        reject_unsupported_headers,
    },
};

struct NativeCompleteContext {
    dataset: model::DatasetId,
    id: String,
    bucket: String,
    key: String,
    principal: String,
    parts: Arc<Vec<CompletedPart>>,
    signature: String,
    request_checksums: RequestChecksums,
    mpu_object_size: Option<i64>,
    condition: ObjectCondition,
}

pub(crate) async fn complete(
    gateway: &Gateway,
    mut req: S3Request<CompleteMultipartUploadInput>,
) -> S3Result<S3Response<CompleteMultipartUploadOutput>> {
    let web_memory = req.extensions.get::<super::web::Memory>().cloned();
    let request_lease = crate::authentication::lease(&req);
    let principal = crate::authentication::owner(&gateway.state, &req)?;
    let dataset = authorize(&gateway.state, &req, &req.input.bucket, true)?;
    reject_unsupported_headers(&req.headers)?;
    let parts = Arc::new(extract_completed_parts(req.input.multipart_upload.take())?);
    let request_checksums = RequestChecksums::take_from_complete(&mut req.input);
    let signature = completion_signature(&parts, &request_checksums)?;
    let id = req.input.upload_id;
    crate::server::safe_id(&id)?;
    let lock = gateway.state.lock_upload(&id).await;
    let state = gateway.state.clone();
    let bucket = req.input.bucket;
    let key = req.input.key;
    let response = (bucket.clone(), key.clone());
    let condition = ObjectCondition::from_etags(req.input.if_match, req.input.if_none_match);
    let ctx = NativeCompleteContext {
        dataset,
        id,
        bucket,
        key,
        principal,
        parts,
        signature,
        request_checksums,
        mpu_object_size: req.input.mpu_object_size,
        condition,
    };
    let (etag, checksums) = gateway
        .blocking(move || {
            let _lock = lock;
            let _web_memory = web_memory;
            let _request_lease = request_lease;
            contracts::s3_events::with_publication_kind(
                Some(contracts::s3_events::ObjectCreatedKind::CompleteMultipartUpload),
                || complete_blocking(&state, ctx),
            )
        })
        .await?;
    Ok(complete_output(response.0, response.1, etag, &checksums))
}

fn complete_blocking(
    state: &Arc<crate::server::State>,
    ctx: NativeCompleteContext,
) -> S3Result<(String, BTreeMap<String, String>)> {
    let mut upload = load_upload(state, &ctx.id, &ctx.bucket, &ctx.key, &ctx.principal)?;
    let branch_scope = upload
        .value
        .session
        .branch
        .as_ref()
        .map(|branch| Arc::new(branch.clone()) as crate::server::RequestScope);
    crate::server::with_request_scope_sync(branch_scope, move || {
        if matches!(upload.value.phase, Phase::Aborting) {
            return Err(s3s::s3_error!(NoSuchUpload));
        }
        if let Some(completed) = &upload.value.session.completed {
            if completed.signature != ctx.signature {
                return Err(s3s::s3_error!(InvalidPart));
            }
            return Ok((
                completed.etag.clone(),
                upload.value.session.metadata.checksums,
            ));
        }
        if let Phase::Completing {
            signature: previous,
            condition,
            publication_signature,
        } = &upload.value.phase
        {
            if previous != &ctx.signature {
                return Err(s3s::s3_error!(InvalidPart));
            }
            let condition = condition.clone();
            let publication_signature = *publication_signature;
            return resume_completing(
                state,
                &mut upload,
                &ctx.id,
                ctx.parts,
                ctx.signature,
                &condition,
                publication_signature,
            );
        }
        if upload.value.inflight.is_some() {
            quota::recover_inflight(state, &upload)?;
            upload = load_upload(
                state,
                &ctx.id,
                &ctx.bucket,
                &ctx.key,
                &upload.value.session.owner,
            )?;
        }
        let (etag, publication_signature) = validate_parts_and_hash(
            state,
            &upload.value,
            &ctx.parts,
            &ctx.signature,
            ctx.mpu_object_size,
        )?;
        verify_full_checksums(
            state,
            &mut upload.value,
            &ctx.id,
            &ctx.parts,
            &ctx.request_checksums,
        )?;
        let condition =
            resolve_condition(state, &upload.value, ctx.dataset, &ctx.key, &ctx.condition)?;
        commit_and_publish(
            state,
            &mut upload,
            ctx,
            etag,
            publication_signature,
            condition,
        )
    })
}

fn resume_completing(
    state: &Arc<crate::server::State>,
    upload: &mut Loaded<Upload>,
    id: &str,
    parts: Arc<Vec<CompletedPart>>,
    signature: String,
    condition: &Frozen,
    publication_signature: [u8; 32],
) -> S3Result<(String, BTreeMap<String, String>)> {
    let request = publication_request(&upload.value, publication_signature, condition)?;
    let receiver = state
        .storage
        .publication()
        .ok_or_else(|| s3s::s3_error!(NotImplemented, "Durable publication receiver required"))?;
    // Query before constructing/reading parts: acknowledged results outlive part cleanup and current namespace contents.
    let object = match receiver.lookup_publication(&request).map_err(error)? {
        Some(object) => object,
        None => match try_compose_parts(state, &upload.value, id, &parts, &request, receiver) {
            Some(result) => result?,
            None => receiver
                .put_object_once(
                    &request,
                    &mut PartsReader::new(
                        state.clone(),
                        id.to_owned(),
                        upload.value.dataset,
                        parts,
                    ),
                )
                .map_err(error)?
                .into_info(),
        },
    };
    upload.value.session.metadata = read_meta(&object)?;
    finish(state, upload, signature, object.generation)?;
    Ok((
        upload.value.session.metadata.etag.clone(),
        std::mem::take(&mut upload.value.session.metadata.checksums),
    ))
}

fn validate_parts_and_hash(
    state: &crate::server::State,
    upload: &Upload,
    parts: &[CompletedPart],
    signature: &str,
    mpu_object_size: Option<i64>,
) -> S3Result<(String, [u8; 32])> {
    let mut composite = CompositeEtag::new(state.config.limits.max_object_bytes);
    let mut publication_hash = sha2::Sha256::new();
    publication_hash.update(b"gamja/s3/multipart/immutable-input/v1\0");
    publication_hash.update(signature.as_bytes());
    for (index, selected) in parts.iter().enumerate() {
        let number = selected
            .part_number
            .ok_or_else(|| s3s::s3_error!(InvalidPart))?;
        let record =
            load_part(state, upload, number)?.ok_or_else(|| s3s::s3_error!(InvalidPart))?;
        let part = record.value.part;
        let data_len = model::binary::checked_u32_len(part.data.len(), "multipart part data key")
            .map_err(error)?;
        publication_hash.update(number.to_be_bytes());
        publication_hash.update(data_len.to_be_bytes());
        publication_hash.update(part.data.as_bytes());
        publication_hash.update(part.bytes.to_be_bytes());
        composite.validate_and_push(selected, &part, number, index + 1 == parts.len())?;
    }
    let etag = composite.finish(mpu_object_size)?;
    Ok((etag, publication_hash.finalize().into()))
}

fn verify_full_checksums(
    state: &Arc<crate::server::State>,
    upload: &mut Upload,
    id: &str,
    parts: &Arc<Vec<CompletedPart>>,
    request_checksums: &RequestChecksums,
) -> S3Result<()> {
    let selection = checksum_selection(
        upload.session.checksum_algorithm.as_deref(),
        request_checksums,
    );
    if selection.is_empty() {
        return Ok(());
    }
    upload.session.metadata.checksums = full_checksums_for(
        &mut PartsReader::new(state.clone(), id.to_owned(), upload.dataset, parts.clone()),
        selection,
    )?;
    request_checksums.verify_full(&upload.session.metadata.checksums)
}

fn resolve_condition(
    state: &crate::server::State,
    upload: &Upload,
    dataset: model::DatasetId,
    key: &str,
    condition: &ObjectCondition,
) -> S3Result<Frozen> {
    if let Some(web) = &upload.web {
        return Ok(match web.expected {
            Some(version) => Frozen::Version(version),
            None => Frozen::Missing,
        });
    }
    freeze(state, dataset, key, condition)
}

fn commit_and_publish(
    state: &Arc<crate::server::State>,
    upload: &mut Loaded<Upload>,
    ctx: NativeCompleteContext,
    etag: String,
    publication_signature: [u8; 32],
    condition: Frozen,
) -> S3Result<(String, BTreeMap<String, String>)> {
    if state.storage.publication().is_none() {
        return Err(s3s::s3_error!(
            NotImplemented,
            "Durable publication receiver required"
        ));
    }
    let old_ttl = ttl_sk(&upload.value);
    upload.value.session.metadata.etag = etag;
    upload.value.session.metadata.modified = now();
    upload.value.phase = Phase::Completing {
        signature: ctx.signature.clone(),
        condition: condition.clone(),
        publication_signature,
    };
    upload.value.session.touched = now();
    save_upload(state, upload, &old_ttl, Vec::new())?;
    let request = publication_request(&upload.value, publication_signature, &condition)?;
    let receiver = state
        .storage
        .publication()
        .ok_or_else(|| s3s::s3_error!(NotImplemented))?;
    let object = match try_compose_parts(
        state,
        &upload.value,
        &ctx.id,
        &ctx.parts,
        &request,
        receiver,
    ) {
        Some(result) => result?,
        None => receiver
            .put_object_once(
                &request,
                &mut PartsReader::new(state.clone(), ctx.id, upload.value.dataset, ctx.parts),
            )
            .map_err(error)?
            .into_info(),
    };
    upload.value.session.metadata = read_meta(&object)?;
    finish(state, upload, ctx.signature, object.generation)?;
    Ok((
        upload.value.session.metadata.etag.clone(),
        std::mem::take(&mut upload.value.session.metadata.checksums),
    ))
}

fn try_compose_parts(
    state: &crate::server::State,
    upload: &Upload,
    id: &str,
    parts: &[CompletedPart],
    request: &model::PublicationRequest,
    receiver: &dyn contracts::ObjectPublication,
) -> Option<S3Result<model::ObjectInfo>> {
    if upload.session.checksum_algorithm.is_some() || !upload.session.metadata.checksums.is_empty()
    {
        return None;
    }
    let parts_svc = state.config.multipart.persistent_state.parts.as_ref();
    let (Some(storage_clone), Some(parts_clone)) = (state.storage.cloning(), parts_svc.cloning())
    else {
        return None;
    };
    let domain = storage_clone.domain_id();
    if domain == [0; 16] || domain != parts_clone.domain_id() {
        return None;
    }
    let mut sources = Vec::with_capacity(parts.len());
    let mut total_bytes = 0u64;
    for selected in parts {
        let Some(number) = selected.part_number else {
            return Some(Err(s3s::s3_error!(InvalidPart)));
        };
        let record = match load_part(state, upload, number) {
            Ok(Some(r)) => r.value,
            Ok(None) => return Some(Err(s3s::s3_error!(InvalidPart))),
            Err(e) => return Some(Err(e)),
        };
        if record.dataset != upload.dataset
            || record.part.number != number
            || record.part.version != 1
            || record.part.bytes > state.config.limits.max_object_bytes
            || selected.e_tag.as_ref().and_then(ETag::as_strong) != Some(record.part.etag.as_str())
        {
            return Some(Err(s3s::s3_error!(InvalidPart)));
        }
        if let Err(e) = crate::server::safe_id(&record.part.data) {
            return Some(Err(e));
        }
        let object = match parts_svc.head_object(
            model::DatasetId(record.dataset),
            &data_key(id, &record.part.data),
        ) {
            Ok(o) => o,
            Err(e) => return Some(Err(error(e))),
        };
        if object.size != record.part.bytes
            || !matches!(object.reference, model::ObjectReference::Blob(_))
        {
            return None;
        }
        total_bytes = total_bytes.saturating_add(object.size);
        sources.push(object);
    }
    if sources.is_empty() || total_bytes > storage_clone.max_bytes() {
        return None;
    }
    Some(
        receiver
            .put_composed_once(request, domain, &sources)
            .map_err(error),
    )
}

fn finish(
    state: &crate::server::State,
    upload: &mut Loaded<Upload>,
    signature: String,
    generation: u64,
) -> S3Result<()> {
    let old_ttl = ttl_sk(&upload.value);
    upload.value.session.completed = Some(Completion {
        signature,
        etag: upload.value.session.metadata.etag.clone(),
        generation,
    });
    upload.value.phase = Phase::Done;
    upload.value.session.touched = now();
    let (gc_item, _) =
        build_multipart_item(MP_PK_GC, &upload.value.id, upload.value.id.as_bytes(), None)?;
    let work = contracts::table::TransactWriteAction::Put {
        table_id: state.s3_tables.multipart,
        item: gc_item,
        condition: None,
    };
    save_upload(state, upload, &old_ttl, vec![work])?;
    let _ = quota::reap_upload(state, &upload.value.id, &mut 32);
    Ok(())
}

fn freeze(
    state: &crate::server::State,
    dataset: model::DatasetId,
    key: &str,
    condition: &ObjectCondition,
) -> S3Result<Frozen> {
    let resolved = match state.storage.head_object(dataset, key) {
        Ok(object) => {
            let meta = read_meta(&object)?;
            if condition.is_empty() {
                return Ok(Frozen::Version(object.version.0));
            }
            condition.resolve_write(Some((&object, &meta)))?
        }
        Err(model::Error::NotFound) => {
            if condition.is_empty() {
                return Ok(Frozen::Missing);
            }
            condition.resolve_write(None)?
        }
        Err(failure) => return Err(error(failure)),
    };
    match resolved {
        model::ObjectCondition::Version(version) => Ok(Frozen::Version(version.0)),
        model::ObjectCondition::Missing | model::ObjectCondition::Any => Ok(Frozen::Missing),
    }
}

fn publication_request(
    upload: &Upload,
    signature: [u8; 32],
    condition: &Frozen,
) -> S3Result<model::PublicationRequest> {
    let mut hash = sha2::Sha256::new();
    hash.update(b"gamja/s3/multipart/publication-id/v1\0");
    hash.update(upload.dataset.to_be_bytes());
    let upload_id_len =
        model::binary::checked_u32_len(upload.id.len(), "multipart upload id").map_err(error)?;
    hash.update(upload_id_len.to_be_bytes());
    hash.update(upload.id.as_bytes());
    Ok(model::PublicationRequest {
        dataset_id: model::DatasetId(upload.dataset),
        key: upload.session.key.clone(),
        request_id: model::ChunkId(hash.finalize().into()),
        signature: model::ChunkId(signature),
        condition: condition.condition(),
        application_metadata: encode_meta(&upload.session.metadata)?,
    })
}

