//! AWS S3 `DeleteObjects` (`POST /{bucket}?delete`) batch deletion handler.
//!
//! Enforces bucket write access, AWS batch bounds (`1..=1000` keys), per-entry
//! validation and `s3:DeleteObject` IAM authorization, and bounded parallel
//! deletion via [`model::exec::global_fanout_pool`] with partial-success
//! partitioning and idempotent `NotFound` handling.

use super::super::storage_error;
use crate::{
    Gateway,
    authentication::{authorize, evaluate_batch_permissions},
    server::{
        State, capture_request_principal, capture_request_scope, with_request_principal_sync,
        with_request_scope_sync,
    },
};
use model::{
    DatasetId, Error, ObjectCondition,
    exec::global_fanout_pool,
    io::{Class, with_class},
};
use s3s::{
    S3ErrorCode, S3Request, S3Response, S3Result,
    dto::{
        DeleteObjectsInput, DeleteObjectsOutput, DeletedObject, Error as BatchError,
        ObjectIdentifier,
    },
};
use std::sync::Arc;

const MAX_DELETE_OBJECTS: usize = 1000;
const MAX_KEY_BYTES: usize = 4096;

struct DeleteTarget {
    key: String,
    version_id: Option<String>,
}

enum EntryOutcome {
    Deleted(DeletedObject),
    Error(BatchError),
}

pub(crate) async fn delete_objects_with_outcomes(
    gateway: &Gateway,
    req: S3Request<DeleteObjectsInput>,
) -> S3Result<(S3Response<DeleteObjectsOutput>, Vec<String>)> {
    let dataset = authorize(&gateway.state, &req, &req.input.bucket, true)?;
    let objects = &req.input.delete.objects;
    if objects.is_empty() || objects.len() > MAX_DELETE_OBJECTS {
        return Err(s3s::s3_error!(
            MalformedXML,
            "Delete request must contain between 1 and 1000 objects"
        ));
    }

    let quiet = req.input.delete.quiet == Some(true);
    let mut outcomes: Vec<Option<EntryOutcome>> = Vec::with_capacity(objects.len());
    outcomes.resize_with(objects.len(), || None);
    let mut candidates: Vec<(usize, DeleteTarget)> = Vec::with_capacity(objects.len());

    for (idx, obj) in objects.iter().enumerate() {
        if let Err(err) = validate_entry(obj) {
            outcomes[idx] = Some(EntryOutcome::Error(err));
            continue;
        }
        candidates.push((
            idx,
            DeleteTarget {
                key: obj.key.clone(),
                version_id: obj.version_id.clone(),
            },
        ));
    }

    let mut targets: Vec<(usize, DeleteTarget)> = Vec::with_capacity(candidates.len());
    if !candidates.is_empty() {
        let keys: Vec<&str> = candidates.iter().map(|(_, t)| t.key.as_str()).collect();
        let permitted = evaluate_batch_permissions(
            &gateway.state,
            &req,
            "s3:DeleteObject",
            &req.input.bucket,
            &keys,
        )
        .await?;
        for ((idx, target), ok) in candidates.into_iter().zip(permitted) {
            if !ok {
                outcomes[idx] = Some(EntryOutcome::Error(entry_error(
                    target.key,
                    target.version_id,
                    S3ErrorCode::AccessDenied,
                    "Access Denied",
                )));
            } else {
                targets.push((idx, target));
            }
        }
    }

    if !targets.is_empty() {
        let state = gateway.state.clone();
        let executed = gateway
            .blocking(move || execute_targets(state, dataset, targets))
            .await?;
        for (idx, outcome) in executed {
            outcomes[idx] = Some(outcome);
        }
    }

    let (output, deleted_keys) = partition_outcomes(outcomes, quiet);
    Ok((S3Response::new(output), deleted_keys))
}

fn validate_entry(obj: &ObjectIdentifier) -> Result<(), BatchError> {
    if obj.key.is_empty() {
        return Err(entry_error(
            obj.key.clone(),
            obj.version_id.clone(),
            S3ErrorCode::InvalidArgument,
            "Object key must not be empty",
        ));
    }
    if obj.key.len() > MAX_KEY_BYTES {
        let msg = S3ErrorCode::KeyTooLongError
            .default_message()
            .unwrap_or("Your key is too long.");
        return Err(entry_error(
            obj.key.clone(),
            obj.version_id.clone(),
            S3ErrorCode::KeyTooLongError,
            msg,
        ));
    }
    if obj.version_id.as_deref().is_some_and(|v| v != "null") {
        return Err(entry_error(
            obj.key.clone(),
            obj.version_id.clone(),
            S3ErrorCode::NotImplemented,
            "Object versioning is not implemented",
        ));
    }
    if obj.e_tag.is_some() || obj.last_modified_time.is_some() || obj.size.is_some() {
        return Err(entry_error(
            obj.key.clone(),
            obj.version_id.clone(),
            S3ErrorCode::NotImplemented,
            "Conditional DeleteObjects entry is not implemented",
        ));
    }
    Ok(())
}

fn entry_error(
    key: String,
    version_id: Option<String>,
    code: S3ErrorCode,
    message: impl Into<String>,
) -> BatchError {
    BatchError {
        key: Some(key),
        version_id,
        code: Some(code.as_str().to_owned()),
        message: Some(message.into()),
    }
}

fn storage_entry_error(target: DeleteTarget, error: Error) -> BatchError {
    let s3_err = storage_error(error);
    let code = s3_err.code().as_str().to_owned();
    let message = s3_err
        .message()
        .map(str::to_owned)
        .unwrap_or_else(|| code.clone());
    BatchError {
        key: Some(target.key),
        version_id: target.version_id,
        code: Some(code),
        message: Some(message),
    }
}

fn delete_single_key(state: &State, dataset: DatasetId, target: DeleteTarget) -> EntryOutcome {
    match state
        .storage
        .delete_object(dataset, &target.key, ObjectCondition::Any)
    {
        Ok(()) | Err(Error::NotFound) => EntryOutcome::Deleted(DeletedObject {
            key: Some(target.key),
            version_id: target.version_id,
            delete_marker: None,
            delete_marker_version_id: None,
        }),
        Err(error) => EntryOutcome::Error(storage_entry_error(target, error)),
    }
}

fn execute_targets(
    state: Arc<State>,
    dataset: DatasetId,
    targets: Vec<(usize, DeleteTarget)>,
) -> S3Result<Vec<(usize, EntryOutcome)>> {
    if targets.len() <= 1 {
        return Ok(targets
            .into_iter()
            .map(|(idx, target)| (idx, delete_single_key(&state, dataset, target)))
            .collect());
    }
    let scope = capture_request_scope();
    let principal = capture_request_principal();
    let owner = contracts::s3_events::publication_owner();
    global_fanout_pool()
        .map(targets, move |(idx, target)| {
            let outcome = with_request_scope_sync(scope.clone(), || {
                with_request_principal_sync(principal.as_deref(), || {
                    contracts::s3_events::with_publication_owner(owner.clone(), || {
                        with_class(Class::S3, || delete_single_key(&state, dataset, target))
                    })
                })
            });
            (idx, outcome)
        })
        .map_err(storage_error)
}

fn partition_outcomes(
    outcomes: Vec<Option<EntryOutcome>>,
    quiet: bool,
) -> (DeleteObjectsOutput, Vec<String>) {
    let mut deleted = Vec::new();
    let mut deleted_keys = Vec::new();
    let mut errors = Vec::new();
    for outcome in outcomes.into_iter().flatten() {
        match outcome {
            EntryOutcome::Deleted(entry) => {
                if let Some(ref key) = entry.key {
                    deleted_keys.push(key.clone());
                }
                if !quiet {
                    deleted.push(entry);
                }
            }
            EntryOutcome::Error(err) => errors.push(err),
        }
    }
    (
        DeleteObjectsOutput {
            deleted: (!quiet && !deleted.is_empty()).then_some(deleted),
            errors: (!errors.is_empty()).then_some(errors),
            request_charged: None,
        },
        deleted_keys,
    )
}

