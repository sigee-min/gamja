use contracts::object_meta::{self, ObjectMeta, S3_METADATA_VERSION};
use model::{DatasetId, ObjectCondition, ObjectInfo};
use s3s::{S3Result, dto::Timestamp};
use std::{io::Read, time::UNIX_EPOCH};

/// The single `model::Error -> S3Error` authority in this crate.
///
/// Callers whose operation gives a kind a narrower S3 meaning (`NoSuchBucket`,
/// `BucketNotEmpty`, `OperationAborted`, `MetadataTooLarge`) override that kind
/// and delegate every other kind here. Codes follow the S3 error-code table:
/// a domain denial is `AccessDenied` (403), backpressure is `SlowDown` (503,
/// retryable), an indeterminate outcome is `ServiceUnavailable` (503) and
/// internal faults are `InternalError` (500). Only client-input detail is
/// echoed; the domain error is kept as the S3 error's source for logging.
pub(crate) fn storage_error(error: model::Error) -> s3s::S3Error {
    use model::ErrorKind as K;
    use s3s::S3ErrorCode as C;
    let code = match error.kind() {
        K::Unauthorized => C::AccessDenied,
        K::InvalidArgument => C::InvalidArgument,
        K::NotFound => C::NoSuchKey,
        K::Conflict => C::PreconditionFailed,
        K::ResourceExhausted => C::SlowDown,
        K::OutcomeUnknown => C::ServiceUnavailable,
        K::Corruption | K::Io | K::Backend => C::InternalError,
    };
    let mut s3 = match (error.kind(), error.message()) {
        (K::InvalidArgument, Some(detail)) => s3s::S3Error::with_message(code, detail.to_owned()),
        _ => s3s::S3Error::new(code),
    };
    s3.set_source(Box::new(error));
    s3
}

pub(crate) fn encode_meta(metadata: &ObjectMeta) -> S3Result<Vec<u8>> {
    if metadata.version != S3_METADATA_VERSION {
        return Err(s3s::s3_error!(InternalError));
    }
    if super::encoding::normalize(metadata.content_encoding.as_deref(), false)
        .ok()
        .as_ref()
        != Some(&metadata.content_encoding)
    {
        return Err(s3s::s3_error!(
            InternalError,
            "Invalid persisted Content-Encoding"
        ));
    }
    object_meta::encode(metadata).map_err(|error| match error {
        model::Error::InvalidArgument(_) => {
            s3s::s3_error!(MetadataTooLarge)
        }
        other => storage_error(other),
    })
}

pub(crate) fn publish_object(
    state: &crate::server::State,
    dataset: DatasetId,
    key: &str,
    input: &mut dyn Read,
    metadata: &mut ObjectMeta,
    condition: ObjectCondition,
) -> S3Result<ObjectInfo> {
    metadata.modified = now();
    let bytes = encode_meta(metadata)?;
    state
        .storage
        .put_object(dataset, key, input, condition, &bytes)
        .map(model::PutOutcome::into_info)
        .map_err(storage_error)
}

pub(crate) fn now() -> u64 {
    model::time::now_secs()
}
pub(crate) fn timestamp(seconds: u64) -> Timestamp {
    (UNIX_EPOCH + std::time::Duration::from_secs(seconds)).into()
}

pub(crate) fn read_meta(object: &ObjectInfo) -> S3Result<ObjectMeta> {
    let meta = object_meta::decode_object(object).map_err(|_| s3s::s3_error!(InternalError))?;
    if super::encoding::normalize(meta.content_encoding.as_deref(), false)
        .ok()
        .as_ref()
        != Some(&meta.content_encoding)
    {
        return Err(s3s::s3_error!(InternalError));
    }
    Ok(meta)
}

