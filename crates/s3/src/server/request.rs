use contracts::upload::UploadControl;
use model::io::trace::Trace;
use std::{sync::Arc, time::Duration};
use tokio::time::Instant;

tokio::task_local! { pub(super) static TRACE: Arc<Trace>; }
tokio::task_local! { pub(super) static UPLOAD: UploadControl; }

/// Protocol-specific timeout / cancellation for an upload that has not published.
/// All other storage failures use the shared storage-error classifier.
pub(super) fn upload_error(error: model::Error) -> s3s::S3Error {
    use std::io::ErrorKind;
    let code = match &error {
        model::Error::Io(err) if err.kind() == ErrorKind::TimedOut => {
            s3s::S3ErrorCode::RequestTimeout
        }
        model::Error::Io(err) if err.kind() == ErrorKind::ConnectionAborted => {
            s3s::S3ErrorCode::OperationAborted
        }
        _ => return crate::object::storage_error(error),
    };
    let mut s3 = s3s::S3Error::new(code);
    s3.set_source(Box::new(error));
    s3
}

pub(super) fn upload_control(timeout: Duration) -> UploadControl {
    UPLOAD
        .try_with(Clone::clone)
        .unwrap_or_else(|_| UploadControl::new(timeout, Some(Instant::now() + timeout)))
}

pub(crate) fn trace() -> Option<Arc<Trace>> {
    TRACE.try_with(Arc::clone).ok()
}
