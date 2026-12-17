use contracts::{
    admission::{Credit, Credits},
    upload::UploadControl,
};
use model::{
    Result,
    io::{
        Class,
        trace::{Span, Stage, Trace},
    },
};
use s3s::S3Result;
use std::{
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore},
    time::Instant,
};
use tokio_util::sync::PollSemaphore;

tokio::task_local! { pub(super) static IO: Arc<RequestIo>; }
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

pub(crate) struct RequestIo {
    pub(super) trace: Option<Arc<Trace>>,
    _credit: Option<Credit>,
    staged: Option<Staged>,
}

struct Staged {
    credits: Arc<Credits>,
    deadline: Instant,
    ingress: Arc<Semaphore>,
}

pub(super) struct BodyIngress {
    gate: PollSemaphore,
    permit: Option<OwnedSemaphorePermit>,
    trace: Option<Arc<Trace>>,
    waiting: Option<Span>,
}

impl BodyIngress {
    pub(super) fn poll_permit(&mut self, cx: &mut Context<'_>) -> Poll<S3Result<()>> {
        if self.permit.is_none() {
            match self.gate.poll_acquire(cx) {
                Poll::Pending => {
                    if self.waiting.is_none() {
                        self.waiting = self
                            .trace
                            .as_ref()
                            .map(|trace| trace.span(Stage::IngressWait));
                    }
                    return Poll::Pending;
                }
                Poll::Ready(permit) => {
                    self.waiting = None;
                    self.permit = permit;
                    if self.permit.is_none() {
                        return Poll::Ready(Err(s3s::s3_error!(SlowDown, "S3 ingress is closed")));
                    }
                }
            }
        }
        Poll::Ready(Ok(()))
    }

    pub(super) fn poll<T>(
        &mut self,
        cx: &mut Context<'_>,
        receive: impl FnOnce(&mut Context<'_>) -> Poll<Option<T>>,
    ) -> Poll<S3Result<Option<T>>> {
        std::task::ready!(self.poll_permit(cx))?;
        match receive(cx) {
            Poll::Ready(Some(frame)) => Poll::Ready(Ok(Some(frame))),
            Poll::Ready(None) => {
                self.permit = None;
                Poll::Ready(Ok(None))
            }
            Poll::Pending => {
                // The parked body keeps its byte lease but gives ready bodies a turn.
                self.permit = None;
                Poll::Pending
            }
        }
    }
}

pub(super) fn body_ingress() -> Option<BodyIngress> {
    IO.try_with(|io| {
        io.staged.as_ref().map(|staged| BodyIngress {
            gate: PollSemaphore::new(staged.ingress.clone()),
            permit: None,
            trace: io.trace.clone(),
            waiting: None,
        })
    })
    .ok()
    .flatten()
}

pub(super) async fn admit(
    credits: Option<Arc<Credits>>,
    ingress: Option<Arc<Semaphore>>,
    body: Option<usize>,
    window: usize,
    deadline: Instant,
    trace: Option<Arc<Trace>>,
) -> Result<Option<Arc<RequestIo>>> {
    let bytes = window + body.unwrap_or(0);
    let (credit, staged) = match (credits, ingress) {
        (Some(credits), Some(ingress)) if body.is_some_and(|length| length != 0) => {
            let waiting = trace.as_ref().map(|trace| trace.span(Stage::BytesWait));
            let credit = credits
                .reserve_bytes_async(Class::S3, bytes, deadline)
                .await?;
            drop(waiting);
            (
                Some(credit),
                Some(Staged {
                    credits,
                    deadline,
                    ingress,
                }),
            )
        }
        (Some(credits), _) => (
            Some(credits.acquire_async(Class::S3, bytes, deadline).await?),
            None,
        ),
        (None, _) => (None, None),
    };
    if let Some(trace) = &trace {
        if credit.is_some() {
            trace.mark(Stage::BytesAdmitted);
        }
        if staged.is_none() {
            trace.mark(Stage::Admitted);
        }
    }
    Ok((credit.is_some() || trace.is_some()).then(|| {
        Arc::new(RequestIo {
            _credit: credit.map(|credit| credit.observe(trace.as_ref())),
            trace,
            staged,
        })
    }))
}

pub(crate) fn hold() -> Option<Arc<RequestIo>> {
    IO.try_with(Arc::clone).ok()
}

pub(crate) fn trace() -> Option<Arc<Trace>> {
    IO.try_with(|io| io.trace.clone()).ok().flatten()
}

pub(super) async fn storage_slot() -> S3Result<Option<Credit>> {
    let Some((credits, deadline, trace)) = IO
        .try_with(|io| {
            io.staged
                .as_ref()
                .map(|staged| (staged.credits.clone(), staged.deadline, io.trace.clone()))
        })
        .ok()
        .flatten()
    else {
        return Ok(None);
    };
    let queue = trace.as_ref().map(|trace| trace.span(Stage::SlotWait));
    let credit = credits
        .acquire_async(Class::S3, 0, deadline)
        .await
        .map_err(crate::object::storage_error)?;
    drop(queue);
    if let Some(trace) = &trace {
        trace.mark(Stage::Admitted);
    }
    Ok(Some(credit.observe(trace.as_ref())))
}

