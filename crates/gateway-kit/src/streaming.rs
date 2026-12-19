use crate::{PlaneClass, PlaneIsolation, PlaneRejection};
use contracts::stream_admission::{Handoff, Permit, PlaneAdmissionHook, PlaneThrottleError};
use std::sync::Arc;

/// Shared by the S3 and Registry composition roots. Protocol crates see only the hook.
pub struct Adapter(pub Arc<PlaneIsolation>);

fn throttle(err: PlaneRejection) -> PlaneThrottleError {
    PlaneThrottleError {
        retry_after_secs: err.retry_after_secs,
    }
}

impl PlaneAdmissionHook for Adapter {
    fn try_acquire_preauth(&self) -> Result<Handoff, PlaneThrottleError> {
        let pre = self.0.try_acquire_preauth().map_err(throttle)?;
        Ok(Box::new(move |control| {
            pre.handoff(if control {
                PlaneClass::Control
            } else {
                PlaneClass::Data
            })
            .map(|permit| Box::new(permit) as Permit)
            .map_err(throttle)
        }))
    }
}

/// Role sessions cache the revocation generation, not the original signing key.
/// Reject stale sessions and check quarantine directly before sensitive operations.
#[cfg(feature = "authority")]
pub async fn verify_role(
    authority: &Arc<auth::Authority>,
    session: &Arc<auth::http::role_session::CachedRoleSession>,
) -> model::Result<()> {
    let auth = authority.clone();
    let session = session.clone();
    authority
        .run_authz_blocking(move || {
            auth.sync_revocation_epoch()?;
            if auth.local_revocation_epoch() != session.revocation_epoch
                || session.expires_at <= model::time::now_secs()
            {
                return Err(model::Error::Unauthorized);
            }
            if auth.check_quarantine_live(
                &[
                    &session.principal_id,
                    session.subject.as_deref().unwrap_or_default(),
                ],
                model::time::now_secs(),
            )? {
                return Err(contracts::QuarantineSet::denied_error());
            }
            Ok(())
        })
        .await
}

/// Chunk message sent from async HTTP ingress into a blocking [`ChannelReader`].
#[cfg(feature = "http-server")]
pub enum StreamChunk {
    Data(bytes::Bytes),
    Eof,
    Abort(std::io::Error),
}

/// Per-stream policy hook observing channel reads (upload control, digest hashing, byte counting).
#[cfg(feature = "http-server")]
pub trait StreamObserver {
    fn check(&mut self) -> std::io::Result<()> {
        Ok(())
    }

    fn on_bytes(&mut self, _bytes: &[u8]) -> std::io::Result<()> {
        Ok(())
    }
}

/// Blocking `std::io::Read` adapter over a bounded `mpsc::Receiver<StreamChunk>`.
#[cfg(feature = "http-server")]
pub struct ChannelReader<O> {
    rx: tokio::sync::mpsc::Receiver<StreamChunk>,
    current: bytes::Bytes,
    done: bool,
    aborted_msg: &'static str,
    observer: O,
}

#[cfg(feature = "http-server")]
impl<O> ChannelReader<O> {
    pub fn new(
        rx: tokio::sync::mpsc::Receiver<StreamChunk>,
        aborted_msg: &'static str,
        observer: O,
    ) -> Self {
        Self {
            rx,
            current: bytes::Bytes::new(),
            done: false,
            aborted_msg,
            observer,
        }
    }

    pub fn into_observer(self) -> O {
        self.observer
    }
}

#[cfg(feature = "http-server")]
impl<O: StreamObserver> std::io::Read for ChannelReader<O> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        self.observer.check()?;
        if out.is_empty() || self.done {
            return Ok(0);
        }
        while self.current.is_empty() {
            self.current = bytes::Bytes::new();
            let message = self.rx.blocking_recv();
            self.observer.check()?;
            match message {
                Some(StreamChunk::Data(chunk)) if !chunk.is_empty() => self.current = chunk,
                Some(StreamChunk::Data(_)) => continue,
                Some(StreamChunk::Eof) => {
                    self.done = true;
                    return Ok(0);
                }
                Some(StreamChunk::Abort(err)) => {
                    self.done = true;
                    return Err(err);
                }
                None => {
                    self.done = true;
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        self.aborted_msg,
                    ));
                }
            }
        }
        let take = out.len().min(self.current.len());
        out[..take].copy_from_slice(&self.current[..take]);
        let _ = self.current.split_to(take);
        self.observer.on_bytes(&out[..take])?;
        Ok(take)
    }
}
