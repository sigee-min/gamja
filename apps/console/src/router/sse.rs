//! One bounded response per admitted SSE client. Producers own replay and authorization.
use super::codec::RouterBoxBody as BoxBody;
use bytes::Bytes;
use futures_util::{StreamExt, stream};
use http::{HeaderValue, Response, StatusCode};
use http_body_util::StreamBody;
use hyper::body::Frame;
use model::{Error, Result};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering::SeqCst},
};
use tokio::sync::{Notify, mpsc, watch};

pub(super) const CONNECTED: Bytes = Bytes::from_static(b": connected\n\n");

/// Maximum concurrent Console SSE subscribers (strictly `<= 25%` of `MAX_CONSOLE_CONNS`
/// so long-lived event streams can never starve REST/login API connections).
pub(super) const MAX_SSE_SUBSCRIBERS: usize = 128;

const _: () = assert!(
    MAX_SSE_SUBSCRIBERS * 4 <= super::MAX_CONSOLE_CONNS,
    "SSE subscriber cap must remain <= 25% of MAX_CONSOLE_CONNS"
);

struct Permit {
    active: Arc<AtomicUsize>,
    idle: Option<Arc<Notify>>,
}

impl Drop for Permit {
    fn drop(&mut self) {
        if self.active.fetch_sub(1, SeqCst) == 1
            && let Some(idle) = &self.idle
        {
            idle.notify_one();
        }
    }
}

pub(super) struct Frames {
    tx: mpsc::Sender<Bytes>,
    stop: watch::Receiver<bool>,
}

impl Frames {
    pub(super) async fn send(&mut self, data: Bytes) -> bool {
        tokio::select! {
            biased;
            _ = self.stop.wait_for(|stop| *stop) => false,
            result = self.tx.send(data) => result.is_ok(),
        }
    }

    pub(super) async fn closed(&mut self) {
        tokio::select! {
            _ = self.stop.wait_for(|stop| *stop) => {},
            _ = self.tx.closed() => {},
        }
    }
}

pub(super) fn subscribe(
    active: Arc<AtomicUsize>,
    idle: Option<Arc<Notify>>,
    capacity: usize,
    stop: watch::Receiver<bool>,
) -> Result<(Frames, Response<BoxBody>)> {
    active
        .try_update(SeqCst, SeqCst, |n| {
            (n < MAX_SSE_SUBSCRIBERS).then_some(n + 1)
        })
        .map_err(|_| {
            let prefix = if idle.is_some() { "" } else { "user " };
            Error::ResourceExhausted(
                format!("{prefix}SSE subscriber limit ({MAX_SSE_SUBSCRIBERS}) reached").into(),
            )
        })?;
    let permit = Permit { active, idle };
    let (tx, rx) = mpsc::channel(capacity);
    // EOF consumes the last state, even if the caller retains the exhausted body.
    // Setup failure and early disconnect drop that same state.
    let stream = stream::unfold((permit, rx), |(permit, mut rx)| async move {
        let data = rx.recv().await?;
        Some((Ok(Frame::data(data)), (permit, rx)))
    });
    Ok((
        Frames { tx, stop },
        response(BoxBody::new(StreamBody::new(stream.fuse()))),
    ))
}

pub(super) fn response(body: BoxBody) -> Response<BoxBody> {
    crate::shared::http::body_response(
        StatusCode::OK,
        HeaderValue::from_static("text/event-stream; charset=utf-8"),
        body,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::FutureExt;
    use http_body_util::BodyExt;

    #[tokio::test]
    async fn stop_wins_even_if_a_full_channel_becomes_writable() {
        for (capacity, idle) in [(32, Some(Arc::new(Notify::new()))), (128, None)] {
            let active = Arc::new(AtomicUsize::new(0));
            let (stop, rx) = watch::channel(false);
            let open = || subscribe(active.clone(), idle.clone(), capacity, rx.clone()).unwrap();
            let (mut frames, response) = open();
            drop(open());
            assert_eq!(active.load(SeqCst), 1);
            if let Some(idle) = &idle {
                assert!(idle.notified().now_or_never().is_none());
            }
            let mut body = response.into_body();
            for _ in 0..capacity {
                assert!(frames.send(CONNECTED).await);
            }
            {
                let blocked = frames.send(Bytes::from_static(b"late"));
                tokio::pin!(blocked);
                assert!(futures_util::poll!(&mut blocked).is_pending());
                stop.send(true).unwrap();
                assert!(body.frame().await.is_some());
                assert!(!blocked.await);
            }
            drop(frames);
            for _ in 1..capacity {
                assert_eq!(
                    body.frame().await.unwrap().unwrap().into_data().unwrap(),
                    CONNECTED
                );
            }
            assert_eq!(active.load(SeqCst), 1);
            assert!(body.frame().await.is_none());
            assert_eq!(active.load(SeqCst), 0);
            if let Some(idle) = &idle {
                assert!(idle.notified().now_or_never().is_some());
            }
            assert!(body.frame().await.is_none());
            drop(body);
            assert_eq!(active.load(SeqCst), 0);
        }
    }
}
