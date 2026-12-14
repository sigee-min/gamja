//! Per-request (per-HTTP/2-stream) deadline token: one deadline bounds admission, the request
//! body, the handler, and the streamed response body. The response body is the shared
//! [`gateway_kit::http::DeadlineBody`] watchdog, so the admission permit and request I/O lease
//! are released exactly when the body ends, fails, its stream is reset, or the deadline passes
//! (even while hyper never polls it). Generated error payloads get their own write budget.
use gateway_kit::http::{DeadlineBody, DeadlineLease};
use model::io::trace::{RESPONSE_ID_HEADER, Stage, Trace};
use parking_lot::Mutex;
use s3s::Body;
use std::{sync::Arc, time::Duration};
use tokio::time::Instant;

/// S3 response body bounded by its request [`Token`].
pub(super) type ResponseBody = DeadlineBody<Body>;

pub(super) struct Token {
    pub(super) at: Instant,
    permit: Mutex<Option<Box<dyn Send + Sync>>>,
    io: Mutex<Option<Arc<super::request::RequestIo>>>,
    trace: Option<Arc<Trace>>,
}

impl Token {
    pub(super) fn begin(timeout: Duration, trace: Option<Arc<Trace>>) -> Arc<Self> {
        Arc::new(Self {
            at: Instant::now() + timeout,
            permit: Mutex::new(None),
            io: Mutex::new(None),
            trace,
        })
    }

    pub(super) fn hold_io(&self, io: Arc<super::request::RequestIo>) {
        *self.io.lock() = Some(io);
    }

    fn mark_reply(&self, response: &mut http::Response<Body>) {
        if let Some(trace) = &self.trace {
            trace.set_status(u32::from(response.status().as_u16()));
            trace.mark(Stage::ReplyReady);
            if let Ok(value) = http::HeaderValue::from_str(&trace.id().to_string()) {
                response.headers_mut().insert(RESPONSE_ID_HEADER, value);
            }
        }
    }

    /// Bound a handler response by the request deadline; `permit` is held until the body
    /// ends, fails, is reset, or expires.
    pub(super) fn respond(
        self: Arc<Self>,
        mut response: http::Response<Body>,
        permit: impl Send + Sync + 'static,
    ) -> http::Response<ResponseBody> {
        self.mark_reply(&mut response);
        *self.permit.lock() = Some(Box::new(permit));
        let at = self.at;
        response.map(|body| DeadlineBody::new(body, at, self))
    }

    /// A bounded, gateway-generated error (deadline timeout, overload, middleware rejection):
    /// request resources are released now and the payload gets its own write budget, so a
    /// timeout built after the request deadline still reaches the client.
    pub(super) fn respond_generated(
        self: Arc<Self>,
        mut response: http::Response<Body>,
    ) -> http::Response<ResponseBody> {
        self.mark_reply(&mut response);
        response.map(|body| DeadlineBody::generated(body, self))
    }
}

impl DeadlineLease for Token {
    fn release(&self, completed: bool) {
        if completed && let Some(trace) = &self.trace {
            trace.mark(Stage::ReplySent);
        }
        self.io.lock().take();
        drop(self.permit.lock().take());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;

    #[tokio::test]
    async fn streaming_plane_release_on_eof_and_cancel() {
        for eof in [true, false] {
            let slots = Arc::new(tokio::sync::Semaphore::new(1));
            let lease = contracts::stream_admission::Admission::embedded(Box::new(
                slots.clone().try_acquire_owned().unwrap(),
            ));
            let response = Token::begin(Duration::from_secs(5), None).respond(
                http::Response::new(Body::from("done".to_owned())),
                Arc::new(lease),
            );
            assert_eq!(slots.available_permits(), 0);
            if eof {
                let mut body = response.into_body();
                assert_eq!(
                    body.frame()
                        .await
                        .unwrap()
                        .unwrap()
                        .into_data()
                        .unwrap()
                        .as_ref(),
                    b"done"
                );
                assert!(body.frame().await.is_none());
                assert_eq!(slots.available_permits(), 1);
            } else {
                drop(response);
            }
            assert_eq!(slots.available_permits(), 1);
        }
    }

    #[tokio::test]
    async fn token_releases_permit_on_end_and_generated_errors_outlive_the_deadline() {
        let slots = Arc::new(tokio::sync::Semaphore::new(1));

        // A handler response holds the permit until its body is fully streamed.
        let resp = Token::begin(Duration::from_secs(5), None).respond(
            http::Response::new(Body::from("done".to_owned())),
            slots.clone().acquire_owned().await.unwrap(),
        );
        assert_eq!(slots.available_permits(), 0);
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&bytes[..], b"done");
        assert_eq!(slots.available_permits(), 1);

        // A timeout generated after the request deadline expired is still delivered whole.
        let token = Token::begin(Duration::from_millis(1), None);
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(Instant::now() > token.at);
        let resp = token.respond_generated(http::Response::new(Body::from(
            "<Error><Code>RequestTimeout</Code></Error>".to_owned(),
        )));
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&bytes[..], b"<Error><Code>RequestTimeout</Code></Error>");
    }
}
