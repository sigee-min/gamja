use auth::http::{boxed_reply, text_plain_response};
use gateway_kit::{PlaneClass, PlaneIsolation};
use http::header;
use std::sync::Arc;

pub(crate) fn isolation(
    config: &crate::config::WebdavGatewayConfig,
) -> model::Result<Arc<PlaneIsolation>> {
    // Reserve independent slots within the DAV engine's existing request budget.
    let capacity = webdav::Gateway::REQUEST_CAPACITY;
    let mut limits = config.base.effective_plane_isolation(capacity);
    let overrides = config.base.plane_isolation.unwrap_or_default();
    limits.control.max_concurrent = overrides
        .control
        .and_then(|b| b.max_concurrent)
        .unwrap_or(1);
    limits.data.max_concurrent = overrides
        .data
        .and_then(|b| b.max_concurrent)
        .unwrap_or_else(|| capacity.saturating_sub(limits.control.max_concurrent));
    if limits
        .control
        .max_concurrent
        .saturating_add(limits.data.max_concurrent)
        > capacity
    {
        return Err(model::Error::InvalidArgument(
            "WebDAV plane concurrency exceeds transport capacity".into(),
        ));
    }
    PlaneIsolation::new(limits)
}

pub(crate) fn class(method: &str) -> PlaneClass {
    match method {
        "OPTIONS" | "PROPFIND" | "PROPPATCH" | "MKCOL" | "LOCK" | "UNLOCK" => PlaneClass::Control,
        _ => PlaneClass::Data,
    }
}

pub(crate) fn throttle(retry: u64) -> auth::webdav::Reply {
    let mut response = boxed_reply(text_plain_response(429, "WebDAV request capacity exceeded"));
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, retry.into());
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    response
}

// The credential/cookie path authenticates inside Authority. Exchange the same
// request's permit where it calls its authenticated DAV service port.
pub(crate) struct CredentialDav(pub Arc<webdav::Gateway>);
pub(crate) struct CredentialAdmission {
    pre: gateway_kit::PreAuthPermit,
    plane: PlaneClass,
    live: Option<(Arc<auth::Authority>, u64)>,
}

impl CredentialAdmission {
    pub(crate) async fn begin(
        method: &str,
        pre: gateway_kit::PreAuthPermit,
        authority: &Arc<auth::Authority>,
    ) -> model::Result<Self> {
        let plane = class(method);
        let live = if plane == PlaneClass::Control && !matches!(method, "OPTIONS" | "PROPFIND") {
            // Apply changes that predate credential verification. The cluster
            // epoch also advances for unrelated principals and static keys.
            let auth = authority.clone();
            let epoch = authority
                .run_authz_blocking(move || {
                    auth.sync_revocation_epoch()?;
                    Ok(auth.local_revocation_epoch())
                })
                .await?;
            Some((authority.clone(), epoch))
        } else {
            None
        };
        Ok(Self { pre, plane, live })
    }

    pub(crate) async fn verify(&self, owner: &str) -> model::Result<()> {
        let Some((authority, epoch)) = &self.live else {
            return Ok(());
        };
        let epoch = *epoch;
        let auth = authority.clone();
        let owner = owner.to_owned();
        authority
            .run_authz_blocking(move || {
                // A background sync may already have applied an intervening change.
                if auth.sync_revocation_epoch()? || auth.local_revocation_epoch() != epoch {
                    return Err(model::Error::Unauthorized);
                }
                if auth.check_quarantine_live(&[&owner], model::time::now_secs())? {
                    return Err(contracts::QuarantineSet::denied_error());
                }
                Ok(())
            })
            .await
    }
}

use auth::webdav::{Context, Service, Work};
use hyper::{Request, body::Incoming};

impl Service for CredentialDav {
    fn handle(&self, mut request: Request<Incoming>, context: Context) -> Work {
        let dav = self.0.clone();
        Box::pin(async move {
            let admission = request
                .extensions_mut()
                .remove::<Arc<CredentialAdmission>>()
                .ok_or(model::Error::Unauthorized)?;
            let admission = Arc::try_unwrap(admission).map_err(|_| model::Error::Unauthorized)?;
            admission.verify(&context.owner).await?;
            let permit = match admission.pre.handoff(admission.plane) {
                Ok(permit) => permit,
                Err(err) => return Ok(throttle(err.retry_after_secs)),
            };
            stream(dav.handle(request, context).await, permit)
        })
    }
    fn quiesce(
        &self,
        timeout: std::time::Duration,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = model::Result<()>> + Send + '_>> {
        self.0.quiesce(timeout)
    }
}

struct Held {
    body: http_body_util::combinators::UnsyncBoxBody<bytes::Bytes, std::io::Error>,
    permit: Option<gateway_kit::PlanePermit>,
}

impl hyper::body::Body for Held {
    type Data = bytes::Bytes;
    type Error = std::io::Error;
    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<std::io::Result<hyper::body::Frame<bytes::Bytes>>>> {
        let result = std::pin::Pin::new(&mut self.body).poll_frame(cx);
        if matches!(result, std::task::Poll::Ready(None | Some(Err(_))))
            || self.body.is_end_stream()
        {
            self.permit.take();
        }
        result
    }
    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }
    fn size_hint(&self) -> hyper::body::SizeHint {
        self.body.size_hint()
    }
}

pub(crate) fn stream(
    reply: model::Result<auth::webdav::Reply>,
    permit: gateway_kit::PlanePermit,
) -> model::Result<auth::webdav::Reply> {
    use http_body_util::BodyExt;
    let reply = reply?;
    if !reply.status().is_success() {
        return Ok(reply);
    }
    Ok(reply.map(|body| {
        Held {
            body,
            permit: Some(permit),
        }
        .boxed_unsync()
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;
    #[tokio::test]
    async fn streaming_plane_release_on_eof_and_cancel() {
        let plane = isolation(&Default::default()).unwrap();
        for eof in [true, false] {
            let held: Vec<_> = (0..plane.snapshot().data.capacity)
                .map(|_| {
                    let permit = plane
                        .try_acquire_preauth()
                        .unwrap()
                        .handoff(class("GET"))
                        .unwrap();
                    stream(Ok(boxed_reply(text_plain_response(200, "done"))), permit).unwrap()
                })
                .collect();
            assert!(plane.try_acquire_post_auth(class("PUT")).is_err());
            let cp = plane.try_acquire_post_auth(class("PROPFIND")).unwrap();
            if eof {
                for reply in held {
                    let mut body = reply.into_body();
                    assert!(body.frame().await.unwrap().is_ok());
                    assert!(body.frame().await.is_none());
                }
            } else {
                drop(held);
            }
            assert_eq!(plane.snapshot().data.inflight, 0);
            assert!(plane.try_acquire_post_auth(class("GET")).is_ok());
            drop(cp);
        }
    }
}
