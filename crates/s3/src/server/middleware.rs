//! In-process HTTP request middleware and zero-lock per-request scope propagation.

use contracts::s3_events::S3EventOwner;
use std::{any::Any, cell::RefCell, future::Future, sync::Arc};

/// Opaque per-request scope carried across async handlers and `storage_task` blocking workers.
pub type RequestScope = Arc<dyn Any + Send + Sync>;

struct AsyncRequestContext {
    scope: Option<RequestScope>,
    principal: RefCell<Option<String>>,
    publication_owner: RefCell<S3EventOwner>,
}

tokio::task_local! {
    static ASYNC_CONTEXT: AsyncRequestContext;
}

std::thread_local! {
    static SYNC_SCOPE: RefCell<Option<RequestScope>> = const { RefCell::new(None) };
}

/// Read-only view of an incoming `hyper` request head inspected by [`HttpMiddleware`].
pub struct RequestMeta<'a> {
    method: &'a str,
    raw_path: &'a str,
    headers: &'a http::HeaderMap,
}

impl<'a> RequestMeta<'a> {
    pub(crate) fn new(request: &'a http::Request<hyper::body::Incoming>) -> Self {
        Self {
            method: request.method().as_str(),
            raw_path: request.uri().path(),
            headers: request.headers(),
        }
    }

    pub fn method(&self) -> &'a str {
        self.method
    }

    pub fn raw_path(&self) -> &'a str {
        self.raw_path
    }

    /// O(1) lookup of all values for `name` (case-insensitive), yielding `Err(())` for non-UTF-8.
    pub fn header_values<'b>(
        &'b self,
        name: &'b str,
    ) -> impl Iterator<Item = std::result::Result<&'a str, ()>> + use<'a, 'b> {
        self.headers
            .get_all(name)
            .iter()
            .map(|value| value.to_str().map_err(|_| ()))
    }
}

/// Immediate S3 XML error returned by [`HttpMiddleware::on_request`] before invoking `S3Service`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MiddlewareError {
    pub status: u16,
    pub code: &'static str,
    pub message: String,
}

impl MiddlewareError {
    pub(crate) fn into_http_response(
        self,
        req_id: contracts::RequestId,
    ) -> http::Response<s3s::Body> {
        let id_str = req_id.to_string();
        let xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error><Code>{}</Code><Message>{}</Message><RequestId>{}</RequestId></Error>",
            model::encoding::xml_escape(self.code),
            model::encoding::xml_escape(&self.message),
            id_str,
        );
        let status =
            http::StatusCode::from_u16(self.status).unwrap_or(http::StatusCode::BAD_REQUEST);
        let mut response = http::Response::new(s3s::Body::from(bytes::Bytes::from(xml)));
        *response.status_mut() = status;
        response.headers_mut().insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("application/xml"),
        );
        response.headers_mut().insert(
            http::header::CONNECTION,
            http::HeaderValue::from_static("close"),
        );
        if let Ok(val) = http::HeaderValue::from_str(&id_str) {
            response
                .headers_mut()
                .insert(contracts::headers::amz::REQUEST_ID, val);
        }
        response
    }
}

/// Outcome of [`HttpMiddleware::on_request`]: optional per-request scope and response headers.
#[derive(Default)]
pub struct MiddlewareDecision {
    pub scope: Option<RequestScope>,
    pub response_headers: Vec<(&'static str, String)>,
}

impl MiddlewareDecision {
    /// Zero-allocation fast-path passthrough.
    pub fn passthrough() -> Self {
        Self::default()
    }
}

/// In-process HTTP middleware wrapping [`crate::Gateway`]'s native `hyper` request service.
pub trait HttpMiddleware: Send + Sync {
    fn on_request(
        &self,
        req: &RequestMeta<'_>,
    ) -> std::result::Result<MiddlewareDecision, MiddlewareError>;
}

struct SyncScopeGuard {
    previous: Option<RequestScope>,
}

impl Drop for SyncScopeGuard {
    fn drop(&mut self) {
        let previous = self.previous.take();
        SYNC_SCOPE.with(|slot| {
            *slot.borrow_mut() = previous;
        });
    }
}

pub(crate) fn capture_request_scope() -> Option<RequestScope> {
    if let Some(scope) = SYNC_SCOPE.with(|slot| slot.borrow().clone()) {
        return Some(scope);
    }
    ASYNC_CONTEXT
        .try_with(|ctx| ctx.scope.clone())
        .ok()
        .flatten()
}

/// Fetch the active typed request scope on either the async request task or a `storage_task` thread.
pub fn current_request_scope<T: Any + Send + Sync + 'static>() -> Option<Arc<T>> {
    capture_request_scope().and_then(|scope| Arc::downcast::<T>(scope).ok())
}

/// Run synchronous storage work with `scope` installed on the current thread (RAII panic-safe).
pub(crate) fn with_request_scope_sync<R>(scope: Option<RequestScope>, f: impl FnOnce() -> R) -> R {
    if scope.is_none() && SYNC_SCOPE.with(|slot| slot.borrow().is_none()) {
        return f();
    }
    let previous = SYNC_SCOPE.with(|slot| std::mem::replace(&mut *slot.borrow_mut(), scope));
    let _guard = SyncScopeGuard { previous };
    f()
}

pub(crate) fn bind_request_identity(principal: &str, owner: S3EventOwner) {
    let _ = ASYNC_CONTEXT.try_with(|ctx| {
        *ctx.principal.borrow_mut() = Some(principal.to_owned());
        *ctx.publication_owner.borrow_mut() = owner;
    });
}

pub(super) fn capture_publication_owner() -> S3EventOwner {
    ASYNC_CONTEXT
        .try_with(|ctx| ctx.publication_owner.borrow().clone())
        .unwrap_or_default()
}

pub(crate) fn capture_request_principal() -> Option<String> {
    if let Some(principal) = contracts::shield::current_caller_principal() {
        return Some(principal);
    }
    ASYNC_CONTEXT
        .try_with(|ctx| ctx.principal.borrow().clone())
        .ok()
        .flatten()
}

/// Run synchronous storage work with `principal` bound to [`contracts::shield`] (RAII panic-safe).
pub(crate) fn with_request_principal_sync<R>(principal: Option<&str>, f: impl FnOnce() -> R) -> R {
    contracts::shield::with_optional_caller_principal(principal, f)
}

/// Run an async S3 request future with `scope` and a per-request verified-principal slot installed.
pub(super) async fn with_request_scope_async<F: Future>(
    scope: Option<RequestScope>,
    f: F,
) -> F::Output {
    ASYNC_CONTEXT
        .scope(
            AsyncRequestContext {
                scope,
                principal: RefCell::new(None),
                publication_owner: RefCell::new(S3EventOwner::Unverified),
            },
            f,
        )
        .await
}
