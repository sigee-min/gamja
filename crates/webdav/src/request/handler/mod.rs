mod lock;
mod propfind;

use super::{Scope, ScopeParams, WebdavOperation, body, path, scope::OperationKind};
use crate::{Context, FileKind, State, filesystem, locking, response};
use auth::user::storage::{Binding, Node};
use bytes::Bytes;
use dav_server::{DavMethod, DavMethodSet};
use http_body_util::BodyExt;
use hyper::{Request, body::Incoming};
use lock::{acquire_mutation_locks, resolve_destination};
use model::{Error, Result};
use propfind::{HeadValidation, authorize_source_request, root, validate_request_head};
use std::sync::{Arc, OnceLock, atomic::Ordering};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RootOperation {
    Options,
    PropFind,
}

#[derive(Debug)]
struct MethodDescriptor {
    name: &'static str,
    dav: DavMethod,
    operation: OperationKind,
    root: Option<RootOperation>,
}

impl MethodDescriptor {
    const fn new(
        name: &'static str,
        dav: DavMethod,
        operation: OperationKind,
        root: Option<RootOperation>,
    ) -> Self {
        Self {
            name,
            dav,
            operation,
            root,
        }
    }

    fn lookup(method: &http::Method) -> Option<&'static Self> {
        METHOD_DESCRIPTORS
            .iter()
            .find(|descriptor| descriptor.name == method.as_str())
    }
}

/// The single admission and registration table for DAV requests. Root support
/// is a subset of the mounted methods, with its own virtual-root responses.
const METHOD_DESCRIPTORS: &[MethodDescriptor] = &[
    MethodDescriptor::new(
        "OPTIONS",
        DavMethod::Options,
        OperationKind::Inspect,
        Some(RootOperation::Options),
    ),
    MethodDescriptor::new(
        "PROPFIND",
        DavMethod::PropFind,
        OperationKind::Inspect,
        Some(RootOperation::PropFind),
    ),
    MethodDescriptor::new(
        "PROPPATCH",
        DavMethod::PropPatch,
        OperationKind::Mutate,
        None,
    ),
    MethodDescriptor::new("GET", DavMethod::Get, OperationKind::Read, None),
    MethodDescriptor::new("HEAD", DavMethod::Head, OperationKind::Read, None),
    MethodDescriptor::new("PUT", DavMethod::Put, OperationKind::Put, None),
    MethodDescriptor::new("MKCOL", DavMethod::MkCol, OperationKind::Mutate, None),
    MethodDescriptor::new("DELETE", DavMethod::Delete, OperationKind::Delete, None),
    MethodDescriptor::new("COPY", DavMethod::Copy, OperationKind::Copy, None),
    MethodDescriptor::new("MOVE", DavMethod::Move, OperationKind::Move, None),
    MethodDescriptor::new("LOCK", DavMethod::Lock, OperationKind::Lock, None),
    MethodDescriptor::new("UNLOCK", DavMethod::Unlock, OperationKind::Lock, None),
];

fn mounted_methods() -> DavMethodSet {
    static METHODS: OnceLock<DavMethodSet> = OnceLock::new();
    *METHODS.get_or_init(|| {
        let mut set = DavMethodSet::none();
        for descriptor in METHOD_DESCRIPTORS {
            set.add(descriptor.dav);
        }
        set
    })
}

fn root_allow() -> Result<http::HeaderValue> {
    static ALLOW: OnceLock<std::result::Result<http::HeaderValue, ()>> = OnceLock::new();
    ALLOW
        .get_or_init(|| {
            let names = METHOD_DESCRIPTORS
                .iter()
                .filter(|descriptor| descriptor.root.is_some())
                .map(|descriptor| descriptor.name)
                .collect::<Vec<_>>()
                .join(", ");
            http::HeaderValue::from_str(&names).map_err(|_| ())
        })
        .clone()
        .map_err(|_| Error::backend_message("invalid static DAV root method set"))
}

pub(crate) async fn handle(
    state: Arc<State>,
    request: Request<Incoming>,
    context: Context,
) -> Result<auth::webdav::Reply> {
    if state.closing.load(Ordering::Acquire) {
        return Ok(response(503, "DAV is draining"));
    }
    let permit = state
        .requests
        .clone()
        .try_acquire_owned()
        .map_err(|_| Error::ResourceExhausted("DAV requests busy".into()))?;
    let decoded = path::decode(request.uri().path())?;
    let method = match validate_request_head(&request) {
        HeadValidation::Admit(method) => method,
        HeadValidation::Reject(early) => return Ok(early),
    };
    let auth = Arc::new(context);
    if decoded == "/dav" {
        return root(state, request, auth, method.root).await;
    }
    let relative = decoded.strip_prefix("/dav/").ok_or(Error::NotFound)?;
    let (share, path) = relative.split_once('/').unwrap_or((relative, ""));
    auth::user::storage::validate_path(path)?;
    if !auth.permissions.allows(share, "", "share") {
        return Ok(response(403, "share access denied"));
    }
    let files = state.files.clone();
    let share_id = share.to_owned();
    let config = state.work(move || files.share(&share_id)).await?;
    let write = method.operation.is_write();
    if write && config.read_only {
        return Ok(response(403, "read-only share"));
    }
    let (binding, node, collection_epoch) =
        stat_source(&state, share, path, method.operation).await?;
    let directory = FileKind::of_opt(node.as_ref()).is_some_and(FileKind::is_dir);
    if let Some(early) = authorize_source_request(
        &auth,
        share,
        path,
        method.dav,
        node.as_ref(),
        request.headers(),
    ) {
        return Ok(early);
    }
    let destination = if method.operation.has_destination() {
        let header = request
            .headers()
            .get("destination")
            .and_then(|v| v.to_str().ok())
            .ok_or(Error::InvalidArgument("Destination required".into()))?;
        match resolve_destination(&state, &auth, share, path, directory, header).await? {
            Ok(dest) => Some(dest),
            Err(early) => return Ok(early),
        }
    } else {
        None
    };
    let mutation = if write {
        acquire_mutation_locks(
            &state,
            share,
            path,
            method.name,
            directory,
            destination.as_ref().map(|d| d.path.as_str()),
        )
        .await
    } else {
        body::Mutation {
            _tree: None,
            _paths: Vec::new(),
        }
    };
    let operation: WebdavOperation =
        method
            .operation
            .resolve(request.headers(), destination, collection_epoch)?;
    let scope = Arc::new(Scope::new(ScopeParams {
        state: state.clone(),
        auth: auth.clone(),
        share: share.into(),
        binding: Arc::new(binding),
        source: path.into(),
        source_node: node,
        operation,
        mutation: Arc::new(mutation),
    }));
    let hold = body::Hold {
        scope: scope.clone(),
        _request: permit,
    };
    let request = body::validated(request, scope.clone(), state.config.max_file_bytes).await?;
    dispatch_dav_request(scope, hold, &auth.owner, share, request).await
}

async fn stat_source(
    state: &Arc<State>,
    share: &str,
    path: &str,
    operation: OperationKind,
) -> Result<(Binding, Option<Node>, Option<u64>)> {
    let files = state.files.clone();
    let s = share.to_owned();
    let p = path.to_owned();
    state
        .work(move || {
            let b = files.bind(&s)?;
            let n = match files.stat(&s, &p) {
                Ok(n) => Some(n),
                Err(Error::NotFound) => None,
                Err(e) => return Err(e),
            };
            let epoch = if FileKind::of_opt(n.as_ref()).is_some_and(FileKind::is_dir)
                && operation.has_destination()
            {
                let collections = files.as_collection().ok_or(Error::InvalidArgument(
                    "collection transactions unsupported".into(),
                ))?;
                Some(collections.tree_epoch(&s)?)
            } else {
                None
            };
            Ok((b, n, epoch))
        })
        .await
}

async fn dispatch_dav_request(
    scope: Arc<Scope>,
    hold: body::Hold,
    owner: &str,
    share: &str,
    request: Request<http_body_util::combinators::UnsyncBoxBody<Bytes, std::io::Error>>,
) -> Result<auth::webdav::Reply> {
    let mount = format!("/dav/{share}");
    let handler = dav_server::DavHandler::builder()
        .methods(mounted_methods())
        .strip_prefix(mount)
        .filesystem(Box::new(filesystem::Files::new(scope.clone())))
        .locksystem(Box::new(locking::Locks::new(scope.clone())))
        .principal(owner.to_owned())
        .hide_symlinks(true)
        .allow_infinity_depth(false)
        .autoindex(false)
        .read_buf_size(512 * 1024)
        .build_handler();
    let method = request.method().clone();
    let conditional = is_conditional(request.headers());
    let mut r = handler.handle(request).await;
    if let Some(kind) = scope.conflict() {
        *r.status_mut() = conflict_status(kind, &method, conditional, r.status());
    }
    r.headers_mut().insert(
        "content-security-policy",
        http::HeaderValue::from_static(
            "sandbox; default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
        ),
    );
    if scope.operation().is_read_attachment() {
        r.headers_mut().insert(
            "content-disposition",
            http::HeaderValue::from_static("attachment"),
        );
    }
    r.headers_mut()
        .insert("dav", http::HeaderValue::from_static("1, 2"));
    r.headers_mut()
        .insert("cache-control", http::HeaderValue::from_static("no-store"));
    r.headers_mut().insert(
        "x-content-type-options",
        http::HeaderValue::from_static("nosniff"),
    );
    Ok(r.map(|inner| {
        body::Held {
            inner: Box::pin(inner),
            _hold: hold,
        }
        .boxed_unsync()
    }))
}

/// Whether the client made the request conditional on the target's current state, so a
/// conflict found at commit time is a failed precondition (`412`) rather than a state clash.
fn is_conditional(headers: &http::HeaderMap) -> bool {
    ["if", "if-match", "if-none-match", "if-unmodified-since"]
        .iter()
        .any(|name| headers.contains_key(*name))
        || headers
            .get("overwrite")
            .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"f"))
}

/// Final status for a request whose filesystem commit reported a conflict.
///
/// Only a request that stated a precondition gets `412`: a non-empty directory is a `409`
/// state clash whatever the headers say, an unconditional lost race (`Stale`, other
/// conflicts) is `409`, and an existing name without a precondition keeps the status
/// `dav-server` chose for the method (`405` for `MKCOL`, `412` for `PUT If-None-Match: *`).
fn conflict_status(
    kind: super::ConflictKind,
    method: &http::Method,
    conditional: bool,
    status: http::StatusCode,
) -> http::StatusCode {
    use super::ConflictKind;
    if status.is_success() {
        return status;
    }
    match kind {
        ConflictKind::NotEmpty => http::StatusCode::CONFLICT,
        ConflictKind::Exists if method.as_str() == "MKCOL" => status,
        _ if conditional => http::StatusCode::PRECONDITION_FAILED,
        ConflictKind::Exists => status,
        ConflictKind::Stale | ConflictKind::Other => http::StatusCode::CONFLICT,
    }
}

