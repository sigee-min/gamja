#![forbid(unsafe_code)]
//! Namespace-scoped User Space CloudEvents SSE stream (`GET /console/api/user/events/stream`).
//!
//! Fans in per-node `LiveEventRing` slices over the existing `:7000` agent RPC channel, enforces
//! server-side `(account, namespace)` isolation and fail-closed `lambda:GetFunction` IAM checks
//! on every matched function via [`crate::shared::auth_gate::authorize_action`], supports
//! `Last-Event-ID` resume while retained in the rings, and emits a 1-second SSE heartbeat.

use super::UserHttpAuth;
use crate::{
    router::{
        UserRouterState,
        codec::{RouterBoxBody as BoxBody, apply_security_headers, parse_query, query_param},
    },
    shared::auth_gate::{authorize_action, ensure_security_fresh, require_authorized},
    user_ops::{ApiResult, UserApiError},
};
use auth::Authority;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::Bytes;
use contracts::{
    authz::{Arn, normalize_account_to_namespace, parse_arn},
    events::{LiveEventsCursor, LiveEventsPollRequest, LiveEventsPollResponse},
    iam_actions::lambda as lambda_actions,
};
use gateway_kit::security::SecuritySyncTracker;
use http::{HeaderValue, Response};
use hyper::body::Frame;
use model::{Error, Result};
use std::{
    collections::BTreeMap,
    convert::Infallible,
    future::Future,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::sync::{mpsc, watch};
use transport::LiveEventsClient;

pub(crate) const USER_EVENTS_STREAM_PATH: &str = "/console/api/user/events/stream";
const DEFAULT_POLL_INTERVAL: Duration = Duration::from_millis(100);
const DEFAULT_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(1);
const POLL_BATCH_LIMIT: usize = 256;
const SUBSCRIBER_CHANNEL_CAP: usize = 128;
const MAX_USER_SSE_SUBSCRIBERS: usize = 128;
const MAX_QUERY_PARAM_BYTES: usize = 256;
const MAX_LAST_EVENT_ID_BYTES: usize = 8_000;
const RESYNC_POSITION: &str = "resync";
const RESUME_UNAVAILABLE_FRAME: Bytes =
    Bytes::from_static(b"event: resync\ndata: {\"reason\":\"resume_position_unavailable\"}\n\n");
type ResumePosition = BTreeMap<String, LiveEventsCursor>;
type RingReplies = Vec<(String, Option<LiveEventsPollResponse>)>;

/// Dependency-inverted fan-in source polling per-node agent event rings.
pub(crate) trait UserEventsSource: Send + Sync + 'static {
    fn poll_all_nodes(
        &self,
        base_req: &LiveEventsPollRequest,
        cursors: &ResumePosition,
    ) -> Result<RingReplies>;
}

/// Production [`UserEventsSource`] backed by [`LiveEventsClient`] on the existing `:7000` channel.
pub(crate) struct AgentPoolEventsSource {
    client: LiveEventsClient,
}

impl AgentPoolEventsSource {
    pub(crate) fn new(client: LiveEventsClient) -> Self {
        Self { client }
    }
}

impl UserEventsSource for AgentPoolEventsSource {
    fn poll_all_nodes(
        &self,
        base_req: &LiveEventsPollRequest,
        cursors: &ResumePosition,
    ) -> Result<RingReplies> {
        self.client.poll_all_nodes(base_req, cursors)
    }
}

/// Dependency-inverted fail-closed `lambda:GetFunction` evaluator reusing console IAM authz.
pub(crate) trait FunctionAuthzEvaluator: Send + Sync + 'static {
    fn authorize_get_function<'a>(
        &'a self,
        caller: &'a UserHttpAuth,
        function_arn: &'a str,
        required: bool,
    ) -> Pin<Box<dyn Future<Output = ApiResult<bool>> + Send + 'a>>;
}

/// Production [`FunctionAuthzEvaluator`] delegating to `authorize_action` and `ensure_security_fresh`.
struct AuthorityFunctionAuthz {
    authority: Arc<Authority>,
    security_sync: Arc<SecuritySyncTracker>,
}

impl FunctionAuthzEvaluator for AuthorityFunctionAuthz {
    fn authorize_get_function<'a>(
        &'a self,
        caller: &'a UserHttpAuth,
        function_arn: &'a str,
        required: bool,
    ) -> Pin<Box<dyn Future<Output = ApiResult<bool>> + Send + 'a>> {
        Box::pin(async move {
            ensure_security_fresh(&self.security_sync)?;
            let action = lambda_actions::GET_FUNCTION;
            if !required {
                return authorize_action(&self.authority, caller, action, function_arn).await;
            }
            let reason = "missing lambda:GetFunction permission for requested function";
            require_authorized(&self.authority, caller, action, function_arn, reason).await?;
            Ok(true)
        })
    }
}

/// Runtime parameters for opening one user CloudEvents SSE stream.
#[derive(Clone, Debug)]
pub(crate) struct UserEventsStreamConfig {
    pub(crate) default_region: String,
    pub(crate) poll_interval: Duration,
    pub(crate) heartbeat_interval: Duration,
}

impl Default for UserEventsStreamConfig {
    fn default() -> Self {
        Self {
            default_region: crate::config::default_function_region(),
            poll_interval: DEFAULT_POLL_INTERVAL,
            heartbeat_interval: DEFAULT_HEARTBEAT_INTERVAL,
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct StreamScope {
    pub(crate) account: String,
    pub(crate) namespace: String,
    pub(crate) types_glob: Option<String>,
    pub(crate) function_name: Option<String>,
    pub(crate) last_event_id: Option<String>,
}

struct SubscriberGuard {
    active: Arc<AtomicUsize>,
}

impl SubscriberGuard {
    fn try_acquire(active: Arc<AtomicUsize>) -> Result<Self> {
        active
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |cur| {
                (cur < MAX_USER_SSE_SUBSCRIBERS).then_some(cur + 1)
            })
            .map_err(|_| {
                Error::ResourceExhausted(
                    format!("user SSE subscriber limit ({MAX_USER_SSE_SUBSCRIBERS}) reached")
                        .into(),
                )
            })?;
        Ok(Self { active })
    }
}

impl Drop for SubscriberGuard {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::SeqCst);
    }
}

struct ReceiverFrameStream {
    rx: mpsc::Receiver<std::result::Result<Frame<Bytes>, Infallible>>,
    _guard: Option<SubscriberGuard>,
}

impl hyper::body::Body for ReceiverFrameStream {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<std::result::Result<Frame<Self::Data>, Self::Error>>> {
        match self.rx.poll_recv(cx) {
            Poll::Ready(None) => {
                self._guard = None;
                Poll::Ready(None)
            }
            other => other,
        }
    }
}

/// Extract optional `Last-Event-ID` header value with strict length and control-char validation.
pub(super) fn parse_last_event_id(headers: &http::HeaderMap) -> Result<Option<String>> {
    let Some(raw) = headers.get("last-event-id") else {
        return Ok(None);
    };
    let text = raw
        .to_str()
        .map_err(|_| Error::InvalidArgument("invalid Last-Event-ID header".into()))?
        .trim();
    if text.is_empty() {
        return Ok(None);
    }
    if text.len() > MAX_LAST_EVENT_ID_BYTES || text.bytes().any(|b| b.is_ascii_control()) {
        return Err(Error::InvalidArgument(
            "invalid Last-Event-ID header".into(),
        ));
    }
    Ok(Some(text.to_owned()))
}

fn parse_stream_query(query: &str) -> Result<(Option<String>, Option<String>)> {
    let params = parse_query(query)?;
    let types = validate_query_opt("types", query_param(&params, "types"))?;
    let function = validate_query_opt("function", query_param(&params, "function"))?;
    Ok((types, function))
}

fn validate_query_opt(name: &str, value: Option<&str>) -> Result<Option<String>> {
    let Some(raw) = value.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if raw.len() > MAX_QUERY_PARAM_BYTES || raw.bytes().any(|b| b.is_ascii_control()) {
        return Err(Error::InvalidArgument(
            format!("invalid '{name}' query parameter").into(),
        ));
    }
    Ok(Some(raw.to_owned()))
}

pub(super) async fn resolve_caller_scope(
    authority: &Authority,
    caller: &UserHttpAuth,
) -> ApiResult<(String, String)> {
    if let Some(principal) = &caller.authz_principal {
        let ns = normalize_account_to_namespace(principal.namespace()).to_owned();
        if ns.is_empty() {
            return Err(Error::Unauthorized.into());
        }
        return Ok((ns.clone(), ns));
    }
    let session = authority.user_session(&caller.cookie).await?;
    if let Some(role_arn) = session.role.as_deref() {
        let parsed = parse_arn(role_arn).map_err(|_| Error::Unauthorized)?;
        let ns = normalize_account_to_namespace(&parsed.namespace).to_owned();
        if ns.is_empty() {
            return Err(Error::Unauthorized.into());
        }
        return Ok((ns.clone(), ns));
    }
    if session.is_admin && session.principal == "admin" {
        return Ok(("root".to_owned(), "root".to_owned()));
    }
    Err(Error::Unauthorized.into())
}

impl UserRouterState {
    pub(super) async fn handle_user_events_stream(
        &self,
        auth: &UserHttpAuth,
        query: &str,
        last_event_id: Option<&str>,
        branch_hdr: Option<&str>,
        as_of_hdr: Option<u64>,
    ) -> ApiResult<Response<BoxBody>> {
        if as_of_hdr.is_some() {
            return Err(Error::InvalidArgument(
                "x-gamja-as-of is not supported on this endpoint".into(),
            )
            .into());
        }
        if branch_hdr.is_some() {
            return Err(Error::InvalidArgument(
                "x-gamja-branch is not supported on this endpoint".into(),
            )
            .into());
        }
        ensure_security_fresh(&self.cfg.security_sync)?;
        let (account, namespace) = resolve_caller_scope(&self.authority, auth).await?;
        let (types_glob, function_name) = parse_stream_query(query)?;
        let scope = StreamScope {
            account,
            namespace,
            types_glob,
            function_name,
            last_event_id: last_event_id.map(ToOwned::to_owned),
        };
        let client = self.user_ops.pool.live_events_client()?;
        let source: Arc<dyn UserEventsSource> = Arc::new(AgentPoolEventsSource::new(client));
        let authz: Arc<dyn FunctionAuthzEvaluator> = Arc::new(AuthorityFunctionAuthz {
            authority: Arc::clone(&self.authority),
            security_sync: Arc::clone(&self.cfg.security_sync),
        });
        open_user_events_sse(
            auth.clone(),
            scope,
            source,
            authz,
            self.stopping.clone(),
            Arc::clone(&self.active_sse_subscribers),
            UserEventsStreamConfig {
                default_region: self.function_region.clone(),
                ..UserEventsStreamConfig::default()
            },
        )
        .await
    }
}

/// Core testable SSE stream builder enforcing upfront authz, `Last-Event-ID` resume, 1s heartbeat,
/// server-side account+namespace filtering, and fail-closed per-event `lambda:GetFunction`.
pub(crate) async fn open_user_events_sse(
    caller: UserHttpAuth,
    scope: StreamScope,
    source: Arc<dyn UserEventsSource>,
    authz: Arc<dyn FunctionAuthzEvaluator>,
    stopping: watch::Receiver<bool>,
    active_subscribers: Arc<AtomicUsize>,
    cfg: UserEventsStreamConfig,
) -> ApiResult<Response<BoxBody>> {
    let function_arn = scope.function_name.as_deref().map(|name| {
        Arn::function(&cfg.default_region, &scope.namespace, name, None).to_gamja_arn()
    });
    if let Some(arn) = &function_arn
        && !authz.authorize_get_function(&caller, arn, true).await?
    {
        return Err(UserApiError::Forbidden(
            "missing lambda:GetFunction permission for requested function",
        ));
    }

    let guard = SubscriberGuard::try_acquire(active_subscribers)?;
    let resume = scope.last_event_id.as_deref().and_then(decode_position);
    let invalid_position = scope.last_event_id.is_some() && resume.is_none();
    let req = scope.poll_request(resume.is_none());
    let cursors = resume.unwrap_or_default();
    let initial_replies = poll_source_blocking(Arc::clone(&source), req, cursors.clone()).await?;

    let (tx, rx) = mpsc::channel(SUBSCRIBER_CHANNEL_CAP);
    tokio::spawn(run_stream_forwarder(StreamForwarder {
        caller,
        scope,
        source,
        authz,
        tx,
        stopping,
        cursors,
        initial_replies,
        invalid_position,
        position_too_large: false,
        function_arn,
        cfg,
    }));

    let body = BoxBody::new(ReceiverFrameStream {
        rx,
        _guard: Some(guard),
    });
    Ok(sse_response(body))
}

impl StreamScope {
    fn poll_request(&self, tail_only: bool) -> LiveEventsPollRequest {
        LiveEventsPollRequest {
            account: self.account.clone(),
            namespace: self.namespace.clone(),
            types_glob: self.types_glob.clone(),
            function_name: self.function_name.clone(),
            after: None,
            limit: POLL_BATCH_LIMIT,
            tail_only,
        }
    }
}

fn encode_position(cursors: &mut ResumePosition, nodes: &BTreeMap<String, bool>) -> Option<String> {
    let mut json = [0; MAX_LAST_EVENT_ID_BYTES / 4 * 3];
    let capacity = json.len();
    loop {
        let mut remaining = json.as_mut_slice();
        if serde_json::to_writer(&mut remaining, &*cursors).is_ok() {
            let written = capacity - remaining.len();
            return Some(URL_SAFE_NO_PAD.encode(&json[..written]));
        }
        let unavailable = cursors
            .keys()
            .find(|node| nodes.get(*node) == Some(&false))?
            .clone();
        cursors.remove(&unavailable);
    }
}

fn decode_position(token: &str) -> Option<ResumePosition> {
    if token == RESYNC_POSITION || token.len() > MAX_LAST_EVENT_ID_BYTES {
        return None;
    }
    let position: ResumePosition =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(token).ok()?).ok()?;
    (!position.is_empty()).then_some(position)
}

async fn poll_source_blocking(
    source: Arc<dyn UserEventsSource>,
    req: LiveEventsPollRequest,
    cursors: ResumePosition,
) -> Result<RingReplies> {
    tokio::task::spawn_blocking(move || source.poll_all_nodes(&req, &cursors))
        .await
        .map_err(|_| Error::ResourceExhausted("live events fan-in task failed".into()))?
}

struct StreamForwarder {
    caller: UserHttpAuth,
    scope: StreamScope,
    source: Arc<dyn UserEventsSource>,
    authz: Arc<dyn FunctionAuthzEvaluator>,
    tx: mpsc::Sender<std::result::Result<Frame<Bytes>, Infallible>>,
    stopping: watch::Receiver<bool>,
    cursors: ResumePosition,
    initial_replies: RingReplies,
    invalid_position: bool,
    position_too_large: bool,
    function_arn: Option<String>,
    cfg: UserEventsStreamConfig,
}

async fn run_stream_forwarder(mut fwd: StreamForwarder) {
    if !send_or_stop(
        &fwd.tx,
        &mut fwd.stopping,
        Bytes::from_static(b": connected\n\n"),
    )
    .await
    {
        return;
    }
    let initial = std::mem::take(&mut fwd.initial_replies);
    if !deliver_batch(&mut fwd, initial).await {
        return;
    }

    let mut next_heartbeat = tokio::time::Instant::now() + fwd.cfg.heartbeat_interval;
    'stream: loop {
        if *fwd.stopping.borrow() {
            return;
        }
        let source = Arc::clone(&fwd.source);
        let req = fwd.scope.poll_request(false);
        let cursors = fwd.cursors.clone();
        let poll_interval = fwd.cfg.poll_interval;
        let poll = async move {
            tokio::time::sleep(poll_interval).await;
            poll_source_blocking(source, req, cursors).await
        };
        tokio::pin!(poll);
        let replies = loop {
            tokio::select! {
                biased;
                _ = fwd.stopping.changed() => return,
                () = fwd.tx.closed() => return,
                () = tokio::time::sleep_until(next_heartbeat) => {
                    if !send_or_stop(&fwd.tx, &mut fwd.stopping, Bytes::from_static(b": heartbeat\n\n")).await {
                        return;
                    }
                    next_heartbeat = tokio::time::Instant::now() + fwd.cfg.heartbeat_interval;
                }
                result = &mut poll => match result {
                    Ok(replies) => break replies,
                    // A busy sole agent has no partial reply. Keep the established
                    // cursors for the next regular tick, just as for an omitted node.
                    Err(Error::ResourceExhausted(_)) => continue 'stream,
                    Err(_) => return,
                },
            }
        };
        if !deliver_batch(&mut fwd, replies).await {
            return;
        }
    }
}

fn cursor(ring_id: String, seq: u64) -> LiveEventsCursor {
    LiveEventsCursor { ring_id, seq }
}

async fn deliver_batch(fwd: &mut StreamForwarder, replies: RingReplies) -> bool {
    let mut resume_gap = false;
    let mut nodes = BTreeMap::new();
    let mut ordered = Vec::new();
    let mut next = Vec::with_capacity(replies.len());
    for (node, reply) in replies {
        let Some(reply) = reply else {
            nodes.entry(node).or_insert(false);
            continue;
        };
        nodes.insert(node.clone(), true);
        resume_gap |= reply.resume_gap;
        fwd.cursors.insert(
            node.clone(),
            cursor(reply.ring_id.clone(), reply.start_after_seq),
        );
        next.push((node.clone(), cursor(reply.ring_id, reply.next_seq)));
        let mut sort_time = String::new();
        for item in reply.events {
            // A clock regression must not put a higher sequence before a lower one on the same ring.
            if item.event.time > sort_time {
                sort_time.clone_from(&item.event.time);
            }
            ordered.push((sort_time.clone(), node.clone(), item.seq, item.event));
        }
    }
    let before_prune = fwd.cursors.len();
    fwd.cursors.retain(|node, _| nodes.contains_key(node));
    if (std::mem::take(&mut fwd.invalid_position) || resume_gap || fwd.cursors.len() < before_prune)
        && !send_or_stop(&fwd.tx, &mut fwd.stopping, RESUME_UNAVAILABLE_FRAME).await
    {
        return false;
    }
    ordered.sort_unstable_by(|a, b| (&a.0, &a.1, a.2).cmp(&(&b.0, &b.1, b.2)));

    for (_, node, seq, event) in ordered {
        if let Some(cursor) = fwd.cursors.get_mut(&node) {
            cursor.seq = seq;
        }
        // Recheck scope at the Console boundary before IAM evaluation.
        if !event.matches_filter(
            &fwd.scope.account,
            &fwd.scope.namespace,
            fwd.scope.types_glob.as_deref(),
            fwd.scope.function_name.as_deref(),
        ) {
            continue;
        }
        let event_arn = event.data.canonical_function_arn(&fwd.cfg.default_region);
        if let Some(base) = &fwd.function_arn
            && event_arn != *base
            && !event_arn
                .strip_prefix(base)
                .is_some_and(|suffix| suffix.starts_with(':'))
        {
            continue;
        }
        match fwd
            .authz
            .authorize_get_function(&fwd.caller, &event_arn, false)
            .await
        {
            Ok(true) => {}
            Ok(false) => continue,
            Err(_) => return false,
        }
        let Ok(json_line) = serde_json::to_string(&event) else {
            return false;
        };
        let before_evict = fwd.cursors.len();
        let position = encode_position(&mut fwd.cursors, &nodes);
        if fwd.cursors.len() < before_evict
            && !send_or_stop(&fwd.tx, &mut fwd.stopping, RESUME_UNAVAILABLE_FRAME).await
        {
            return false;
        }
        let was_too_large = std::mem::replace(&mut fwd.position_too_large, position.is_none());
        if fwd.position_too_large && !was_too_large {
            let frame = Bytes::from(format!(
                "id: {RESYNC_POSITION}\nevent: resync\ndata: {{\"reason\":\"resume_position_too_large\"}}\n\n",
            ));
            if !send_or_stop(&fwd.tx, &mut fwd.stopping, frame).await {
                return false;
            }
        }
        let position = position.as_deref().unwrap_or(RESYNC_POSITION);
        let frame = Bytes::from(format!(
            "id: {position}\nevent: cloudevent\ndata: {json_line}\n\n",
        ));
        if !send_or_stop(&fwd.tx, &mut fwd.stopping, frame).await {
            return false;
        }
    }
    fwd.cursors.extend(next);
    true
}

async fn send_or_stop(
    tx: &mpsc::Sender<std::result::Result<Frame<Bytes>, Infallible>>,
    stopping: &mut watch::Receiver<bool>,
    data: Bytes,
) -> bool {
    if *stopping.borrow() {
        return false;
    }
    tokio::select! {
        biased;
        _ = stopping.changed() => false,
        res = tx.send(Ok(Frame::data(data))) => res.is_ok(),
    }
}

fn sse_response(body: BoxBody) -> Response<BoxBody> {
    let mut resp = Response::new(body);
    resp.headers_mut().insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("text/event-stream; charset=utf-8"),
    );
    resp.headers_mut().insert(
        http::header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    apply_security_headers(&mut resp);
    resp
}

#[cfg(test)]
mod tests;
