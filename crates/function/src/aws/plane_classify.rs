//! Single-source-of-truth Lambda HTTP method+segment route table shared by the router
//! ([`MatchedRequest::classify`]), body-limit selector, and plane/freshness classifier.

use super::{
    dlq_router::{GAMJA_FUNCTION_TARGET_PREFIX, X_AMZ_TARGET},
    error::{FunctionError, FunctionResult},
    esm_router::EVENT_SOURCE_MAPPINGS_PREFIX,
    router::{EVENT_INVOKE_FUNCTIONS_PREFIX, FUNCTIONS_PREFIX, TAGS_PREFIX, unknown_operation},
    types::InvocationType,
    wire::{LambdaHttpRequest, X_AMZ_INVOCATION_TYPE, header_str},
};
use crate::ports::RuntimePolicyConfig;
use http::{HeaderMap, Method};
use model::encoding::percent_decode_utf8;

/// Coarse route plane/freshness family derived directly from the router's canonical route table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoutePlaneKind {
    Invoke,
    ControlRead,
    ControlWrite,
    Unknown,
}

/// Canonical `(method, path, X-Amz-Target)` route match shared by `MatchedRequest::classify` and
/// `MatchedRequest::body_limit`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum RouteMatch {
    ListInvocations,
    GetInvocation,
    ListDeadLetters,
    RedriveDeadLetters,
    CreateFunction,
    ListFunctions,
    GetFunction(String),
    DeleteFunction(String),
    GetFunctionConfiguration(String),
    UpdateFunctionConfiguration(String),
    UpdateFunctionCode(String),
    PublishVersion(String),
    ListVersionsByFunction(String),
    Invoke(String, FunctionResult<InvocationType>),
    CreateAlias(String),
    ListAliases(String),
    GetAlias { name: String, alias: String },
    UpdateAlias { name: String, alias: String },
    DeleteAlias { name: String, alias: String },
    AddPermission(String),
    GetPolicy(String),
    RemovePermission { name: String, statement_id: String },
    PutFunctionEventInvokeConfig(String),
    GetFunctionEventInvokeConfig(String),
    UpdateFunctionEventInvokeConfig(String),
    DeleteFunctionEventInvokeConfig(String),
    ListFunctionEventInvokeConfigs(String),
    CreateEventSourceMapping,
    ListEventSourceMappings,
    GetEventSourceMapping(String),
    UpdateEventSourceMapping(String),
    DeleteEventSourceMapping(String),
    TagResource(String),
    UntagResource(String),
    ListTags(String),
}

/// Normalize a Lambda REST path by stripping a single trailing slash.
fn normalize_path(path: &str) -> &str {
    path.strip_suffix('/').unwrap_or(path)
}

fn invocation_type(headers: &HeaderMap) -> FunctionResult<InvocationType> {
    match header_str(headers, &X_AMZ_INVOCATION_TYPE)? {
        None => Ok(InvocationType::default()),
        Some(raw) => InvocationType::parse(raw).ok_or_else(|| {
            FunctionError::invalid(
                "Value at 'invocationType' failed to satisfy constraint: Member must satisfy enum value set: [Event, RequestResponse, DryRun]",
            )
        }),
    }
}

/// Route-specific bound. The gateway uses this before reading any frames.
/// Buffered callers of execute must also respect the executing service's policy.
#[derive(Clone, Copy)]
pub(super) enum BodyLimit {
    Code,
    Invoke(InvocationType),
    Management,
}

impl BodyLimit {
    pub(super) fn check(
        self,
        policy: &RuntimePolicyConfig,
        sizes: impl IntoIterator<Item = u64>,
    ) -> FunctionResult<usize> {
        const MANAGEMENT_LIMIT: usize = 256 * 1024;
        let cap = match self {
            Self::Code => policy.max_body_bytes,
            Self::Invoke(kind) => kind.payload_limit(policy.max_payload_bytes),
            Self::Management => MANAGEMENT_LIMIT,
        };
        let limit = cap.min(policy.max_body_bytes);
        if sizes.into_iter().any(|size| size > limit as u64) {
            return Err(body_too_large(limit));
        }
        Ok(limit)
    }
}

pub fn body_too_large(limit: usize) -> FunctionError {
    FunctionError::RequestTooLarge(format!("Request exceeds {limit} bytes"))
}

/// Keep the signed request and its one route resolution together. Defer routing
/// errors until after verification, including for malformed percent encoding.
pub struct MatchedRequest {
    pub(super) request: LambdaHttpRequest,
    pub(super) matched: FunctionResult<(RoutePlaneKind, RouteMatch)>,
    pub(super) limit: BodyLimit,
}

impl MatchedRequest {
    pub fn new(request: LambdaHttpRequest) -> Self {
        let matched = match_route(&request.method, &request.path, &request.headers);
        let limit = match &matched {
            Ok((_, RouteMatch::CreateFunction | RouteMatch::UpdateFunctionCode(_))) => {
                BodyLimit::Code
            }
            Ok((_, RouteMatch::Invoke(_, kind))) => {
                BodyLimit::Invoke(kind.as_ref().copied().unwrap_or_default())
            }
            _ => BodyLimit::Management,
        };
        Self {
            request,
            matched,
            limit,
        }
    }

    pub fn plane_kind(&self) -> RoutePlaneKind {
        self.matched
            .as_ref()
            .map_or(RoutePlaneKind::Unknown, |(plane, _)| *plane)
    }

    /// Check both HTTP declarations before polling the body (and sending Continue).
    /// The returned limit also bounds unknown-length streams.
    pub fn body_limit(
        &self,
        policy: &RuntimePolicyConfig,
        exact: Option<u64>,
    ) -> FunctionResult<usize> {
        let declared = self
            .request
            .headers
            .get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok());
        self.limit.check(policy, declared.into_iter().chain(exact))
    }

    pub fn request(&self) -> &LambdaHttpRequest {
        &self.request
    }

    pub fn with_body(mut self, body: bytes::Bytes) -> Self {
        self.request.body = body;
        self
    }
}

/// Match a Lambda HTTP request against the canonical method+segment route table.
fn match_route(
    method: &Method,
    path: &str,
    headers: &HeaderMap,
) -> FunctionResult<(RoutePlaneKind, RouteMatch)> {
    use RouteMatch::*;
    use RoutePlaneKind::{ControlRead, ControlWrite};

    let path = normalize_path(path);
    if let Some(target) = header_str(headers, &X_AMZ_TARGET)?
        && let Some(op) = target.strip_prefix(GAMJA_FUNCTION_TARGET_PREFIX)
    {
        if *method != Method::POST {
            return Err(FunctionError::ResourceNotFound(
                "GamjaFunction target operations require HTTP POST".into(),
            ));
        }
        if !path.is_empty() {
            return Err(FunctionError::ResourceNotFound(
                "GamjaFunction target operations require root path '/'".into(),
            ));
        }
        return match op {
            "ListInvocations" => Ok((ControlRead, ListInvocations)),
            "GetInvocation" => Ok((ControlRead, GetInvocation)),
            "ListDeadLetters" => Ok((ControlRead, ListDeadLetters)),
            "RedriveDeadLetters" => Ok((ControlWrite, RedriveDeadLetters)),
            _ => Err(FunctionError::ResourceNotFound(format!(
                "Unknown GamjaFunction API operation '{op}'"
            ))),
        };
    }

    let (prefix, suffix) = [
        FUNCTIONS_PREFIX,
        EVENT_INVOKE_FUNCTIONS_PREFIX,
        EVENT_SOURCE_MAPPINGS_PREFIX,
        TAGS_PREFIX,
    ]
    .into_iter()
    .find_map(|prefix| {
        let suffix = path.strip_prefix(prefix)?;
        (suffix.is_empty() || suffix.starts_with('/')).then_some((prefix, suffix))
    })
    .ok_or_else(unknown_operation)?;

    let mut segments = suffix
        .split('/')
        .skip(1)
        .map(percent_decode_utf8)
        .peekable();
    let name = segments.next().transpose()?;
    let resource = segments.next().transpose()?;
    let child = segments.next().transpose()?;
    if segments.peek().is_some() {
        // Malformed escapes take precedence even on overlong paths.
        for segment in segments {
            segment?;
        }
        return Err(unknown_operation());
    }

    let method = method.as_str();
    let route = match (prefix, name, resource.as_deref(), child) {
        (FUNCTIONS_PREFIX, None, None, None) => match method {
            "POST" => (ControlWrite, CreateFunction),
            "GET" => (ControlRead, ListFunctions),
            _ => return Err(unknown_operation()),
        },
        (FUNCTIONS_PREFIX, Some(name), resource, child) => match (method, resource, child) {
            ("GET", None, None) => (ControlRead, GetFunction(name)),
            ("DELETE", None, None) => (ControlWrite, DeleteFunction(name)),
            ("GET", Some("configuration"), None) => (ControlRead, GetFunctionConfiguration(name)),
            ("PUT", Some("configuration"), None) => {
                (ControlWrite, UpdateFunctionConfiguration(name))
            }
            ("PUT", Some("code"), None) => (ControlWrite, UpdateFunctionCode(name)),
            ("POST", Some("versions"), None) => (ControlWrite, PublishVersion(name)),
            ("GET", Some("versions"), None) => (ControlRead, ListVersionsByFunction(name)),
            ("POST", Some("invocations"), None) => (
                RoutePlaneKind::Invoke,
                Invoke(name, invocation_type(headers)),
            ),
            ("POST", Some("aliases"), None) => (ControlWrite, CreateAlias(name)),
            ("GET", Some("aliases"), None) => (ControlRead, ListAliases(name)),
            ("GET", Some("aliases"), Some(alias)) => (ControlRead, GetAlias { name, alias }),
            ("PUT", Some("aliases"), Some(alias)) => (ControlWrite, UpdateAlias { name, alias }),
            ("DELETE", Some("aliases"), Some(alias)) => (ControlWrite, DeleteAlias { name, alias }),
            ("POST", Some("policy"), None) => (ControlWrite, AddPermission(name)),
            ("GET", Some("policy"), None) => (ControlRead, GetPolicy(name)),
            ("DELETE", Some("policy"), Some(statement_id)) => {
                (ControlWrite, RemovePermission { name, statement_id })
            }
            _ => return Err(unknown_operation()),
        },
        (EVENT_INVOKE_FUNCTIONS_PREFIX, Some(name), Some("event-invoke-config"), child) => {
            match (method, child.as_deref()) {
                ("PUT", None) => (ControlWrite, PutFunctionEventInvokeConfig(name)),
                ("GET", None) => (ControlRead, GetFunctionEventInvokeConfig(name)),
                ("POST", None) => (ControlWrite, UpdateFunctionEventInvokeConfig(name)),
                ("DELETE", None) => (ControlWrite, DeleteFunctionEventInvokeConfig(name)),
                ("GET", Some("list")) => (ControlRead, ListFunctionEventInvokeConfigs(name)),
                _ => return Err(unknown_operation()),
            }
        }
        (EVENT_SOURCE_MAPPINGS_PREFIX, uuid, None, None) => match (method, uuid) {
            ("POST", None) => (ControlWrite, CreateEventSourceMapping),
            ("GET", None) => (ControlRead, ListEventSourceMappings),
            ("GET", Some(uuid)) => (ControlRead, GetEventSourceMapping(uuid)),
            ("PUT", Some(uuid)) => (ControlWrite, UpdateEventSourceMapping(uuid)),
            ("DELETE", Some(uuid)) => (ControlWrite, DeleteEventSourceMapping(uuid)),
            _ => return Err(unknown_operation()),
        },
        (TAGS_PREFIX, Some(arn), None, None) => match method {
            "POST" => (ControlWrite, TagResource(arn)),
            "DELETE" => (ControlWrite, UntagResource(arn)),
            "GET" => (ControlRead, ListTags(arn)),
            _ => return Err(unknown_operation()),
        },
        _ => return Err(unknown_operation()),
    };
    Ok(route)
}
