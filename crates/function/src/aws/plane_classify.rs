//! Single-source-of-truth Lambda HTTP method+segment route table shared by the router
//! ([`super::router::classify_request`]), body-limit selector, and plane/freshness classifier.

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

/// Canonical `(method, path, X-Amz-Target)` route match shared by `classify_request`,
/// `MatchedRequest::body_limit`, and `classify_route_plane`.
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

impl RouteMatch {
    /// Coarse plane/freshness family for this matched Lambda operation.
    pub(super) const fn plane_kind(&self) -> RoutePlaneKind {
        match self {
            Self::Invoke(..) => RoutePlaneKind::Invoke,
            Self::ListInvocations
            | Self::GetInvocation
            | Self::ListDeadLetters
            | Self::ListFunctions
            | Self::GetFunction(_)
            | Self::GetFunctionConfiguration(_)
            | Self::ListVersionsByFunction(_)
            | Self::ListAliases(_)
            | Self::GetAlias { .. }
            | Self::GetPolicy(_)
            | Self::GetFunctionEventInvokeConfig(_)
            | Self::ListFunctionEventInvokeConfigs(_)
            | Self::ListEventSourceMappings
            | Self::GetEventSourceMapping(_)
            | Self::ListTags(_) => RoutePlaneKind::ControlRead,
            Self::RedriveDeadLetters
            | Self::CreateFunction
            | Self::DeleteFunction(_)
            | Self::UpdateFunctionConfiguration(_)
            | Self::UpdateFunctionCode(_)
            | Self::PublishVersion(_)
            | Self::CreateAlias(_)
            | Self::UpdateAlias { .. }
            | Self::DeleteAlias { .. }
            | Self::AddPermission(_)
            | Self::RemovePermission { .. }
            | Self::PutFunctionEventInvokeConfig(_)
            | Self::UpdateFunctionEventInvokeConfig(_)
            | Self::DeleteFunctionEventInvokeConfig(_)
            | Self::CreateEventSourceMapping
            | Self::UpdateEventSourceMapping(_)
            | Self::DeleteEventSourceMapping(_)
            | Self::TagResource(_)
            | Self::UntagResource(_) => RoutePlaneKind::ControlWrite,
        }
    }
}

/// Normalize a Lambda REST path by stripping a single trailing slash.
fn normalize_path(path: &str) -> &str {
    path.strip_suffix('/').unwrap_or(path)
}

/// Split the path below `prefix` into decoded segments, or `None` outside `prefix`.
fn decode_segments(path: &str, prefix: &str) -> FunctionResult<Option<Vec<String>>> {
    let Some(rest) = path.strip_prefix(prefix) else {
        return Ok(None);
    };
    if rest.is_empty() {
        return Ok(Some(Vec::new()));
    }
    let Some(rest) = rest.strip_prefix('/') else {
        return Ok(None);
    };
    #[cfg(test)]
    DECODE_PASSES.set(DECODE_PASSES.get() + 1);
    let segments = rest
        .split('/')
        .map(|seg| percent_decode_utf8(seg).map_err(FunctionError::from))
        .collect::<FunctionResult<_>>()?;
    Ok(Some(segments))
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
    pub(super) matched: FunctionResult<RouteMatch>,
    pub(super) limit: BodyLimit,
}

impl MatchedRequest {
    pub fn new(request: LambdaHttpRequest) -> Self {
        let matched = match_route(&request.method, &request.path, &request.headers);
        let limit = match &matched {
            Ok(RouteMatch::CreateFunction | RouteMatch::UpdateFunctionCode(_)) => BodyLimit::Code,
            Ok(RouteMatch::Invoke(_, kind)) => {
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
        plane_kind(&self.matched)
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

fn plane_kind(matched: &FunctionResult<RouteMatch>) -> RoutePlaneKind {
    matched
        .as_ref()
        .map(RouteMatch::plane_kind)
        .unwrap_or(RoutePlaneKind::Unknown)
}

#[cfg(test)]
std::thread_local! {
    static MATCHES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static DECODE_PASSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Match a Lambda HTTP request against the canonical method+segment route table.
fn match_route(method: &Method, path: &str, headers: &HeaderMap) -> FunctionResult<RouteMatch> {
    #[cfg(test)]
    MATCHES.set(MATCHES.get() + 1);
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
            "ListInvocations" => Ok(RouteMatch::ListInvocations),
            "GetInvocation" => Ok(RouteMatch::GetInvocation),
            "ListDeadLetters" => Ok(RouteMatch::ListDeadLetters),
            "RedriveDeadLetters" => Ok(RouteMatch::RedriveDeadLetters),
            _ => Err(FunctionError::ResourceNotFound(format!(
                "Unknown GamjaFunction API operation '{op}'"
            ))),
        };
    }

    if let Some(segments) = decode_segments(path, FUNCTIONS_PREFIX)? {
        let segs: Vec<&str> = segments.iter().map(String::as_str).collect();
        return match (method.as_str(), segs.as_slice()) {
            ("POST", []) => Ok(RouteMatch::CreateFunction),
            ("GET", []) => Ok(RouteMatch::ListFunctions),
            ("GET", [name]) => Ok(RouteMatch::GetFunction((*name).to_owned())),
            ("DELETE", [name]) => Ok(RouteMatch::DeleteFunction((*name).to_owned())),
            ("GET", [name, "configuration"]) => {
                Ok(RouteMatch::GetFunctionConfiguration((*name).to_owned()))
            }
            ("PUT", [name, "configuration"]) => {
                Ok(RouteMatch::UpdateFunctionConfiguration((*name).to_owned()))
            }
            ("PUT", [name, "code"]) => Ok(RouteMatch::UpdateFunctionCode((*name).to_owned())),
            ("POST", [name, "versions"]) => Ok(RouteMatch::PublishVersion((*name).to_owned())),
            ("GET", [name, "versions"]) => {
                Ok(RouteMatch::ListVersionsByFunction((*name).to_owned()))
            }
            ("POST", [name, "invocations"]) => Ok(RouteMatch::Invoke(
                (*name).to_owned(),
                invocation_type(headers),
            )),
            ("POST", [name, "aliases"]) => Ok(RouteMatch::CreateAlias((*name).to_owned())),
            ("GET", [name, "aliases"]) => Ok(RouteMatch::ListAliases((*name).to_owned())),
            ("GET", [name, "aliases", alias]) => Ok(RouteMatch::GetAlias {
                name: (*name).to_owned(),
                alias: (*alias).to_owned(),
            }),
            ("PUT", [name, "aliases", alias]) => Ok(RouteMatch::UpdateAlias {
                name: (*name).to_owned(),
                alias: (*alias).to_owned(),
            }),
            ("DELETE", [name, "aliases", alias]) => Ok(RouteMatch::DeleteAlias {
                name: (*name).to_owned(),
                alias: (*alias).to_owned(),
            }),
            ("POST", [name, "policy"]) => Ok(RouteMatch::AddPermission((*name).to_owned())),
            ("GET", [name, "policy"]) => Ok(RouteMatch::GetPolicy((*name).to_owned())),
            ("DELETE", [name, "policy", statement_id]) => Ok(RouteMatch::RemovePermission {
                name: (*name).to_owned(),
                statement_id: (*statement_id).to_owned(),
            }),
            _ => Err(unknown_operation()),
        };
    }

    if let Some(segments) = decode_segments(path, EVENT_INVOKE_FUNCTIONS_PREFIX)? {
        let segs: Vec<&str> = segments.iter().map(String::as_str).collect();
        return match (method.as_str(), segs.as_slice()) {
            ("PUT", [name, "event-invoke-config"]) => {
                Ok(RouteMatch::PutFunctionEventInvokeConfig((*name).to_owned()))
            }
            ("GET", [name, "event-invoke-config"]) => {
                Ok(RouteMatch::GetFunctionEventInvokeConfig((*name).to_owned()))
            }
            ("POST", [name, "event-invoke-config"]) => Ok(
                RouteMatch::UpdateFunctionEventInvokeConfig((*name).to_owned()),
            ),
            ("DELETE", [name, "event-invoke-config"]) => Ok(
                RouteMatch::DeleteFunctionEventInvokeConfig((*name).to_owned()),
            ),
            ("GET", [name, "event-invoke-config", "list"]) => Ok(
                RouteMatch::ListFunctionEventInvokeConfigs((*name).to_owned()),
            ),
            _ => Err(unknown_operation()),
        };
    }

    if let Some(segments) = decode_segments(path, EVENT_SOURCE_MAPPINGS_PREFIX)? {
        let segs: Vec<&str> = segments.iter().map(String::as_str).collect();
        return match (method.as_str(), segs.as_slice()) {
            ("POST", []) => Ok(RouteMatch::CreateEventSourceMapping),
            ("GET", []) => Ok(RouteMatch::ListEventSourceMappings),
            ("GET", [uuid]) => Ok(RouteMatch::GetEventSourceMapping((*uuid).to_owned())),
            ("PUT", [uuid]) => Ok(RouteMatch::UpdateEventSourceMapping((*uuid).to_owned())),
            ("DELETE", [uuid]) => Ok(RouteMatch::DeleteEventSourceMapping((*uuid).to_owned())),
            _ => Err(unknown_operation()),
        };
    }

    if let Some(segments) = decode_segments(path, TAGS_PREFIX)? {
        let segs: Vec<&str> = segments.iter().map(String::as_str).collect();
        return match (method.as_str(), segs.as_slice()) {
            ("POST", [arn]) => Ok(RouteMatch::TagResource((*arn).to_owned())),
            ("DELETE", [arn]) => Ok(RouteMatch::UntagResource((*arn).to_owned())),
            ("GET", [arn]) => Ok(RouteMatch::ListTags((*arn).to_owned())),
            _ => Err(unknown_operation()),
        };
    }

    Err(unknown_operation())
}

/// Classify a Lambda HTTP request into its plane/freshness family using the router's canonical
/// method+segment route table.
#[must_use]
pub fn classify_route_plane(method: &Method, path: &str, headers: &HeaderMap) -> RoutePlaneKind {
    plane_kind(&match_route(method, path, headers))
}
