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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aws::{
        router::LambdaRoute,
        validation::{CodeSource, MAX_ASYNC_PAYLOAD_BYTES, MAX_ZIP_BYTES, decode_zip_file},
    };
    use crate::ports::S3CodeFetcher;
    use bytes::Bytes;
    use http::HeaderValue;
    use std::sync::Arc;

    fn request(method: Method, path: &str, body: impl Into<Bytes>) -> LambdaHttpRequest {
        LambdaHttpRequest {
            request_id: "test".into(),
            method,
            path: path.into(),
            query: String::new(),
            headers: HeaderMap::new(),
            body: body.into(),
        }
    }

    #[test]
    fn single_match_including_target_and_malformed_paths() {
        let policy = RuntimePolicyConfig::default();
        for (path, expected) in [
            (
                "/2015-03-31/functions/%66n/%69nvocations",
                RoutePlaneKind::Invoke,
            ),
            ("/", RoutePlaneKind::ControlRead),
            (
                "/2015-03-31/functions/%ff/invocations",
                RoutePlaneKind::Unknown,
            ),
        ] {
            let mut req = request(Method::POST, path, "{}");
            if path == "/" {
                req.headers.insert(
                    X_AMZ_TARGET,
                    HeaderValue::from_static("GamjaFunction_20260101.ListDeadLetters"),
                );
            }
            req.headers
                .insert(X_AMZ_INVOCATION_TYPE, HeaderValue::from_static("Event"));
            MATCHES.set(0);
            DECODE_PASSES.set(0);
            let matched = MatchedRequest::new(req);
            assert_eq!(matched.request().path, path);
            assert_eq!(matched.plane_kind(), expected);
            assert_eq!(
                matched.body_limit(&policy, None).unwrap(),
                MAX_ASYNC_PAYLOAD_BYTES
            );
            let result = matched.classify("us-east-1", "acme");
            match expected {
                RoutePlaneKind::Unknown => assert!(result.is_err()),
                RoutePlaneKind::Invoke => assert!(
                    matches!(result.unwrap().route(), LambdaRoute::Invoke { target, .. } if target.name == "fn")
                ),
                _ => assert!(matches!(
                    result.unwrap().route(),
                    LambdaRoute::ListDeadLetters(_)
                )),
            }
            assert_eq!(MATCHES.get(), 1, "{path}");
            assert_eq!(DECODE_PASSES.get(), usize::from(path != "/"), "{path}");
        }
    }

    #[test]
    fn both_declared_and_exact_lengths_respect_the_smallest_bound() {
        let policy = RuntimePolicyConfig {
            max_body_bytes: 4096,
            max_payload_bytes: 1024,
            ..Default::default()
        };
        for (method, path, limit) in [
            (Method::POST, FUNCTIONS_PREFIX, 4096),
            (Method::PUT, UPDATE, 4096),
            (Method::PUT, "/2015-03-31/functions/fn/configuration", 4096),
            (Method::POST, "/2015-03-31/functions/fn/invocations", 1024),
        ] {
            for (declared, exact) in [(limit, limit), (limit + 1, limit), (limit, limit + 1)] {
                let mut req = request(method.clone(), path, "");
                req.headers.insert(
                    http::header::CONTENT_LENGTH,
                    HeaderValue::from(declared as u64),
                );
                let result = MatchedRequest::new(req).body_limit(&policy, Some(exact as u64));
                if declared == limit && exact == limit {
                    assert_eq!(result.unwrap(), limit);
                } else {
                    assert!(matches!(result, Err(FunctionError::RequestTooLarge(_))));
                }
            }
        }
    }

    struct TestFetch {
        fail: bool,
    }

    #[async_trait::async_trait]
    impl S3CodeFetcher for TestFetch {
        async fn fetch_zip(&self, _: &str, _: &str, _: &str, _: usize) -> FunctionResult<Bytes> {
            if self.fail {
                Err(FunctionError::Service("failed fetch".into()))
            } else {
                Ok(Bytes::from_static(b"PK\x03\x04"))
            }
        }
    }

    const UPDATE: &str = "/2015-03-31/functions/fn/code";

    fn create(code: &str) -> String {
        format!(
            r#"{{"FunctionName":"fn","Role":"arn:aws:iam::acme:role/lambda-exec","Code":{code}}}"#
        )
    }

    #[tokio::test]
    async fn only_s3_routes_construct_one_fetcher_even_on_failure() {
        let s3 = r#"{"S3Bucket":"example-bucket","S3Key":"key"}"#;
        let inline = r#"{"ZipFile":"UEsDBA=="}"#;
        for (method, path, body, expected) in [
            (
                Method::POST,
                "/2015-03-31/functions/fn/invocations",
                "{}".to_owned(),
                0,
            ),
            (Method::POST, FUNCTIONS_PREFIX, create(inline), 0),
            (Method::PUT, UPDATE, inline.to_owned(), 0),
            (Method::POST, FUNCTIONS_PREFIX, create(s3), 1),
            (Method::PUT, UPDATE, s3.to_owned(), 1),
        ] {
            let matched = MatchedRequest::new(request(method, path, body));
            let classified = matched.classify("us-east-1", "acme").unwrap();
            for fail in [false, true] {
                let mut constructions = 0;
                let fetcher = classified.s3_fetcher(|| {
                    constructions += 1;
                    Some(Arc::new(TestFetch { fail }))
                });
                assert_eq!(fetcher.is_some(), expected == 1);
                if let Some(fetcher) = fetcher {
                    assert_eq!(
                        fetcher
                            .fetch_zip("acme", "example-bucket", "key", MAX_ZIP_BYTES)
                            .await
                            .is_err(),
                        fail
                    );
                }
                assert_eq!(constructions, expected);
            }
        }
    }

    fn inline(method: Method, path: &str, body: String) -> String {
        let original = body.as_ptr();
        let matched = MatchedRequest::new(request(method, path, body));
        let classified = matched.classify("us-east-1", "acme").unwrap();
        let (LambdaRoute::CreateFunction {
            code_source: CodeSource::ZipFile(encoded),
            ..
        }
        | LambdaRoute::UpdateFunctionCode {
            code_source: CodeSource::ZipFile(encoded),
            ..
        }) = classified.route
        else {
            panic!("expected inline code")
        };
        assert_eq!(encoded.as_ptr(), original);
        encoded
    }

    #[test]
    fn concurrent_inline_updates_keep_one_wire_allocation_each() {
        // Synchronize two live uploads before parsing. Track the actual backing
        // addresses and capacities through classification and in-place decode.
        let barrier = std::sync::Barrier::new(2);
        let uploads = std::thread::scope(|scope| {
            let handles = ["UEsDBP//", r"\u0055EsDBP\/\/"].map(|text| {
                let barrier = &barrier;
                scope.spawn(move || {
                    let body = format!(r#"{{"ZipFile":"{text}{}"}}"#, "A".repeat(256 * 1024));
                    let cap = body.capacity();
                    barrier.wait();
                    (cap, inline(Method::PUT, UPDATE, body))
                })
            });
            handles.map(|handle| handle.join().unwrap())
        });
        let wire_capacity: usize = uploads.iter().map(|(cap, _)| cap).sum();
        let live_capacity: usize = uploads.iter().map(|(_, encoded)| encoded.capacity()).sum();
        assert_eq!(live_capacity, wire_capacity);
        let bundles = uploads.map(|(_, encoded)| {
            let ptr = encoded.as_ptr();
            let bundle = decode_zip_file(encoded).unwrap();
            assert_eq!(ptr, bundle.as_ptr());
            bundle
        });
        assert_eq!(bundles[0], bundles[1]);
        assert_eq!(&bundles[0][..6], b"PK\x03\x04\xff\xff");

        for text in ["UEsDBP//", r"\u0055EsDBP\/\/"] {
            let body = format!(r#"{{"ZipFile":"{text}"}}"#);
            let encoded = inline(Method::POST, FUNCTIONS_PREFIX, create(&body));
            assert_eq!(
                decode_zip_file(encoded).unwrap().as_ref(),
                b"PK\x03\x04\xff\xff"
            );
        }
    }

    #[test]
    fn escaped_inline_at_zip_limit_and_one_byte_over() {
        use crate::aws::validation::MAX_ENCODED_ZIP_BYTES;
        for size in [MAX_ZIP_BYTES, MAX_ZIP_BYTES + 1] {
            let mut body = String::with_capacity(MAX_ENCODED_ZIP_BYTES + 64);
            body.push_str(r#"{"ZipFile":"\u0055EsD"#);
            // PK 03 04 followed by zeroes. The two sizes differ only by padding.
            body.push_str("BA");
            body.extend(std::iter::repeat_n('A', MAX_ENCODED_ZIP_BYTES - 7));
            body.push(if size == MAX_ZIP_BYTES { '=' } else { 'A' });
            body.push_str(r#""}"#);
            let result = decode_zip_file(inline(Method::PUT, UPDATE, body));
            if size == MAX_ZIP_BYTES {
                assert_eq!(result.unwrap().len(), size);
            } else {
                assert!(matches!(result, Err(FunctionError::RequestTooLarge(_))));
            }
        }
    }

    #[test]
    fn bare_and_unknown_routes_classify_as_unknown() {
        let empty = HeaderMap::new();
        for (method, path) in [
            (Method::POST, "/2019-09-25/functions"),
            (Method::PUT, "/2019-09-25/functions"),
            (Method::DELETE, "/2019-09-25/functions"),
            (Method::GET, "/2019-09-25/functions"),
            (Method::POST, "/2019-09-25/functions/my-fn"),
            (Method::POST, "/2017-03-31/tags"),
            (Method::PUT, "/2017-03-31/tags"),
            (Method::DELETE, "/2017-03-31/tags"),
            (Method::GET, "/2017-03-31/tags"),
            (
                Method::PUT,
                "/2017-03-31/tags/arn:aws:lambda:us-east-1:root:function:my-fn",
            ),
            (Method::POST, "/2015-03-31/functions/my-fn"),
            (Method::PUT, "/2015-03-31/functions"),
            (Method::DELETE, "/2015-03-31/functions/my-fn/invocations"),
            (Method::PUT, "/2015-03-31/event-source-mappings"),
            (Method::DELETE, "/2015-03-31/event-source-mappings"),
            (Method::POST, "/2015-03-31/event-source-mappings/uuid-1"),
        ] {
            assert_eq!(
                classify_route_plane(&method, path, &empty),
                RoutePlaneKind::Unknown,
                "{method} {path} must classify as Unknown"
            );
        }

        let mut bogus_target = HeaderMap::new();
        bogus_target.insert(
            X_AMZ_TARGET,
            HeaderValue::from_static("GamjaFunction_20260101.BogusOp"),
        );
        assert_eq!(
            classify_route_plane(&Method::POST, "/", &bogus_target),
            RoutePlaneKind::Unknown
        );

        let mut list_dlq = HeaderMap::new();
        list_dlq.insert(
            X_AMZ_TARGET,
            HeaderValue::from_static("GamjaFunction_20260101.ListDeadLetters"),
        );
        assert_eq!(
            classify_route_plane(&Method::POST, "/", &list_dlq),
            RoutePlaneKind::ControlRead
        );
        assert_eq!(
            classify_route_plane(&Method::GET, "/", &list_dlq),
            RoutePlaneKind::Unknown
        );

        let mut redrive_dlq = HeaderMap::new();
        redrive_dlq.insert(
            X_AMZ_TARGET,
            HeaderValue::from_static("GamjaFunction_20260101.RedriveDeadLetters"),
        );
        assert_eq!(
            classify_route_plane(&Method::POST, "/", &redrive_dlq),
            RoutePlaneKind::ControlWrite
        );
    }
}
