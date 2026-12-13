#![forbid(unsafe_code)]
//! Cookie-only user routes. Each operation selects one fixed gateway request.
use super::UserRouteCtx;
use crate::{
    router::{
        UserRouterState,
        codec::{parse_json, parse_optional_json, to_val},
    },
    user_ops::{ApiResult, UserApiError},
};
use auth::{
    sigv4::{SigV4Credentials, sha256_hex, sign_v4},
    sts::{IssueUserStsRequest, TemporaryCredentials, UserStsScope},
};
use contracts::headers::amz;
use function::{
    aws::{
        dlq_router::GAMJA_FUNCTION_TARGET_PREFIX,
        esm_router::EVENT_SOURCE_MAPPINGS_PREFIX,
        esm_types::{
            CreateEventSourceMappingRequest, EventSourceMappingConfiguration,
            ListEventSourceMappingsResponse, validate_esm_uuid,
        },
        router::FUNCTIONS_PREFIX,
        types::ListFunctionsResponse,
        wire::{X_AMZN_ERROR_TYPE, X_AMZN_REQUEST_ID},
    },
    dlq::{
        ListDeadLettersRequest, ListDeadLettersResponse, RedriveDeadLettersRequest,
        RedriveDeadLettersResponse,
    },
    history::{
        GetInvocationRequest, InvocationSummary, ListInvocationsRequest, ListInvocationsResponse,
    },
};
use model::{
    Error,
    encoding::uri_encode,
    time::{format_amz_date_utc, now_secs},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use transport::http_client::{HttpRequest, HttpResponse, Method, parse_http_url};

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Page {
    marker: Option<String>,
    max_items: Option<u32>,
}
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct TriggerFilter {
    marker: Option<String>,
    max_items: Option<u32>,
    function_name: Option<String>,
    event_source_arn: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TriggerId {
    uuid: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Bucket {
    bucket: String,
}

struct GatewayRequest {
    method: Method,
    path: String,
    query: String,
    target: Option<String>,
    body: Vec<u8>,
}

impl GatewayRequest {
    fn new(method: Method, path: impl Into<String>) -> Self {
        Self {
            method,
            path: path.into(),
            query: String::new(),
            target: None,
            body: Vec::new(),
        }
    }
    fn query_param(&mut self, key: &str, value: Option<String>) {
        if let Some(value) = value {
            if !self.query.is_empty() {
                self.query.push('&');
            }
            self.query.push_str(key);
            self.query.push('=');
            self.query.push_str(&uri_encode(value.as_bytes()));
        }
    }
    fn page(&mut self, page: Page) {
        self.query_param("Marker", page.marker);
        self.query_param("MaxItems", page.max_items.map(|n| n.to_string()));
    }
    fn target<T: DeserializeOwned>(name: &str, body: &[u8]) -> ApiResult<Self> {
        let mut req = Self::new(Method::POST, "/");
        req.target = Some(format!("{GAMJA_FUNCTION_TARGET_PREFIX}{name}"));
        req.validated_body::<T>(body)?;
        Ok(req)
    }
    fn validated_body<T: DeserializeOwned>(&mut self, body: &[u8]) -> ApiResult<()> {
        // Preserve omitted fields and explicit nulls in the gateway wire format.
        let _: T = parse_json(body)?;
        self.body = body.to_vec();
        Ok(())
    }
}

struct FunctionClient<'a> {
    endpoint: &'a str,
    region: &'a str,
    ctx: UserRouteCtx<'a>,
    router: &'a UserRouterState,
}

impl UserRouterState {
    pub(super) async fn dispatch_user_functions(
        &self,
        ctx: UserRouteCtx<'_>,
        sub: Option<&str>,
    ) -> ApiResult<Value> {
        if !ctx.method.is_post() {
            return Err(Error::NotFound.into());
        }
        let endpoint = self
            .user_ops
            .endpoints()
            .function
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| Error::InvalidArgument("Function gateway is not configured".into()))?;
        let client = FunctionClient {
            endpoint,
            region: &self.function_region,
            ctx,
            router: self,
        };
        client.execute(sub.ok_or(Error::NotFound)?).await
    }
}

impl FunctionClient<'_> {
    async fn execute(&self, route: &str) -> ApiResult<Value> {
        let body = self.ctx.body_bytes;
        match route {
            "list" => {
                let mut req = GatewayRequest::new(Method::GET, FUNCTIONS_PREFIX);
                req.page(parse_optional_json(body)?);
                self.json::<ListFunctionsResponse>(req).await
            }
            "invocations/list" => {
                self.json::<ListInvocationsResponse>(GatewayRequest::target::<
                    ListInvocationsRequest,
                >("ListInvocations", body)?)
                    .await
            }
            "invocations/get" => {
                self.json::<InvocationSummary>(GatewayRequest::target::<GetInvocationRequest>(
                    "GetInvocation",
                    body,
                )?)
                .await
            }
            "dead-letters/list" => {
                self.json::<ListDeadLettersResponse>(GatewayRequest::target::<
                    ListDeadLettersRequest,
                >("ListDeadLetters", body)?)
                    .await
            }
            "dead-letters/redrive" => {
                self.json::<RedriveDeadLettersResponse>(GatewayRequest::target::<
                    RedriveDeadLettersRequest,
                >(
                    "RedriveDeadLetters", body
                )?)
                .await
            }
            "triggers/list" => {
                let filter: TriggerFilter = parse_optional_json(body)?;
                let mut req = GatewayRequest::new(Method::GET, EVENT_SOURCE_MAPPINGS_PREFIX);
                req.page(Page {
                    marker: filter.marker,
                    max_items: filter.max_items,
                });
                req.query_param("FunctionName", filter.function_name);
                req.query_param("EventSourceArn", filter.event_source_arn);
                self.json::<ListEventSourceMappingsResponse>(req).await
            }
            "triggers/create" => {
                let mut req = GatewayRequest::new(Method::POST, EVENT_SOURCE_MAPPINGS_PREFIX);
                req.validated_body::<CreateEventSourceMappingRequest>(body)?;
                self.json::<EventSourceMappingConfiguration>(req).await
            }
            "triggers/enable" | "triggers/disable" | "triggers/delete" => {
                let TriggerId { uuid } = parse_json(body)?;
                validate_esm_uuid(&uuid)
                    .map_err(|_| Error::InvalidArgument("Invalid trigger UUID".into()))?;
                let path = format!("{EVENT_SOURCE_MAPPINGS_PREFIX}/{uuid}");
                let req = if route == "triggers/delete" {
                    GatewayRequest::new(Method::DELETE, path)
                } else {
                    let mut req = GatewayRequest::new(Method::PUT, path);
                    req.body = json!({"Enabled":route=="triggers/enable"})
                        .to_string()
                        .into_bytes();
                    req
                };
                self.json::<EventSourceMappingConfiguration>(req).await
            }
            "triggers/s3" => {
                let Bucket { bucket } = parse_json(body)?;
                contracts::validation::validate_bucket_name(&bucket)?;
                let mut req = GatewayRequest::new(Method::GET, format!("/{bucket}"));
                req.query = "notification=".into();
                let response = self.send(req, Service::S3).await?;
                to_val(
                    s3::notification::decode_function_notifications(&response.body)
                        .map_err(|_| gateway_failure())?,
                )
                .map_err(Into::into)
            }
            _ => Err(Error::NotFound.into()),
        }
    }

    async fn json<T: DeserializeOwned + Serialize>(&self, req: GatewayRequest) -> ApiResult<Value> {
        let response = self.send(req, Service::Lambda).await?;
        Ok(to_val(
            response.json::<T>().map_err(|_| gateway_failure())?,
        )?)
    }

    async fn send(&self, req: GatewayRequest, service: Service) -> ApiResult<HttpResponse> {
        let auth = self.ctx.auth;
        let s3 = matches!(service, Service::S3);
        let endpoint = if s3 {
            self.router
                .user_ops
                .endpoints()
                .s3
                .as_deref()
                .ok_or_else(|| Error::InvalidArgument("S3 gateway is not configured".into()))?
        } else {
            self.endpoint
        };
        let parsed = parse_http_url(endpoint).map_err(|_| gateway_failure())?;
        if !parsed.is_https || parsed.path_and_query != "/" {
            return Err(gateway_failure());
        }
        let http = &self.router.user_ops.function_http;
        let issued = if s3 {
            self.router
                .authority
                .issue_function_notifications_sts(&auth.cookie, &auth.csrf_token)
                .await?
        } else {
            self.router
                .authority
                .issue_user_sts(IssueUserStsRequest {
                    cookie: &auth.cookie,
                    csrf: &auth.csrf_token,
                    duration_seconds: 900,
                    scope: UserStsScope::FunctionConsole,
                    role_session_name: None,
                })
                .await?
        };
        let service = if s3 { "s3" } else { "lambda" };
        let request = req.sign(&parsed.authority, self.region, service, &issued.credentials)?;
        let response = http.send(request).await.map_err(|_| gateway_failure())?;
        // Never pass through reflected session material, even from an erroneous proxy.
        let credentials = &issued.credentials;
        for secret in [&credentials.access_key_id, &credentials.session_token] {
            if response
                .headers
                .values()
                .any(|v| v.to_str().is_ok_and(|v| v.contains(secret)))
                || std::str::from_utf8(&response.body).is_ok_and(|body| body.contains(secret))
            {
                return Err(gateway_failure());
            }
        }
        if !response.status.is_success() {
            return Err(gateway_error(&response));
        }
        Ok(response)
    }
}

enum Service {
    Lambda,
    S3,
}

impl GatewayRequest {
    fn sign(
        self,
        host: &str,
        region: &str,
        service: &str,
        credentials: &TemporaryCredentials,
    ) -> ApiResult<HttpRequest> {
        let date = format_amz_date_utc(now_secs());
        let hash = sha256_hex(&self.body);
        let mut headers = vec![
            ("host", host),
            (amz::DATE, date.as_str()),
            (amz::CONTENT_SHA256, hash.as_str()),
            (amz::SECURITY_TOKEN, credentials.session_token.as_str()),
        ];
        if let Some(target) = self.target.as_deref() {
            headers.push((amz::TARGET, target));
        }
        let authorization = sign_v4(
            SigV4Credentials {
                access_key: &credentials.access_key_id,
                secret_key: credentials.secret_access_key.expose_secret(),
                region,
                service,
            },
            self.method.as_str(),
            &self.path,
            &self.query,
            &headers,
            &date,
            &hash,
        );
        let mut url = format!("https://{host}{}", self.path);
        if !self.query.is_empty() {
            url.push('?');
            url.push_str(&self.query);
        }
        let mut request = HttpRequest::new(self.method, url).body(self.body);
        for (key, value) in headers {
            request = request.header(key, value).map_err(|_| gateway_failure())?;
        }
        request
            .header("content-type", "application/json")
            .and_then(|r| r.header("authorization", &authorization))
            .map_err(|_| gateway_failure())
    }
}

fn gateway_failure() -> UserApiError {
    UserApiError::Json {
        status: 502,
        body: json!({"code":"GatewayError","error":"Gateway request failed"}),
        request_id: None,
    }
}

fn gateway_error(response: &HttpResponse) -> UserApiError {
    let request_id = response
        .headers
        .get(X_AMZN_REQUEST_ID)
        .or_else(|| response.headers.get(amz::REQUEST_ID))
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let code = response
        .headers
        .get(X_AMZN_ERROR_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("GatewayError");
    let mut body = json!({"error":"Gateway rejected the request","code":code});
    if let Some(id) = &request_id {
        body["request_id"] = json!(id);
    }
    UserApiError::Json {
        status: response.status.as_u16(),
        body,
        request_id,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use auth::sigv4::{SigV4Request, SigV4Verifier};
    use contracts::iam_actions::lambda;
    use function::aws::{LambdaHttpRequest, LambdaHttpResponse, classify_request};

    #[test]
    fn signed_targets_classify_as_the_expected_lambda_actions() {
        let credentials = TemporaryCredentials {
            access_key_id: "ASIAABCDEFGHIJKLMNOP".into(),
            secret_access_key: contracts::SecretString::new("test-signing-secret"),
            session_token: "test-session-token".into(),
            expiration: u64::MAX,
            principal: "alice".into(),
        };
        let region = "us-east-1";
        let verifier = SigV4Verifier::new(region, &["lambda"], 300);
        let list = br#"{"function":"demo"}"#;
        for (req, expected) in [
            (
                GatewayRequest::target::<ListInvocationsRequest>("ListInvocations", list).unwrap(),
                lambda::LIST_INVOCATIONS,
            ),
            (
                GatewayRequest::target::<GetInvocationRequest>(
                    "GetInvocation",
                    br#"{"function":"demo","started_ms":123,"request_id":"demo-1"}"#,
                )
                .unwrap(),
                lambda::GET_INVOCATION,
            ),
            (
                GatewayRequest::target::<ListDeadLettersRequest>("ListDeadLetters", list).unwrap(),
                lambda::LIST_DEAD_LETTERS,
            ),
            (
                GatewayRequest::target::<RedriveDeadLettersRequest>("RedriveDeadLetters", list)
                    .unwrap(),
                lambda::REDRIVE_DEAD_LETTERS,
            ),
        ] {
            let signed = req
                .sign("edge.example.org", region, "lambda", &credentials)
                .unwrap();
            verifier
                .verify(
                    credentials.secret_access_key.expose_secret(),
                    SigV4Request {
                        method: signed.method.as_str(),
                        path: "/",
                        query: "",
                        headers: &signed.headers,
                        body: &signed.body,
                    },
                )
                .unwrap();
            assert_eq!(signed.headers[amz::SECURITY_TOKEN], "test-session-token");
            let wire = LambdaHttpRequest {
                request_id: "test".into(),
                method: signed.method,
                path: "/".into(),
                query: String::new(),
                headers: signed.headers,
                body: signed.body,
            };
            assert_eq!(
                classify_request(&wire, region, "root")
                    .unwrap()
                    .authorization()
                    .action,
                expected
            );
        }
    }

    #[test]
    fn denial_retains_status_code_and_gateway_request_id_without_echoing_body() {
        let denial = function::FunctionError::AccessDenied("untrusted detail".into());
        let wire = LambdaHttpResponse::error(&denial, "gw-request-1");
        let error = gateway_error(&HttpResponse {
            status: wire.status,
            headers: wire.headers,
            body: wire.body,
        });
        let UserApiError::Json {
            status,
            body,
            request_id,
        } = error
        else {
            panic!("expected JSON error")
        };
        assert_eq!(status, 403);
        assert_eq!(request_id.as_deref(), Some("gw-request-1"));
        assert_eq!(body["request_id"], "gw-request-1");
        assert_eq!(body["code"], denial.code());
        assert!(!body.to_string().contains("untrusted detail"));
    }
}
