#![forbid(unsafe_code)]
//! Cookie-only user routes. Each operation selects one fixed gateway request.
use super::UserRouteCtx;
use crate::{
    router::{
        UserRouterState,
        codec::{parse_json, parse_optional_json, to_val},
    },
    shared::auth_gate::{authorize_action, ensure_security_fresh},
    user_ops::{ApiResult, UserApiError},
};
use auth::{
    sigv4::{SigV4Credentials, sha256_hex, sign_v4},
    sts::{TemporaryCredentials, UserStsScope},
};
use contracts::{
    authz::{Arn, parse_arn},
    headers::amz,
    iam_actions::lambda,
};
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
        validation::parse_function_target,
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

#[derive(Serialize)]
struct NotificationTarget {
    catalog_arn: String,
    #[serde(flatten)]
    rule: s3::notification::FunctionNotificationRule,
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
            "dead-letters/permission" => {
                // Resolve the same tenant as the trace stream even without ListFunctions.
                ensure_security_fresh(&self.router.cfg.security_sync)?;
                let authority = &self.router.authority;
                let auth = self.ctx.auth;
                let namespace =
                    crate::shared::auth_gate::resolve_caller_namespace(authority, auth).await?;
                let filter: ListDeadLettersRequest = parse_json(body)?;
                let name = filter.function.as_deref().unwrap_or("*");
                let resource = Arn::function(self.region, &namespace, name, None).to_gamja_arn();
                let action = lambda::REDRIVE_DEAD_LETTERS;
                let allowed = authorize_action(authority, auth, action, &resource).await?;
                Ok(json!({"resource": resource, "action": action, "allowed": allowed}))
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
                let rules = s3::notification::decode_function_notifications(&response.body)
                    .map_err(|_| gateway_failure())?;
                let targets = rules
                    .into_iter()
                    .map(|rule| {
                        Ok(NotificationTarget {
                            catalog_arn: catalog_function_arn(&rule.function_arn)?,
                            rule,
                        })
                    })
                    .collect::<ApiResult<Vec<_>>>()?;
                Ok(to_val(targets)?)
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
        let scope = if s3 {
            UserStsScope::S3
        } else {
            UserStsScope::FunctionConsole
        };
        let lease = self
            .router
            .authority
            .lease_function_sts(&auth.cookie, &auth.csrf_token, scope)
            .await?;
        let result = async {
            let credentials = lease.credentials();
            let service = if s3 { "s3" } else { "lambda" };
            let request = req.sign(&parsed.authority, self.region, service, credentials)?;
            let response = http.send(request).await.map_err(|_| gateway_failure())?;
            // Never pass through reflected session material, even from an erroneous proxy.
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
        .await;
        lease.finish().await?;
        result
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

/// Match the unqualified ListFunctions identity while preserving the rule's full target.
fn catalog_function_arn(raw: &str) -> ApiResult<String> {
    let arn = parse_arn(raw).map_err(|_| gateway_failure())?;
    let target =
        parse_function_target(raw, &arn.region, &arn.namespace).map_err(|_| gateway_failure())?;
    Ok(Arn::function(&arn.region, &arn.namespace, &target.name, None).to_aws_arn())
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
mod tests;
