#![forbid(unsafe_code)]
//! Cookie-only user routes. Each operation selects one fixed gateway request.
use super::UserRouteCtx;
use crate::{
    router::{
        UserRouterState,
        codec::{parse_json, parse_optional_json, to_val},
    },
    shared::auth_gate::{authorize_action, ensure_security_fresh, resolve_caller_namespace},
    user_ops::{ApiResult, UserApiError},
};
use auth::{
    sigv4::{SigV4Credentials, sha256_hex, sign_v4},
    sts::UserStsScope,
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
            EventSourceMappingConfiguration, ListEventSourceMappingsResponse, validate_esm_uuid,
        },
        router::FUNCTIONS_PREFIX,
        types::ListFunctionsResponse,
        validation::parse_function_target,
        wire::{X_AMZN_ERROR_TYPE, X_AMZN_REQUEST_ID},
    },
    dlq::ListDeadLettersRequest,
};
use model::{
    Error,
    encoding::uri_encode,
    time::{format_amz_date_utc, now_secs},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::fmt;
use transport::http_client::{HttpRequest, HttpResponse, Method, parse_http_url};

type Decoder = fn(&[u8]) -> ApiResult<Value>;

#[derive(Clone, Copy)]
pub(in crate::router) struct FunctionRpc {
    path: &'static str,
    target: Option<&'static str>,
    validate: fn(&[u8]) -> model::Result<()>,
    decode: Decoder,
}
impl fmt::Debug for FunctionRpc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.target.unwrap_or(self.path))
    }
}
impl PartialEq for FunctionRpc {
    fn eq(&self, other: &Self) -> bool {
        (self.path, self.target) == (other.path, other.target)
    }
}
impl Eq for FunctionRpc {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::router) enum FunctionOp {
    List,
    Post(FunctionRpc),
    TriggersList,
    TriggerUpdate(Option<bool>),
    DeadLetterPermission,
    TriggersS3,
}

impl FunctionOp {
    pub(in crate::router) const fn rpc<
        Req: DeserializeOwned,
        Resp: DeserializeOwned + Serialize,
    >(
        path: &'static str,
        target: Option<&'static str>,
    ) -> Self {
        Self::Post(FunctionRpc {
            path,
            target,
            validate: |body| parse_json::<Req>(body).map(|_| ()),
            decode: decode_json::<Resp>,
        })
    }
}

fn decode_json<T: DeserializeOwned + Serialize>(body: &[u8]) -> ApiResult<Value> {
    Ok(to_val(
        serde_json::from_slice::<T>(body).map_err(|_| gateway_failure())?,
    )?)
}

fn decode_s3_triggers(body: &[u8]) -> ApiResult<Value> {
    let rules =
        s3::notification::decode_function_notifications(body).map_err(|_| gateway_failure())?;
    let targets = rules
        .into_iter()
        .map(|rule| {
            let arn = parse_arn(&rule.function_arn).map_err(|_| gateway_failure())?;
            let target = parse_function_target(&rule.function_arn, &arn.region, &arn.namespace)
                .map_err(|_| gateway_failure())?;
            Ok(NotificationTarget {
                catalog_arn: Arn::function(&arn.region, &arn.namespace, &target.name, None)
                    .to_aws_arn(),
                rule,
            })
        })
        .collect::<ApiResult<Vec<_>>>()?;
    Ok(to_val(targets)?)
}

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

fn push_query(query: &mut String, key: &str, value: Option<String>) {
    if let Some(value) = value {
        if !query.is_empty() {
            query.push('&');
        }
        query.push_str(key);
        query.push('=');
        query.push_str(&uri_encode(value.as_bytes()));
    }
}

impl UserRouterState {
    pub(super) async fn dispatch_user_functions(
        &self,
        ctx: UserRouteCtx<'_>,
        op: FunctionOp,
    ) -> ApiResult<Value> {
        let auth = ctx.auth;
        let body = ctx.body_bytes;
        let endpoints = self.user_ops.endpoints();
        let function_endpoint = endpoints
            .function
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| Error::InvalidArgument("Function gateway is not configured".into()))?;
        let (mut query, mut target, mut req_body, mut scope) = (
            String::new(),
            None,
            Vec::new(),
            UserStsScope::FunctionConsole,
        );
        let (method, path, decode): (Method, String, Decoder) = match op {
            FunctionOp::DeadLetterPermission => {
                // Resolve the same tenant as the trace stream even without ListFunctions.
                ensure_security_fresh(&self.cfg.security_sync)?;
                let namespace = resolve_caller_namespace(&self.authority, auth).await?;
                let filter: ListDeadLettersRequest = parse_json(body)?;
                let name = filter.function.as_deref().unwrap_or("*");
                let resource =
                    Arn::function(&self.function_region, &namespace, name, None).to_gamja_arn();
                let action = lambda::REDRIVE_DEAD_LETTERS;
                let allowed = authorize_action(&self.authority, auth, action, &resource).await?;
                return Ok(json!({"resource": resource, "action": action, "allowed": allowed}));
            }
            FunctionOp::List => {
                let p: Page = parse_optional_json(body)?;
                push_query(&mut query, "Marker", p.marker);
                push_query(&mut query, "MaxItems", p.max_items.map(|n| n.to_string()));
                (
                    Method::GET,
                    FUNCTIONS_PREFIX.into(),
                    decode_json::<ListFunctionsResponse>,
                )
            }
            FunctionOp::Post(rpc) => {
                // Preserve omitted fields and explicit nulls in the gateway wire format.
                (rpc.validate)(body)?;
                target = rpc.target;
                req_body = body.to_vec();
                (Method::POST, rpc.path.into(), rpc.decode)
            }
            FunctionOp::TriggersList => {
                let f: TriggerFilter = parse_optional_json(body)?;
                push_query(&mut query, "Marker", f.marker);
                push_query(&mut query, "MaxItems", f.max_items.map(|n| n.to_string()));
                push_query(&mut query, "FunctionName", f.function_name);
                push_query(&mut query, "EventSourceArn", f.event_source_arn);
                (
                    Method::GET,
                    EVENT_SOURCE_MAPPINGS_PREFIX.into(),
                    decode_json::<ListEventSourceMappingsResponse>,
                )
            }
            FunctionOp::TriggerUpdate(enabled) => {
                let TriggerId { uuid } = parse_json(body)?;
                validate_esm_uuid(&uuid)
                    .map_err(|_| Error::InvalidArgument("Invalid trigger UUID".into()))?;
                let (method, payload): (_, &[u8]) = match enabled {
                    None => (Method::DELETE, b""),
                    Some(true) => (Method::PUT, br#"{"Enabled":true}"#),
                    Some(false) => (Method::PUT, br#"{"Enabled":false}"#),
                };
                req_body = payload.to_vec();
                (
                    method,
                    format!("{EVENT_SOURCE_MAPPINGS_PREFIX}/{uuid}"),
                    decode_json::<EventSourceMappingConfiguration>,
                )
            }
            FunctionOp::TriggersS3 => {
                let Bucket { bucket } = parse_json(body)?;
                contracts::validation::validate_bucket_name(&bucket)?;
                query.push_str("notification=");
                scope = UserStsScope::S3;
                (Method::GET, format!("/{bucket}"), decode_s3_triggers)
            }
        };
        let (endpoint, service) = match scope {
            UserStsScope::S3 => (
                endpoints
                    .s3
                    .as_deref()
                    .ok_or_else(|| Error::InvalidArgument("S3 gateway is not configured".into()))?,
                "s3",
            ),
            _ => (function_endpoint, "lambda"),
        };
        let parsed = parse_http_url(endpoint).map_err(|_| gateway_failure())?;
        if !parsed.is_https || parsed.path_and_query != "/" {
            return Err(gateway_failure());
        }
        let lease = self
            .authority
            .lease_function_sts(&auth.cookie, &auth.csrf_token, scope)
            .await?;
        let result = async {
            let creds = lease.credentials();
            let date = format_amz_date_utc(now_secs());
            let hash = sha256_hex(&req_body);
            let target_hdr = target.map(|name| format!("{GAMJA_FUNCTION_TARGET_PREFIX}{name}"));
            let mut headers = vec![
                ("host", parsed.authority.as_str()),
                (amz::DATE, date.as_str()),
                (amz::CONTENT_SHA256, hash.as_str()),
                (amz::SECURITY_TOKEN, creds.session_token.as_str()),
            ];
            if let Some(target) = target_hdr.as_deref() {
                headers.push((amz::TARGET, target));
            }
            let authorization = sign_v4(
                SigV4Credentials {
                    access_key: &creds.access_key_id,
                    secret_key: creds.secret_access_key.expose_secret(),
                    region: &self.function_region,
                    service,
                },
                method.as_str(),
                &path,
                &query,
                &headers,
                &date,
                &hash,
            );
            let mut url = format!("https://{}{path}", parsed.authority);
            if !query.is_empty() {
                url.push('?');
                url.push_str(&query);
            }
            let mut http_req = HttpRequest::new(method, url).body(req_body);
            for (key, value) in headers {
                http_req = http_req.header(key, value).map_err(|_| gateway_failure())?;
            }
            let http_req = http_req
                .header("content-type", "application/json")
                .and_then(|r| r.header("authorization", &authorization))
                .map_err(|_| gateway_failure())?;
            let response = self
                .user_ops
                .function_http
                .send(http_req)
                .await
                .map_err(|_| gateway_failure())?;
            // Never pass through reflected session material, even from an erroneous proxy.
            for secret in [&creds.access_key_id, &creds.session_token] {
                if response
                    .headers
                    .values()
                    .any(|v| v.to_str().is_ok_and(|v| v.contains(secret)))
                    || std::str::from_utf8(&response.body).is_ok_and(|b| b.contains(secret))
                {
                    return Err(gateway_failure());
                }
            }
            if !response.status.is_success() {
                return Err(gateway_error(&response));
            }
            decode(&response.body)
        }
        .await;
        lease.finish().await?;
        result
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
