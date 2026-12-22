#![forbid(unsafe_code)]
//! Cookie-only user routes. Each operation selects one fixed gateway request.
use super::UserRouteCtx;
use crate::{
    router::{
        UserRouterState,
        codec::{parse_json, parse_optional_json, to_val},
    },
    shared::auth_gate::{authorize_action, ensure_security_fresh, resolve_caller_namespace},
    user_ops::{ApiResult, UserApiError, UserEndpointsResponse},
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
    let targets: ApiResult<Vec<_>> = rules
        .into_iter()
        .map(|rule| {
            let arn = parse_arn(&rule.function_arn).map_err(|_| gateway_failure())?;
            let t = parse_function_target(&rule.function_arn, &arn.region, &arn.namespace)
                .map_err(|_| gateway_failure())?;
            let catalog_arn =
                Arn::function(&arn.region, &arn.namespace, &t.name, None).to_aws_arn();
            Ok(NotificationTarget { catalog_arn, rule })
        })
        .collect();
    Ok(to_val(targets?)?)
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

fn push_query(q: &mut String, key: &str, value: Option<String>) {
    if let Some(value) = value {
        q.push_str(if q.is_empty() { "" } else { "&" });
        q.push_str(key);
        q.push('=');
        q.push_str(&uri_encode(value.as_bytes()));
    }
}

struct GatewayRequest {
    method: Method,
    path: String,
    query: String,
    target: Option<&'static str>,
    body: Vec<u8>,
    scope: UserStsScope,
    decode: Decoder,
}

fn build_gateway_request(op: FunctionOp, raw: &[u8]) -> ApiResult<Option<GatewayRequest>> {
    let mut query = String::new();
    let (mut target, mut body, mut scope) = (None, Vec::new(), UserStsScope::FunctionConsole);
    let (method, path, decode): (Method, String, Decoder) = match op {
        FunctionOp::DeadLetterPermission => return Ok(None),
        FunctionOp::List => {
            let p: Page = parse_optional_json(raw)?;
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
            (rpc.validate)(raw)?;
            target = rpc.target;
            body = raw.to_vec();
            (Method::POST, rpc.path.into(), rpc.decode)
        }
        FunctionOp::TriggersList => {
            let f: TriggerFilter = parse_optional_json(raw)?;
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
            let TriggerId { uuid } = parse_json(raw)?;
            validate_esm_uuid(&uuid)
                .map_err(|_| Error::InvalidArgument("Invalid trigger UUID".into()))?;
            let (method, payload): (_, &[u8]) = match enabled {
                None => (Method::DELETE, b""),
                Some(true) => (Method::PUT, br#"{"Enabled":true}"#),
                Some(false) => (Method::PUT, br#"{"Enabled":false}"#),
            };
            body = payload.to_vec();
            (
                method,
                format!("{EVENT_SOURCE_MAPPINGS_PREFIX}/{uuid}"),
                decode_json::<EventSourceMappingConfiguration>,
            )
        }
        FunctionOp::TriggersS3 => {
            let Bucket { bucket } = parse_json(raw)?;
            contracts::validation::validate_bucket_name(&bucket)?;
            query.push_str("notification=");
            scope = UserStsScope::S3;
            (Method::GET, format!("/{bucket}"), decode_s3_triggers)
        }
    };
    Ok(Some(GatewayRequest {
        method,
        path,
        query,
        target,
        body,
        scope,
        decode,
    }))
}

impl UserRouterState {
    pub(super) async fn dispatch_user_functions(
        &self,
        ctx: UserRouteCtx<'_>,
        op: FunctionOp,
    ) -> ApiResult<Value> {
        let Some(req) = build_gateway_request(op, ctx.body_bytes)? else {
            resolve_endpoint(self.user_ops.endpoints(), UserStsScope::FunctionConsole)?;
            // Resolve the same tenant as the trace stream even without ListFunctions.
            ensure_security_fresh(&self.cfg.security_sync)?;
            let ns = resolve_caller_namespace(&self.authority, ctx.auth).await?;
            let filter: ListDeadLettersRequest = parse_json(ctx.body_bytes)?;
            let name = filter.function.as_deref().unwrap_or("*");
            let resource = Arn::function(&self.function_region, &ns, name, None).to_gamja_arn();
            let action = lambda::REDRIVE_DEAD_LETTERS;
            let allowed = authorize_action(&self.authority, ctx.auth, action, &resource).await?;
            return Ok(json!({"resource": resource, "action": action, "allowed": allowed}));
        };
        self.send_gateway(ctx.auth, req).await
    }

    async fn send_gateway(
        &self,
        auth: &super::UserHttpAuth,
        req: GatewayRequest,
    ) -> ApiResult<Value> {
        let (authority, service) = resolve_endpoint(self.user_ops.endpoints(), req.scope)?;
        let lease = self
            .authority
            .lease_function_sts(&auth.cookie, &auth.csrf_token, req.scope)
            .await?;
        let result = async {
            let creds = lease.credentials();
            let date = format_amz_date_utc(now_secs());
            let hash = sha256_hex(&req.body);
            let target_hdr = req
                .target
                .map(|n| format!("{GAMJA_FUNCTION_TARGET_PREFIX}{n}"));
            let mut headers = vec![
                ("host", authority.as_str()),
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
                req.method.as_str(),
                &req.path,
                &req.query,
                &headers,
                &date,
                &hash,
            );
            let sep = if req.query.is_empty() { "" } else { "?" };
            let url = format!("https://{authority}{}{sep}{}", req.path, req.query);
            headers.push(("content-type", "application/json"));
            headers.push(("authorization", &authorization));
            let base = HttpRequest::new(req.method, url).body(req.body);
            let http_req = headers
                .into_iter()
                .try_fold(base, |r, (k, v)| r.header(k, v))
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
            (req.decode)(&response.body)
        }
        .await;
        lease.finish().await?;
        result
    }
}

fn resolve_endpoint(
    endpoints: &UserEndpointsResponse,
    scope: UserStsScope,
) -> ApiResult<(String, &'static str)> {
    let (endpoint, service, label) = match scope {
        UserStsScope::S3 => (endpoints.s3.as_deref(), "s3", "S3"),
        _ => (endpoints.function.as_deref(), "lambda", "Function"),
    };
    let endpoint = endpoint.filter(|s| !s.trim().is_empty()).ok_or_else(|| {
        Error::InvalidArgument(format!("{label} gateway is not configured").into())
    })?;
    let parsed = parse_http_url(endpoint).map_err(|_| gateway_failure())?;
    if !parsed.is_https || parsed.path_and_query != "/" {
        return Err(gateway_failure());
    }
    Ok((parsed.authority, service))
}

fn gateway_failure() -> UserApiError {
    UserApiError::Json {
        status: 502,
        body: json!({"code":"GatewayError","error":"Gateway request failed"}),
        request_id: None,
    }
}

fn gateway_error(response: &HttpResponse) -> UserApiError {
    let hdr = |k: &str| response.headers.get(k).and_then(|v| v.to_str().ok());
    let request_id = hdr(X_AMZN_REQUEST_ID.as_str())
        .or_else(|| hdr(amz::REQUEST_ID))
        .map(str::to_owned);
    let code = hdr(X_AMZN_ERROR_TYPE.as_str()).unwrap_or("GatewayError");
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

    fn endpoints(s3: Option<&str>, function: Option<&str>) -> UserEndpointsResponse {
        UserEndpointsResponse {
            s3: s3.map(str::to_owned),
            table: None,
            dynamodb: None,
            registry: None,
            webdav: None,
            nfs: None,
            rdb: None,
            function: function.map(str::to_owned),
        }
    }

    #[test]
    fn resolve_endpoint_selects_and_validates_only_requested_service() {
        let (s3, fn_ep) = (Some("https://s3.test"), Some("https://fn.test"));
        let rows = [
            (s3, None, UserStsScope::S3, Ok(("s3.test", "s3"))),
            (s3, Some("  "), UserStsScope::S3, Ok(("s3.test", "s3"))),
            (s3, fn_ep, UserStsScope::S3, Ok(("s3.test", "s3"))),
            (None, fn_ep, UserStsScope::S3, Err("S3")),
            (Some("  "), fn_ep, UserStsScope::S3, Err("S3")),
            (Some("://bad"), None, UserStsScope::S3, Err("502")),
            (Some("http://s3.test"), None, UserStsScope::S3, Err("502")),
            (
                Some("https://s3.test/p"),
                None,
                UserStsScope::S3,
                Err("502"),
            ),
            (s3, None, UserStsScope::FunctionConsole, Err("Function")),
            (
                s3,
                fn_ep,
                UserStsScope::FunctionConsole,
                Ok(("fn.test", "lambda")),
            ),
        ];
        for (s3_ep, fn_ep, scope, want) in rows {
            let got = resolve_endpoint(&endpoints(s3_ep, fn_ep), scope);
            match want {
                Ok((host, svc)) => assert_eq!(got.unwrap(), (host.to_owned(), svc)),
                Err("502") => assert!(matches!(got, Err(UserApiError::Json { status: 502, .. }))),
                Err(label) => assert!(matches!(
                    got,
                    Err(UserApiError::Core(Error::InvalidArgument(msg)))
                        if msg.as_ref() == format!("{label} gateway is not configured")
                )),
            }
        }
        let req = build_gateway_request(FunctionOp::TriggersS3, br#"{"bucket":"photos"}"#)
            .unwrap()
            .unwrap();
        assert_eq!(
            (req.method, req.path.as_str(), req.query.as_str(), req.scope),
            (Method::GET, "/photos", "notification=", UserStsScope::S3)
        );
        assert!(matches!(
            build_gateway_request(FunctionOp::TriggersS3, br#"{"bucket":"BAD_BUCKET"}"#),
            Err(UserApiError::Core(Error::InvalidArgument(_)))
        ));
    }
}
