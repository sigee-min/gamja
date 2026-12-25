//! Tenant hybrid retrieval is signed for the caller. Only the gateway embeds text.
use super::{ApiResult, UserApiError, UserHttpAuth, UserRouterState};
use crate::{
    router::codec::{parse_json, run_blocking},
    shared::auth_gate::{require_authorized, resolve_caller_namespace},
    table_view::{HybridSearchReq, query::HybridSearchResp, resolve_table},
};
use auth::{
    VerificationFreshness,
    sigv4::{SigV4Credentials, sha256_hex, sign_v4},
};
use contracts::{
    authz::Arn,
    headers::amz,
    iam_actions::{gamjavector, rag},
    table::{
        ExecutionPath, HybridQueryResp, HybridScoredItem, QueryPlanInfo, TableSchema,
        json_codec::{decode_item, decode_key},
    },
};
use model::{
    Error,
    time::{format_amz_date_utc, now_secs},
};
use serde::Deserialize;
use serde_json::{Value, json};
use transport::http_client::HttpRequest;

pub(super) fn denial(err: UserApiError, action: &str) -> UserApiError {
    match err {
        UserApiError::Forbidden(_) => rejection(403, &format!("Missing {action}")),
        other => other,
    }
}

fn rejection(status: u16, message: &str) -> UserApiError {
    UserApiError::Json {
        status,
        body: json!({"error":message}),
        request_id: None,
    }
}

fn failure() -> UserApiError {
    UserApiError::Json {
        status: 502,
        body: json!({"code":"GatewayError","error":"Table gateway request failed"}),
        request_id: None,
    }
}

impl UserRouterState {
    pub(super) async fn hybrid_search(
        &self,
        auth: &UserHttpAuth,
        name: &str,
        raw: &[u8],
    ) -> ApiResult<Value> {
        let ops = &self.user_ops;
        let region = &self.function_region;
        let (url, client) =
            ops.gateway_client(ops.endpoints.table.as_deref().ok_or_else(failure)?, failure)?;
        let input: Value = parse_json(raw)?;
        if [
            "table_id",
            "table_name",
            "TableName",
            "TableId",
            "branch_name",
            "as_of_ms",
        ]
        .iter()
        .any(|k| input.get(k).is_some())
        {
            return Err(Error::InvalidArgument(
                "search target is determined by the table path".into(),
            )
            .into());
        }
        let HybridSearchReq(query) = serde_json::from_value(input)
            .map_err(|_| rejection(400, "Invalid hybrid search request"))?;
        let ns = resolve_caller_namespace(&self.authority, auth).await?;
        let pool = ops.pool.clone();
        let ctrl = ops.controller.clone();
        let table = name.to_owned();
        let (schema, _) = run_blocking(move || resolve_table(&pool, ctrl.as_ref(), &table)).await?;
        if schema.name != name || schema.user_namespace() != Some(&ns) {
            return Err(Error::Unauthorized.into());
        }
        let index = query
            .dense_index
            .as_deref()
            .filter(|_| query.dense_vector.is_none() && query.text_query.is_some());
        let binding = index
            .map(|idx| {
                schema
                    .vector_indexes
                    .iter()
                    .find(|v| v.name == idx)
                    .and_then(|v| v.embedding.as_ref())
                    .ok_or_else(|| rejection(400, "index requires an explicit vector"))
            })
            .transpose()?;
        let table_arn = Arn::table(region, &ns, name).to_gamja_arn();
        let provider_arn =
            binding.map(|b| Arn::rag_provider(region, &ns, &b.provider_id).to_gamja_arn());
        require_authorized(
            &self.authority,
            auth,
            gamjavector::HYBRID_SEARCH,
            &table_arn,
            "Missing gamjavector:HybridSearch",
        )
        .await
        .map_err(|err| denial(err, gamjavector::HYBRID_SEARCH))?;
        if let Some(arn) = &provider_arn {
            require_authorized(
                &self.authority,
                auth,
                rag::INVOKE,
                arn,
                "Missing rag:InvokeEmbeddingProvider",
            )
            .await
            .map_err(|err| denial(err, rag::INVOKE))?;
        }
        let mut payload = json!(query);
        let fields = payload.as_object_mut().ok_or_else(failure)?;
        fields.retain(|k, v| k != "table_id" && !v.is_null());
        fields.insert("TableName".into(), json!(name));
        let body = serde_json::to_vec(&payload).map_err(Error::backend)?;
        let lease = match (
            &auth.signing_access_key,
            &auth.signing_credential,
            auth.cookie.is_empty(),
        ) {
            (Some(_), Some(_), true) => None,
            (None, None, false) => Some(
                self.authority
                    .lease_hybrid_search(&auth.cookie, &auth.csrf_token, region, &schema, index)
                    .await?,
            ),
            _ => return Err(Error::Unauthorized.into()),
        };
        let result = async {
            let (key, secret, token) = if let Some(lease) = &lease {
                self.authority
                    .verify_session_write(&auth.cookie, &auth.csrf_token)
                    .await?;
                let c = lease.credentials();
                (
                    &c.access_key_id,
                    c.secret_access_key.expose_secret(),
                    Some(c.session_token.as_str()),
                )
            } else {
                let key = auth
                    .signing_access_key
                    .as_ref()
                    .ok_or(Error::Unauthorized)?;
                let c = auth
                    .signing_credential
                    .as_ref()
                    .ok_or(Error::Unauthorized)?;
                let live = self
                    .authority
                    .signing_session_with_freshness(key, VerificationFreshness::LiveControlPlane)
                    .await?
                    .ok_or(Error::Unauthorized)?;
                if live.is_quarantined()
                    || live.credential.principal != c.principal
                    || live.credential.session_token != c.session_token
                {
                    return Err(Error::Unauthorized.into());
                }
                // Route authorization uses the role principal. A signed caller
                // may also carry a narrower STS session policy.
                if !live.allows(gamjavector::HYBRID_SEARCH, &table_arn)? {
                    return Err(rejection(403, "Missing gamjavector:HybridSearch"));
                }
                if let Some(arn) = &provider_arn
                    && !live.allows(rag::INVOKE, arn)?
                {
                    return Err(rejection(403, "Missing rag:InvokeEmbeddingProvider"));
                }
                (
                    key,
                    c.secret_key.expose_secret(),
                    c.session_token.as_deref(),
                )
            };
            let date = format_amz_date_utc(now_secs());
            let hash = sha256_hex(&body);
            let mut headers = vec![
                ("host", url.authority.as_str()),
                (amz::DATE, &date),
                (amz::CONTENT_SHA256, &hash),
                (amz::TARGET, "GamjaVector_20260101.HybridSearch"),
            ];
            if let Some(t) = token {
                headers.push((amz::SECURITY_TOKEN, t));
            }
            let sig = sign_v4(
                SigV4Credentials {
                    access_key: key,
                    secret_key: secret,
                    region,
                    service: "gamjavector",
                },
                "POST",
                "/",
                "",
                &headers,
                &date,
                &hash,
            );
            headers.push(("authorization", &sig));
            headers.push(("content-type", "application/x-amz-json-1.0"));
            let req = headers
                .into_iter()
                .try_fold(
                    HttpRequest::post(format!("{}/", url.origin)).body(body),
                    |r, (k, v)| r.header(k, v),
                )
                .map_err(|_| failure())?;
            let resp = client.send(req).await.map_err(|_| failure())?;
            let text = std::str::from_utf8(&resp.body).map_err(|_| failure())?;
            if !resp.status.is_success() {
                let err: Value = serde_json::from_str(text).unwrap_or_default();
                let (status, message) = match err["message"].as_str() {
                    Some("ProviderTimeout") => (504, "ProviderTimeout"),
                    Some("index requires an explicit vector") => {
                        (400, "index requires an explicit vector")
                    }
                    Some("stale embedding binding") => (409, "AutoIndexGenerationRetired"),
                    _ if resp.status.as_u16() == 403
                        || err["__type"]
                            .as_str()
                            .is_some_and(|code| code.ends_with("#AccessDeniedException")) =>
                    {
                        (403, "Search access denied")
                    }
                    _ if resp.status.as_u16() == 429 => (429, "Search throttled"),
                    _ if resp.status.as_u16() == 400 => (400, "Invalid hybrid search request"),
                    _ => return Err(failure()),
                };
                return Err(rejection(status, message));
            }
            let reply: Reply = serde_json::from_str(text).map_err(|_| failure())?;
            if reply
                .embedding
                .as_ref()
                .map(|b| (&b.provider_id, b.generation))
                != binding.map(|b| (&b.provider_id, b.generation))
            {
                return Err(failure());
            }
            if lease.is_some() {
                self.authority
                    .verify_session_write(&auth.cookie, &auth.csrf_token)
                    .await?;
            }
            let value = reply.into_console(&schema)?;
            let encoded = value.to_string();
            if [Some(key.as_str()), Some(secret), token]
                .into_iter()
                .flatten()
                .any(|s| encoded.contains(s))
            {
                return Err(failure());
            }
            Ok(value)
        }
        .await;
        if let Some(lease) = lease {
            lease.finish().await?;
        }
        result
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Reply {
    items: Vec<Hit>,
    plan: Option<Plan>,
    embedding: Option<Embedding>,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Hit {
    key: Value,
    item: Option<Value>,
    score: f32,
    dense_rank: Option<u32>,
    sparse_rank: Option<u32>,
}
#[derive(Deserialize, serde::Serialize)]
#[serde(rename_all(deserialize = "PascalCase"))]
struct Embedding {
    provider_id: String,
    generation: u64,
    cached: bool,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Plan {
    execution_path: ExecutionPath,
    estimated_candidates: u64,
    selectivity_bps: u16,
}
impl Reply {
    fn into_console(self, schema: &TableSchema) -> ApiResult<Value> {
        let items = self
            .items
            .into_iter()
            .map(|h| {
                Ok(HybridScoredItem {
                    key: decode_key(&h.key, &schema.key_schema)?,
                    item: h.item.as_ref().map(decode_item).transpose()?,
                    score: h.score,
                    dense_rank: h.dense_rank,
                    sparse_rank: h.sparse_rank,
                })
            })
            .collect::<model::Result<Vec<_>>>()
            .map_err(|_| failure())?;
        let plan = self.plan.map(|p| QueryPlanInfo {
            execution_path: p.execution_path,
            estimated_candidates: p.estimated_candidates,
            selectivity_bps: p.selectivity_bps,
        });
        let mut result = json!(HybridSearchResp {
            table: schema.name.clone(),
            table_id: schema.id.get(),
            result: HybridQueryResp { items, plan }
        });
        if let Some(b) = self.embedding {
            result["embedding"] = json!(b);
        }
        Ok(result)
    }
}
