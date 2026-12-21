#![forbid(unsafe_code)]
//! IAM-scoped User Space Auto-RAG policy ACLs and operations for `gamja-console`.
//!
//! Enforces fail-closed caller ACLs on BOTH `source_bucket` AND `target_table`
//! (denying cross-tenant access with `403 Forbidden`), and omits execution roles.

use crate::{
    autorag_ops::AutoRagReplayReply,
    router::user::UserHttpAuth,
    user_ops::{ApiResult, UserApiError, UserOpsService},
};
use auth::{
    sigv4::{SigV4Credentials, sha256_hex, sign_v4},
    sts::UserStsScope,
};
use contracts::{
    authz::Arn,
    auto_rag::{
        AutoRagDlqPage, AutoRagPolicySnapshot, AutoRagStatusReply, BucketAutoIndexStatus,
        CreateAutoRagPolicyReq, PolicyOwner, PutBucketAutoIndexReq, ReconcileBucketAutoIndexResp,
        validate_policy_id,
    },
    headers::amz,
    iam_actions::s3 as s3_actions,
    validation::validate_bucket_name,
};
use model::{Error, time::format_amz_date_utc};
use serde::de::DeserializeOwned;
use serde_json::json;
use transport::http_client::{
    HttpClient, HttpClientConfig, HttpRequest, HttpResponse, Method, TlsMode, parse_http_url,
};

fn autorag_arn(policy_id: &str) -> String {
    format!("arn:gamja:storage:::autorag/{policy_id}")
}

impl UserOpsService {
    /// Fail-closed authorization check verifying the caller can access BOTH
    /// `source_bucket` (`s3:ListBucket` + `s3:GetObject` under `prefix_filter`)
    /// AND `target_table` (`put` on mutations, `query` on reads).
    pub(crate) async fn authorize_autorag_resources(
        &self,
        auth: &UserHttpAuth,
        source_bucket: &str,
        prefix_filter: &str,
        target_table: &str,
        write: bool,
    ) -> ApiResult<()> {
        self.require_authz(
            auth,
            "s3:ListBucket",
            &Arn::s3_bucket(source_bucket).to_gamja_arn(),
            "Auto-RAG source bucket access denied by IAM policy",
        )
        .await?;

        let trimmed_prefix = prefix_filter.trim_start_matches('/');
        let obj_resource =
            Arn::s3_object(source_bucket, &format!("{trimmed_prefix}*")).to_gamja_arn();
        self.require_authz(
            auth,
            contracts::iam_actions::s3::GET_OBJECT,
            &obj_resource,
            "Auto-RAG source object prefix access denied by IAM policy",
        )
        .await?;

        let table_action = if write { "put" } else { "query" };
        self.authorize_table(auth, target_table, table_action)
            .await?;
        Ok(())
    }

    async fn authorize_snapshot(
        &self,
        auth: &UserHttpAuth,
        policy: &AutoRagPolicySnapshot,
        write: bool,
    ) -> ApiResult<()> {
        let binding = policy
            .binding
            .as_ref()
            .ok_or(UserApiError::Forbidden("Auto-RAG ownership unavailable"))?;
        binding.validate()?;
        if !matches!(&binding.owner,PolicyOwner::User(owner) if owner==&auth.principal) {
            self.require_authz(
                auth,
                "system:ConfigPut",
                "*",
                "cross-tenant Auto-RAG policy access denied",
            )
            .await?;
        }
        self.authorize_autorag_resources(
            auth,
            &policy.source_bucket,
            &policy.prefix_filter,
            &policy.target_table,
            write,
        )
        .await
    }

    async fn require_autorag(&self, auth: &UserHttpAuth, id: &str, write: bool) -> ApiResult<()> {
        validate_policy_id(id)?;
        self.require_authz(
            auth,
            if write {
                "storage:AutoRagManage"
            } else {
                "storage:AutoRagList"
            },
            &autorag_arn(id),
            "Auto-RAG policy access denied by IAM policy",
        )
        .await
    }

    pub async fn user_list_autorag(
        &self,
        auth: &UserHttpAuth,
        bucket: Option<&str>,
    ) -> ApiResult<Vec<AutoRagStatusReply>> {
        let mut out = Vec::new();
        for status in self.catalogs.autorag.list_statuses(bucket, None)? {
            if bucket.is_some_and(|b| b != status.policy.source_bucket)
                || !self
                    .authorize_authz(
                        auth,
                        "storage:AutoRagList",
                        &autorag_arn(&status.policy.policy_id),
                    )
                    .await?
            {
                continue;
            }
            if crate::user_ops::list_filter(self.authorize_snapshot(
                auth,
                &(&status.policy).into(),
                false,
            ))
            .await
            .is_ok()
            {
                out.push(status);
            }
        }
        Ok(out)
    }

    async fn authorized_status(
        &self,
        auth: &UserHttpAuth,
        id: &str,
        write: bool,
    ) -> ApiResult<AutoRagStatusReply> {
        self.require_autorag(auth, id, write).await?;
        let status = self.catalogs.autorag.get_status(id)?;
        self.authorize_snapshot(auth, &(&status.policy).into(), write)
            .await?;
        Ok(status)
    }

    pub async fn user_get_autorag_status(
        &self,
        auth: &UserHttpAuth,
        policy_id: &str,
    ) -> ApiResult<AutoRagStatusReply> {
        self.authorized_status(auth, policy_id, false).await
    }

    pub async fn user_list_autorag_dlq(
        &self,
        auth: &UserHttpAuth,
        policy_id: &str,
        limit: Option<usize>,
        after: Option<&str>,
    ) -> ApiResult<AutoRagDlqPage> {
        self.require_autorag(auth, policy_id, false).await?;
        let reply = self
            .catalogs
            .autorag
            .list_policy_dlq(policy_id, limit, after)?;
        self.authorize_snapshot(auth, &reply.policy, false).await?;
        Ok(reply.page)
    }

    pub async fn user_upsert_autorag(
        &self,
        auth: &UserHttpAuth,
        req: CreateAutoRagPolicyReq,
    ) -> ApiResult<AutoRagStatusReply> {
        req.validate()?;
        self.require_autorag(auth, &req.policy_id, true).await?;
        let catalog = &self.catalogs.autorag;
        let expected = match catalog.get_status(&req.policy_id) {
            Ok(status) => {
                self.authorize_snapshot(auth, &(&status.policy).into(), true)
                    .await?;
                status.policy.binding
            }
            Err(model::Error::NotFound) => None,
            Err(e) => return Err(e.into()),
        };
        self.authorize_autorag_resources(
            auth,
            &req.source_bucket,
            &req.prefix_filter,
            &req.target_table,
            true,
        )
        .await?;
        Ok(catalog
            .authorized_upsert(&self.authority, auth, &req, expected)
            .await?)
    }

    pub async fn user_delete_autorag(&self, auth: &UserHttpAuth, policy_id: &str) -> ApiResult<()> {
        let status = self.authorized_status(auth, policy_id, true).await?;
        Ok(self.catalogs.autorag.delete_policy(status.policy)?)
    }

    pub async fn user_replay_autorag_dlq(
        &self,
        auth: &UserHttpAuth,
        policy_id: &str,
        entry_id: Option<&str>,
    ) -> ApiResult<AutoRagReplayReply> {
        let status = self.authorized_status(auth, policy_id, true).await?;
        Ok(self.catalogs.autorag.replay_dlq(status.policy, entry_id)?)
    }

    pub(crate) async fn user_get_bucket_auto_index(
        &self,
        auth: &UserHttpAuth,
        region: &str,
        bucket: &str,
    ) -> ApiResult<BucketAutoIndexStatus> {
        let resp = self
            .send_bucket_auto_index(auth, region, bucket, Method::GET, Vec::new())
            .await?;
        let status: BucketAutoIndexStatus = parse_auto_index_json(&resp.body)?;
        if status.bucket != bucket {
            return Err(auto_index_gateway_failure());
        }
        Ok(status)
    }

    pub(crate) async fn user_put_bucket_auto_index(
        &self,
        auth: &UserHttpAuth,
        region: &str,
        req: &PutBucketAutoIndexReq,
    ) -> ApiResult<BucketAutoIndexStatus> {
        req.validate()?;
        let body = serde_json::to_vec(req).map_err(Error::backend)?;
        let resp = self
            .send_bucket_auto_index(auth, region, &req.bucket, Method::PUT, body)
            .await?;
        let status: BucketAutoIndexStatus = parse_auto_index_json(&resp.body)?;
        if status.bucket != req.bucket {
            return Err(auto_index_gateway_failure());
        }
        Ok(status)
    }

    pub(crate) async fn user_reconcile_bucket_auto_index(
        &self,
        auth: &UserHttpAuth,
        region: &str,
        bucket: &str,
    ) -> ApiResult<ReconcileBucketAutoIndexResp> {
        let resp = self
            .send_bucket_auto_index(auth, region, bucket, Method::POST, Vec::new())
            .await?;
        let report: ReconcileBucketAutoIndexResp = parse_auto_index_json(&resp.body)?;
        if report.bucket != bucket {
            return Err(auto_index_gateway_failure());
        }
        Ok(report)
    }

    async fn send_bucket_auto_index(
        &self,
        auth: &UserHttpAuth,
        region: &str,
        bucket: &str,
        method: Method,
        body: Vec<u8>,
    ) -> ApiResult<HttpResponse> {
        validate_bucket_name(bucket)?;
        let action = match method {
            Method::GET => s3_actions::GET_BUCKET_AUTO_INDEX,
            Method::PUT | Method::POST => s3_actions::PUT_BUCKET_AUTO_INDEX,
            _ => {
                return Err(
                    Error::InvalidArgument("unsupported auto-index operation".into()).into(),
                );
            }
        };
        self.require_authz(
            auth,
            action,
            &Arn::s3_bucket(bucket).to_gamja_arn(),
            "bucket auto-index access denied by IAM policy",
        )
        .await?;

        let endpoint = self
            .endpoints
            .s3
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| UserApiError::Json {
                status: 501,
                body: json!({"code":"NotImplemented","error":"S3 gateway is not configured"}),
                request_id: None,
            })?;
        let parsed = parse_http_url(endpoint).map_err(|_| auto_index_gateway_failure())?;
        if parsed.path_and_query != "/" {
            return Err(auto_index_gateway_failure());
        }
        let client = if parsed.is_https {
            self.function_http.clone()
        } else if self.rdb_allow_insecure_http && is_loopback_host(&parsed.host) {
            HttpClient::new(HttpClientConfig {
                tls: TlsMode::PlaintextOnly,
                https_only: false,
                max_response_bytes: 8 * 1024 * 1024,
                ..Default::default()
            })?
        } else {
            return Err(auto_index_gateway_failure());
        };

        let (creds, lease) = if let Some(bearer) = bearer_s3_signing_creds(auth) {
            if bearer.expiration <= crate::user_ops::now_secs() {
                return Err(Error::Unauthorized.into());
            }
            (bearer, None)
        } else if !auth.cookie.is_empty() {
            let lease = self
                .authority
                .lease_function_sts(&auth.cookie, &auth.csrf_token, UserStsScope::S3)
                .await?;
            let c = lease.credentials();
            let creds = S3SigningCreds {
                access_key: c.access_key_id.clone(),
                secret_key: zeroize::Zeroizing::new(c.secret_access_key.expose_secret().to_owned()),
                session_token: Some(c.session_token.clone()),
                expiration: c.expiration,
            };
            (creds, Some(lease))
        } else {
            return Err(Error::Unauthorized.into());
        };

        let result = async {
            let req = sign_auto_index_request(
                method,
                &parsed.origin,
                &parsed.authority,
                region,
                bucket,
                body,
                &creds,
            )?;
            let response = client
                .send(req)
                .await
                .map_err(|_| auto_index_gateway_failure())?;
            if response_leaks_creds(&response, &creds) {
                return Err(auto_index_gateway_failure());
            }
            if !response.status.is_success() {
                return Err(map_auto_index_gateway_error(&response));
            }
            Ok(response)
        }
        .await;
        if let Some(lease) = lease {
            lease.finish().await?;
        }
        result
    }
}

struct S3SigningCreds {
    access_key: String,
    secret_key: zeroize::Zeroizing<String>,
    session_token: Option<String>,
    expiration: u64,
}

fn bearer_s3_signing_creds(auth: &UserHttpAuth) -> Option<S3SigningCreds> {
    if !auth.cookie.is_empty() {
        return None;
    }
    let (ak, cred) = (
        auth.signing_access_key.as_ref()?,
        auth.signing_credential.as_ref()?,
    );
    Some(S3SigningCreds {
        access_key: ak.clone(),
        secret_key: zeroize::Zeroizing::new(cred.secret_key.expose_secret().to_owned()),
        session_token: cred.session_token.clone(),
        expiration: cred.expires_at?,
    })
}

fn is_loopback_host(host: &str) -> bool {
    host == "localhost"
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

fn sign_auto_index_request(
    method: Method,
    origin: &str,
    host: &str,
    region: &str,
    bucket: &str,
    body: Vec<u8>,
    creds: &S3SigningCreds,
) -> ApiResult<HttpRequest> {
    let path = format!("/{bucket}");
    let query = s3::AUTO_INDEX_QUERY_KEY;
    let date = format_amz_date_utc(crate::user_ops::now_secs());
    let hash = sha256_hex(&body);
    let mut headers = vec![
        ("host", host),
        (amz::DATE, date.as_str()),
        (amz::CONTENT_SHA256, hash.as_str()),
    ];
    if let Some(token) = creds.session_token.as_deref() {
        headers.push((amz::SECURITY_TOKEN, token));
    }
    let authorization = sign_v4(
        SigV4Credentials {
            access_key: &creds.access_key,
            secret_key: &creds.secret_key,
            region,
            service: "s3",
        },
        method.as_str(),
        &path,
        query,
        &headers,
        &date,
        &hash,
    );
    let url = format!("{origin}{path}?{query}");
    let mut request = HttpRequest::new(method, url).body(body);
    for (k, v) in headers {
        request = request
            .header(k, v)
            .map_err(|_| auto_index_gateway_failure())?;
    }
    request
        .header("content-type", "application/json")
        .and_then(|r| r.header("authorization", &authorization))
        .map_err(|_| auto_index_gateway_failure())
}

fn response_leaks_creds(response: &HttpResponse, creds: &S3SigningCreds) -> bool {
    let secrets = [
        Some(creds.access_key.as_str()),
        creds.session_token.as_deref(),
    ];
    for secret in secrets.into_iter().flatten() {
        if secret.is_empty() {
            continue;
        }
        if response
            .headers
            .values()
            .any(|v| v.to_str().is_ok_and(|s| s.contains(secret)))
            || std::str::from_utf8(&response.body).is_ok_and(|b| b.contains(secret))
        {
            return true;
        }
    }
    false
}

fn parse_auto_index_json<T: DeserializeOwned>(body: &[u8]) -> ApiResult<T> {
    serde_json::from_slice(body).map_err(|_| auto_index_gateway_failure())
}

fn auto_index_gateway_failure() -> UserApiError {
    UserApiError::Json {
        status: 502,
        body: json!({"code":"GatewayError","error":"S3 gateway request failed"}),
        request_id: None,
    }
}

fn map_auto_index_gateway_error(response: &HttpResponse) -> UserApiError {
    let request_id = response
        .headers
        .get(amz::REQUEST_ID)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let parsed: Option<serde_json::Value> = serde_json::from_slice(&response.body).ok();
    let code = parsed
        .as_ref()
        .and_then(|v| v.get("code"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("GatewayError");
    let message = parsed
        .as_ref()
        .and_then(|v| v.get("message"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("S3 gateway rejected the request");
    let mut body = json!({"code": code, "error": message});
    if let Some(id) = &request_id {
        body["request_id"] = json!(id);
    }
    UserApiError::Json {
        status: response.status.as_u16(),
        body,
        request_id,
    }
}
