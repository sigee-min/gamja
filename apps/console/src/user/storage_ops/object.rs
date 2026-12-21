//! Object copy and SigV4 presign URL generation for User Space buckets.

use crate::{
    router::user::UserHttpAuth,
    user_ops::{ApiResult, UserOpsService, now_secs},
};
use auth::{
    sigv4::{SigV4Credentials, SigV4PresignRequest, presign_v4},
    sts::{IssueUserStsRequest, UserStsScope},
    user::storage::Storage,
};
use contracts::authz::Arn;
use contracts::validation::{validate_bucket_name, validate_object_key};
use model::Error;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::Arc;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CopyObjectRequest {
    pub source_bucket: String,
    pub source_key: String,
    pub dest_bucket: String,
    pub dest_key: String,
    #[serde(default)]
    pub version: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PresignObjectRequest {
    pub bucket: String,
    pub key: String,
    pub method: String,
    pub expires_secs: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct PresignObjectResponse {
    pub url: String,
    pub method: String,
    pub expires_at: u64,
    pub expires_secs: u64,
}

pub(crate) struct S3SigningCreds {
    pub(crate) access_key: String,
    pub(crate) secret_key: zeroize::Zeroizing<String>,
    pub(crate) session_token: Option<String>,
    pub(crate) expiration: u64,
}

impl S3SigningCreds {
    pub(crate) fn sigv4_credentials<'a>(&'a self, region: &'a str) -> SigV4Credentials<'a> {
        SigV4Credentials {
            access_key: &self.access_key,
            secret_key: &self.secret_key,
            region,
            service: "s3",
        }
    }
}

impl UserOpsService {
    /// Resolve S3 signing credentials from a bearer session or `UserStsScope::S3` STS issuance,
    /// failing closed on missing or expired credentials.
    pub(crate) async fn resolve_s3_signing_creds(
        &self,
        auth: &UserHttpAuth,
        duration_secs: u64,
        role_session_name: Option<&str>,
        require_explicit_expiry: bool,
    ) -> ApiResult<(S3SigningCreds, u64)> {
        let now = now_secs();
        let creds = if auth.cookie.is_empty()
            && let (Some(ak), Some(cred)) = (&auth.signing_access_key, &auth.signing_credential)
        {
            let expiration = match cred.expires_at {
                Some(exp) => exp,
                None if !require_explicit_expiry => now.saturating_add(duration_secs),
                None => return Err(Error::Unauthorized.into()),
            };
            S3SigningCreds {
                access_key: ak.clone(),
                secret_key: zeroize::Zeroizing::new(cred.secret_key.expose_secret().to_owned()),
                session_token: cred.session_token.clone(),
                expiration,
            }
        } else {
            let issued = self
                .authority
                .issue_user_sts(IssueUserStsRequest {
                    cookie: &auth.cookie,
                    csrf: &auth.csrf_token,
                    duration_seconds: duration_secs,
                    scope: UserStsScope::S3,
                    role_session_name,
                })
                .await?;
            S3SigningCreds {
                access_key: issued.credentials.access_key_id,
                secret_key: zeroize::Zeroizing::new(
                    issued
                        .credentials
                        .secret_access_key
                        .expose_secret()
                        .to_owned(),
                ),
                session_token: Some(issued.credentials.session_token),
                expiration: issued.credentials.expiration,
            }
        };
        if creds.expiration <= now {
            return Err(Error::Unauthorized.into());
        }
        Ok((creds, now))
    }

    pub async fn copy_object(
        &self,
        auth: &UserHttpAuth,
        req: CopyObjectRequest,
    ) -> ApiResult<Value> {
        validate_bucket_name(&req.source_bucket)?;
        validate_bucket_name(&req.dest_bucket)?;
        validate_object_key(&req.source_key)?;
        validate_object_key(&req.dest_key)?;

        self.require_authz(
            auth,
            contracts::iam_actions::s3::GET_OBJECT,
            &Arn::s3_object(&req.source_bucket, &req.source_key).to_gamja_arn(),
            "object copy source read denied by IAM policy",
        )
        .await?;
        self.require_authz(
            auth,
            "s3:PutObject",
            &Arn::s3_object(&req.dest_bucket, &req.dest_key).to_gamja_arn(),
            "object copy destination write denied by IAM policy",
        )
        .await?;

        let version = match req
            .version
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(v) => v.to_owned(),
            None => {
                let buckets = Arc::clone(&self.bucket_storage);
                let src_b = req.source_bucket.clone();
                let src_k = req.source_key.clone();
                tokio::task::spawn_blocking(move || buckets.stat(&src_b, &src_k))
                    .await
                    .map_err(|_| Error::ResourceExhausted("bucket stat failed".into()))??
                    .version
            }
        };

        if !auth.cookie.is_empty() {
            self.authority
                .verify_session_write(&auth.cookie, &auth.csrf_token)
                .await?;
        } else {
            self.authority.check_write_allowed(&auth.principal, None)?;
        }
        let buckets = Arc::clone(&self.bucket_storage);
        let src_b = req.source_bucket.clone();
        let src_k = req.source_key.clone();
        let dst_b = req.dest_bucket.clone();
        let dst_k = req.dest_key.clone();
        let copied = tokio::task::spawn_blocking(move || {
            let cancel = std::sync::atomic::AtomicBool::new(false);
            buckets.copy(&src_b, &src_k, &version, &dst_b, &dst_k, &cancel)
        })
        .await
        .map_err(|_| Error::ResourceExhausted("bucket copy failed".into()))??;
        Ok(serde_json::json!({
            "ok": true,
            "version": copied.version,
        }))
    }

    pub async fn presign_object(
        &self,
        auth: &UserHttpAuth,
        req: PresignObjectRequest,
    ) -> ApiResult<PresignObjectResponse> {
        validate_bucket_name(&req.bucket)?;
        validate_object_key(&req.key)?;
        if !(60..=604_800).contains(&req.expires_secs) {
            return Err(
                Error::InvalidArgument("expires_secs must be within 60..=604800".into()).into(),
            );
        }
        let method = req.method.trim().to_ascii_uppercase();
        let s3_action = match method.as_str() {
            "GET" => contracts::iam_actions::s3::GET_OBJECT,
            "PUT" => contracts::iam_actions::s3::PUT_OBJECT,
            _ => {
                return Err(
                    Error::InvalidArgument("presign method must be GET or PUT".into()).into(),
                );
            }
        };
        self.require_authz(
            auth,
            s3_action,
            &Arn::s3_object(&req.bucket, &req.key).to_gamja_arn(),
            "presign denied for bucket or key",
        )
        .await?;
        let buckets = Arc::clone(&self.bucket_storage);
        let bucket_name = req.bucket.clone();
        let exists = tokio::task::spawn_blocking(move || {
            Ok::<_, Error>(
                buckets
                    .shares()?
                    .into_iter()
                    .any(|s| s.id == bucket_name || s.name == bucket_name),
            )
        })
        .await
        .map_err(|_| Error::ResourceExhausted("bucket lookup failed".into()))??;
        if !exists {
            return Err(Error::NotFound.into());
        }

        let sts_duration = req.expires_secs.clamp(900, 3_600);
        let (creds, now) = self
            .resolve_s3_signing_creds(auth, sts_duration, Some("console-presign"), false)
            .await?;
        let sts_remaining = creds.expiration.saturating_sub(now);
        let effective_expires_secs = req.expires_secs.min(sts_remaining);
        let expires_at = now.saturating_add(effective_expires_secs);
        let amz_date = model::time::format_amz_date(now);
        let endpoint = self.endpoints.s3.as_deref().unwrap_or(&self.public_origin);
        let path = format!("/{}/{}", req.bucket, req.key);
        let url = presign_v4(SigV4PresignRequest {
            credentials: creds.sigv4_credentials("us-east-1"),
            session_token: creds.session_token.as_deref(),
            method: &method,
            endpoint,
            path: &path,
            extra_query: &[],
            extra_headers: &[],
            amz_date: &amz_date,
            expires_secs: effective_expires_secs,
        })?;
        Ok(PresignObjectResponse {
            url,
            method,
            expires_at,
            expires_secs: effective_expires_secs,
        })
    }
}
