#![forbid(unsafe_code)]
//! User Space RDB browser operations over the `gw-rdb` Data API via [`dashboard::rdb::RdbBrowser`].
//!
//! All requests are SigV4-signed with the authenticated session principal's credential. The
//! console adds zero privileges; `gw-rdb` enforces `rds-data:*` and `secretsmanager:GetSecretValue`.

use crate::{
    router::user::UserHttpAuth,
    user_ops::{ApiResult, UserApiError, UserOpsService},
};
use dashboard::{
    data_source::{
        Collection, CollectionSchema, Container, DataSource, DataSourceError, ItemKey,
        MAX_PAGE_LIMIT, PageRequest, PageResult, Value,
    },
    rdb::{
        HttpRdsDataApiClient, HttpRdsDataApiConfig, RdbBrowser, RdbSigningCredential,
        RdbSqlRunnerResult, RdbTarget,
    },
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::Arc;

#[derive(Clone, Debug, Serialize)]
pub struct RdbConfigResponse {
    pub configured: bool,
    pub region: String,
    pub max_page_limit: u32,
}

#[derive(Clone, Debug, Deserialize)]
pub struct RdbTargetRequest {
    pub resource_arn: String,
    pub secret_arn: String,
    #[serde(default)]
    pub database: Option<String>,
    #[serde(default)]
    pub schema: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct RdbCollectionsRequest {
    pub resource_arn: String,
    pub secret_arn: String,
    pub database: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct RdbDescribeRequest {
    pub resource_arn: String,
    pub secret_arn: String,
    pub database: String,
    #[serde(default)]
    pub schema: Option<String>,
    pub table: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct RdbPageRequest {
    pub resource_arn: String,
    pub secret_arn: String,
    pub database: String,
    #[serde(default)]
    pub schema: Option<String>,
    pub table: String,
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default = "default_page_limit")]
    pub limit: u32,
}

#[derive(Clone, Debug, Deserialize)]
pub struct RdbGetItemRequest {
    pub resource_arn: String,
    pub secret_arn: String,
    pub database: String,
    #[serde(default)]
    pub schema: Option<String>,
    pub table: String,
    pub key: ItemKey,
}

#[derive(Clone, Debug, Deserialize)]
pub struct RdbQueryRequest {
    pub resource_arn: String,
    pub secret_arn: String,
    #[serde(default)]
    pub database: Option<String>,
    #[serde(default)]
    pub schema: Option<String>,
    pub sql: String,
}

fn default_page_limit() -> u32 {
    50
}

/// Mint once per browser so all calls, including rollback, share a principal.
pub(crate) async fn resolve_rdb_signing_credential(
    authority: &auth::Authority,
    auth: &UserHttpAuth,
) -> Result<RdbSigningCredential, DataSourceError> {
    match (
        auth.signing_access_key.as_deref(),
        auth.signing_credential.as_ref(),
    ) {
        (Some(access_key), Some(cred)) if !access_key.is_empty() => Ok(RdbSigningCredential::new(
            access_key,
            cred.secret_key.expose_secret(),
            cred.session_token.clone(),
        )),
        _ => {
            let issued = authority
                .issue_user_sts(auth::sts::IssueUserStsRequest {
                    cookie: &auth.cookie,
                    csrf: &auth.csrf_token,
                    duration_seconds: 900,
                    scope: auth::sts::UserStsScope::RdsData,
                    role_session_name: None,
                })
                .await
                .map_err(|err| match err {
                    model::Error::Unauthorized => DataSourceError::AccessDenied {
                        message: "Unable to issue RDB credentials for this session".into(),
                        request_id: None,
                    },
                    _ => DataSourceError::Backend {
                        message: "RDB credential issuance failed".into(),
                        request_id: None,
                    },
                })?
                .credentials;
            Ok(RdbSigningCredential::new(
                issued.access_key_id,
                issued.secret_access_key.expose_secret(),
                Some(issued.session_token),
            ))
        }
    }
}

pub(crate) fn map_data_source_error(err: DataSourceError) -> UserApiError {
    let status = err.http_status();
    let code = err.code();
    let request_id = err.request_id().map(str::to_owned);
    let message = match &err {
        DataSourceError::AccessDenied { message, .. }
        | DataSourceError::UnsupportedAuthMethod { message }
        | DataSourceError::ReadOnlyViolation { message, .. }
        | DataSourceError::Timeout { message, .. }
        | DataSourceError::PagingUnavailable { message }
        | DataSourceError::InvalidArgument(message)
        | DataSourceError::NotFound(message)
        | DataSourceError::Backend { message, .. } => message.clone(),
    };
    let mut body = json!({
        "error": message,
        "code": code,
    });
    if let Some(req_id) = &request_id {
        body["request_id"] = json!(req_id);
    }
    UserApiError::Json {
        status,
        body,
        request_id,
    }
}

impl UserOpsService {
    pub fn rdb_config(&self) -> RdbConfigResponse {
        RdbConfigResponse {
            configured: self.endpoints.rdb.is_some(),
            region: self.rdb_region.clone(),
            max_page_limit: MAX_PAGE_LIMIT,
        }
    }

    async fn build_rdb_browser(
        &self,
        auth: &UserHttpAuth,
        resource_arn: String,
        secret_arn: String,
        database: Option<String>,
        schema: Option<String>,
    ) -> Result<RdbBrowser, DataSourceError> {
        let endpoint = self
            .endpoints
            .rdb
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                DataSourceError::InvalidArgument("RDB Data API endpoint is not configured".into())
            })?;
        if resource_arn.trim().is_empty() || secret_arn.trim().is_empty() {
            return Err(DataSourceError::InvalidArgument(
                "resource_arn and secret_arn are required".into(),
            ));
        }
        let creds = resolve_rdb_signing_credential(&self.authority, auth).await?;
        let mut cfg = HttpRdsDataApiConfig::new(endpoint, &self.rdb_region);
        cfg.allow_insecure_http = self.rdb_allow_insecure_http;
        let client = HttpRdsDataApiClient::new(cfg, creds)?;
        let target = RdbTarget {
            resource_arn,
            secret_arn,
            database: database
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "postgres".to_owned()),
            schema: schema
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "public".to_owned()),
        };
        Ok(RdbBrowser::new(Arc::new(client), target))
    }

    pub async fn rdb_list_containers(
        &self,
        auth: &UserHttpAuth,
        req: RdbTargetRequest,
    ) -> ApiResult<Vec<Container>> {
        let browser = self
            .build_rdb_browser(
                auth,
                req.resource_arn,
                req.secret_arn,
                req.database,
                req.schema,
            )
            .await
            .map_err(map_data_source_error)?;
        browser
            .list_containers()
            .await
            .map_err(map_data_source_error)
    }

    pub async fn rdb_list_collections(
        &self,
        auth: &UserHttpAuth,
        req: RdbCollectionsRequest,
    ) -> ApiResult<Vec<Collection>> {
        let db = req.database;
        let browser = self
            .build_rdb_browser(
                auth,
                req.resource_arn,
                req.secret_arn,
                Some(db.clone()),
                None,
            )
            .await
            .map_err(map_data_source_error)?;
        browser
            .list_collections(&db)
            .await
            .map_err(map_data_source_error)
    }

    pub async fn rdb_describe(
        &self,
        auth: &UserHttpAuth,
        req: RdbDescribeRequest,
    ) -> ApiResult<CollectionSchema> {
        let schema_name = req
            .schema
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "public".to_owned());
        let browser = self
            .build_rdb_browser(
                auth,
                req.resource_arn,
                req.secret_arn,
                Some(req.database.clone()),
                Some(schema_name.clone()),
            )
            .await
            .map_err(map_data_source_error)?;
        let collection = Collection {
            id: format!("{schema_name}.{}", req.table),
            container_id: req.database,
            namespace: Some(schema_name),
            name: req.table,
            kind: "BASE TABLE".to_owned(),
        };
        browser
            .describe(&collection)
            .await
            .map_err(map_data_source_error)
    }

    pub async fn rdb_page(
        &self,
        auth: &UserHttpAuth,
        req: RdbPageRequest,
    ) -> ApiResult<PageResult> {
        let schema_name = req
            .schema
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "public".to_owned());
        let browser = self
            .build_rdb_browser(
                auth,
                req.resource_arn,
                req.secret_arn,
                Some(req.database.clone()),
                Some(schema_name.clone()),
            )
            .await
            .map_err(map_data_source_error)?;
        let page_req = PageRequest {
            collection: Collection {
                id: format!("{schema_name}.{}", req.table),
                container_id: req.database,
                namespace: Some(schema_name),
                name: req.table,
                kind: "BASE TABLE".to_owned(),
            },
            cursor: req.cursor,
            limit: req.limit,
        };
        browser.page(&page_req).await.map_err(map_data_source_error)
    }

    pub async fn rdb_get_item(
        &self,
        auth: &UserHttpAuth,
        req: RdbGetItemRequest,
    ) -> ApiResult<Option<Vec<Value>>> {
        let schema_name = req
            .schema
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "public".to_owned());
        let browser = self
            .build_rdb_browser(
                auth,
                req.resource_arn,
                req.secret_arn,
                Some(req.database.clone()),
                Some(schema_name.clone()),
            )
            .await
            .map_err(map_data_source_error)?;
        let collection = Collection {
            id: format!("{schema_name}.{}", req.table),
            container_id: req.database,
            namespace: Some(schema_name),
            name: req.table,
            kind: "BASE TABLE".to_owned(),
        };
        browser
            .get_item(&collection, &req.key)
            .await
            .map_err(map_data_source_error)
    }

    pub async fn rdb_query(
        &self,
        auth: &UserHttpAuth,
        req: RdbQueryRequest,
    ) -> ApiResult<RdbSqlRunnerResult> {
        let browser = self
            .build_rdb_browser(
                auth,
                req.resource_arn,
                req.secret_arn,
                req.database.clone(),
                req.schema.clone(),
            )
            .await
            .map_err(map_data_source_error)?;
        browser
            .run_sql_readonly(req.database.as_deref(), req.schema.as_deref(), &req.sql)
            .await
            .map_err(map_data_source_error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn invalid_cookie_session_fails_with_access_denied_before_data_api_call() {
        let authority = auth::Authority::new(
            crate::shared::tests::test_tables(),
            auth::Config::new("https://console.example.test").unwrap(),
        )
        .await
        .unwrap();
        let auth = UserHttpAuth {
            principal: "alice".to_owned(),
            cookie: "session-cookie".to_owned(),
            csrf_token: "csrf-1".to_owned(),
            signing_access_key: None,
            signing_credential: None,
            authz_principal: None,
        };
        let err = resolve_rdb_signing_credential(&authority, &auth)
            .await
            .unwrap_err();
        assert_eq!(err.code(), "AccessDenied");
        match map_data_source_error(err) {
            UserApiError::Json { status, body, .. } => {
                assert_eq!(status, 403);
                assert_eq!(body["code"], "AccessDenied");
            }
            other => panic!("expected Json error, got {other:?}"),
        }
    }
}
