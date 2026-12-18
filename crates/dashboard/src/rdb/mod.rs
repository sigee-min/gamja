//! RDB browser adapter over the `gw-rdb` AWS RDS Data API (`ExecuteStatement`,
//! `BatchExecuteStatement`, `BeginTransaction`, `RollbackTransaction`), implementing the
//! source-neutral [`crate::data_source::DataSource`] trait plus a read-only SQL runner.

pub mod browser;
pub mod client;
mod sql;

pub use browser::RdbBrowser;
pub use client::{
    AwsArrayValue, AwsField, DataApiBatchExecuteRequest, DataApiBatchExecuteResponse,
    DataApiBeginTxRequest, DataApiBeginTxResponse, DataApiColumnMetadata, DataApiExecuteRequest,
    DataApiExecuteResponse, DataApiResultCap, DataApiRollbackTxRequest, DataApiRollbackTxResponse,
    DataApiSqlParameter, HttpRdsDataApiClient, HttpRdsDataApiConfig, RdsDataApiTransport,
};

use crate::data_source::Value;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Column metadata returned by [`RdbBrowser::run_sql_readonly`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RdbSqlRunnerColumn {
    pub name: String,
    pub data_type: String,
    pub nullable: bool,
}

/// Bounded result returned by [`RdbBrowser::run_sql_readonly`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RdbSqlRunnerResult {
    pub columns: Vec<RdbSqlRunnerColumn>,
    pub rows: Vec<Vec<Value>>,
    pub row_count: usize,
    pub truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub truncation_notice: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
}

/// Hard-cut notice shown when a table has no primary key (no `ctid` paging).
pub const NO_PRIMARY_KEY_NOTICE: &str = "no primary key: use the SQL runner";

/// Typed error message returned for cookie sessions without SigV4 signing credentials.
pub const UNSUPPORTED_AUTH_MESSAGE: &str = "sign-in method not supported for RDB";

/// Read-only SQL runner statement timeout in seconds (`SET LOCAL statement_timeout = '30s'`).
pub const SQL_RUNNER_TIMEOUT_SECS: u64 = 30;

/// Read-only SQL runner row cap (`x-gamja-result-max-rows`).
pub const SQL_RUNNER_MAX_ROWS: usize = 1_000;

/// Read-only SQL runner payload byte cap (`x-gamja-result-max-bytes`, 1 MiB).
pub const SQL_RUNNER_MAX_BYTES: usize = 1_048_576;

/// Target cluster and user-chosen secret ARN for a [`RdbBrowser`] session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RdbTarget {
    pub resource_arn: String,
    pub secret_arn: String,
    #[serde(default = "default_database")]
    pub database: String,
    #[serde(default = "default_schema")]
    pub schema: String,
}

fn default_database() -> String {
    "postgres".to_owned()
}

fn default_schema() -> String {
    "public".to_owned()
}

impl RdbTarget {
    pub fn cluster_name(&self) -> String {
        self.resource_arn
            .rsplit_once(":cluster:")
            .map(|(_, name)| name)
            .filter(|s| !s.is_empty())
            .unwrap_or("default")
            .to_owned()
    }
}

/// Caller's SigV4 signing credential forwarded to `gw-rdb` Data API (zero privilege elevation).
#[derive(Clone)]
pub struct RdbSigningCredential {
    pub access_key: String,
    pub secret_key: Zeroizing<String>,
    pub session_token: Option<Zeroizing<String>>,
}

impl std::fmt::Debug for RdbSigningCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RdbSigningCredential")
            .field("access_key", &self.access_key)
            .field("secret_key", &"<redacted>")
            .field("has_session_token", &self.session_token.is_some())
            .finish()
    }
}

impl RdbSigningCredential {
    pub fn new(
        access_key: impl Into<String>,
        secret_key: impl Into<String>,
        session_token: Option<String>,
    ) -> Self {
        Self {
            access_key: access_key.into(),
            secret_key: Zeroizing::new(secret_key.into()),
            session_token: session_token.map(Zeroizing::new),
        }
    }
}
