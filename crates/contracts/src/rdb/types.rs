//! Typed SQL/wire DTOs for `gamja-rdb` execution, transactions, branching, and outbox.

use super::error::{RdbError, RdbResult};
use crate::branch::AsOfPoint;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Monotonic distributed SQL transaction identifier.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct RdbTxId(pub u64);

impl RdbTxId {
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// PostgreSQL / SQL standard transaction isolation level.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RdbIsolationLevel {
    #[default]
    ReadCommitted,
    RepeatableRead,
    Serializable,
}

impl RdbIsolationLevel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadCommitted => "read committed",
            Self::RepeatableRead => "repeatable read",
            Self::Serializable => "serializable",
        }
    }
}

pub use crate::sql_value::{RdbColumnType, RdbValue, format_uuid, parse_timestamp_text};

/// Result column metadata matching PostgreSQL `RowDescription` fields.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RdbColumnMeta {
    pub name: String,
    pub col_type: RdbColumnType,
    pub type_oid: u32,
    pub nullable: bool,
    pub table_oid: u32,
    pub attr_num: i16,
}

impl RdbColumnMeta {
    pub fn simple(name: impl Into<String>, col_type: RdbColumnType, nullable: bool) -> Self {
        let type_oid = col_type.pg_type_oid();
        Self {
            name: name.into(),
            col_type,
            type_oid,
            nullable,
            table_oid: 0,
            attr_num: 0,
        }
    }
}

/// Single positional result row.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RdbRow {
    pub values: Vec<RdbValue>,
}

/// PostgreSQL `CommandComplete` tag.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RdbCommandTag {
    Select(u64),
    Insert(u64),
    Update(u64),
    Delete(u64),
    CreateDatabase,
    DropDatabase,
    CreateSchema,
    DropSchema,
    CreateTable,
    AlterTable,
    DropTable,
    TruncateTable,
    CreateIndex,
    DropIndex,
    CreateExtension,
    DropExtension,
    CreateRole,
    AlterRole,
    DropRole,
    GrantRole,
    RevokeRole,
    Begin,
    Commit,
    Rollback,
    Savepoint,
    Release,
    /// Parser-validated `SET` assignment. Only `local: false` updates persistent session state.
    Set {
        name: String,
        values: Vec<String>,
        local: bool,
    },
    Show,
    Copy(u64),
    Explain,
    Empty,
    /// Committed non-LOCAL `SET` assignments to publish on the persistent connection.
    CommitWithSettings(BTreeMap<String, Vec<String>>),
    SetTransaction,
}

impl RdbCommandTag {
    /// Returns `true` for read-only result-set statements whose rows may be bounded by
    /// [`RdbResultCap`] (`SELECT`, `SHOW`, `EXPLAIN`). Write/DDL/control statements are never capped.
    pub const fn is_cappable_read(&self) -> bool {
        matches!(self, Self::Select(_) | Self::Show | Self::Explain)
    }

    pub fn to_pg_tag(&self) -> String {
        match self {
            Self::Select(n) => format!("SELECT {n}"),
            Self::Insert(n) => format!("INSERT 0 {n}"),
            Self::Update(n) => format!("UPDATE {n}"),
            Self::Delete(n) => format!("DELETE {n}"),
            Self::CreateDatabase => "CREATE DATABASE".into(),
            Self::DropDatabase => "DROP DATABASE".into(),
            Self::CreateSchema => "CREATE SCHEMA".into(),
            Self::DropSchema => "DROP SCHEMA".into(),
            Self::CreateTable => "CREATE TABLE".into(),
            Self::AlterTable => "ALTER TABLE".into(),
            Self::DropTable => "DROP TABLE".into(),
            Self::TruncateTable => "TRUNCATE TABLE".into(),
            Self::CreateIndex => "CREATE INDEX".into(),
            Self::DropIndex => "DROP INDEX".into(),
            Self::CreateExtension => "CREATE EXTENSION".into(),
            Self::DropExtension => "DROP EXTENSION".into(),
            Self::CreateRole => "CREATE ROLE".into(),
            Self::AlterRole => "ALTER ROLE".into(),
            Self::DropRole => "DROP ROLE".into(),
            Self::GrantRole => "GRANT ROLE".into(),
            Self::RevokeRole => "REVOKE ROLE".into(),
            Self::Begin => "BEGIN".into(),
            Self::Commit | Self::CommitWithSettings(_) => "COMMIT".into(),
            Self::Rollback => "ROLLBACK".into(),
            Self::Savepoint => "SAVEPOINT".into(),
            Self::Release => "RELEASE".into(),
            Self::Set { .. } | Self::SetTransaction => "SET".into(),
            Self::Show => "SHOW".into(),
            Self::Copy(n) => format!("COPY {n}"),
            Self::Explain => "EXPLAIN".into(),
            Self::Empty => String::new(),
        }
    }
}

/// Server ceiling for `x-gamja-result-max-rows`.
pub const MAX_RDB_RESULT_CAP_ROWS: usize = 10_000;

/// Server ceiling for `x-gamja-result-max-bytes` (`8 MiB`).
pub const MAX_RDB_RESULT_CAP_BYTES: usize = 8 * 1024 * 1024;

/// Optional per-statement result cap carried on internal `ExecuteStatement` requests.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RdbResultCap {
    pub max_rows: Option<usize>,
    pub max_bytes: Option<usize>,
}

impl RdbResultCap {
    /// Returns `true` when neither row nor byte ceiling is specified.
    pub const fn is_empty(&self) -> bool {
        self.max_rows.is_none() && self.max_bytes.is_none()
    }

    /// Validate that every specified ceiling is positive and within server bounds.
    pub fn validate(&self) -> RdbResult<()> {
        if let Some(rows) = self.max_rows
            && (rows == 0 || rows > MAX_RDB_RESULT_CAP_ROWS)
        {
            return Err(RdbError::invalid_text_rep(format!(
                "result max_rows must be between 1 and {MAX_RDB_RESULT_CAP_ROWS}"
            )));
        }
        if let Some(bytes) = self.max_bytes
            && (bytes == 0 || bytes > MAX_RDB_RESULT_CAP_BYTES)
        {
            return Err(RdbError::invalid_text_rep(format!(
                "result max_bytes must be between 1 and {MAX_RDB_RESULT_CAP_BYTES}"
            )));
        }
        Ok(())
    }
}

/// Complete SQL statement execution result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RdbQueryResult {
    pub columns: Vec<RdbColumnMeta>,
    pub rows: Vec<RdbRow>,
    pub command_tag: RdbCommandTag,
    pub rows_affected: u64,
    pub tx_id: Option<RdbTxId>,
    #[serde(default)]
    pub truncated: bool,
}

impl RdbQueryResult {
    /// Construct an empty, non-truncated statement result with the given tag and transaction ID.
    pub fn empty(command_tag: RdbCommandTag, tx_id: Option<RdbTxId>) -> Self {
        Self {
            columns: Vec::new(),
            rows: Vec::new(),
            command_tag,
            rows_affected: 0,
            tx_id,
            truncated: false,
        }
    }
}

/// Per-request SQL session context propagated from gateways to `crates/rdb`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RdbSessionContext {
    pub cluster: String,
    pub database: String,
    pub schema: String,
    pub user: String,
    pub tx_id: Option<RdbTxId>,
    pub isolation: RdbIsolationLevel,
    pub read_only: bool,
    pub as_of: Option<AsOfPoint>,
    pub branch: Option<String>,
    pub search_path: Vec<String>,
    pub params: BTreeMap<String, String>,
}

impl RdbSessionContext {
    /// Apply an already-validated `SET` assignment to this session context.
    ///
    /// Callers must validate parameter cardinality/syntax (`as_of`, `statement_timeout`,
    /// non-empty `search_path`) before calling this method. Quoted value boundaries inside
    /// `values` are preserved verbatim.
    pub fn apply_set_assignment(&mut self, name: &str, values: &[String]) {
        match name.to_ascii_lowercase().as_str() {
            "search_path" => {
                let paths: Vec<String> = values.iter().filter(|s| !s.is_empty()).cloned().collect();
                if let Some(first) = paths.first() {
                    self.schema = first.clone();
                    self.search_path = paths;
                }
            }
            "branch" => {
                let val = match values {
                    [single] => std::borrow::Cow::Borrowed(single.as_str()),
                    _ => std::borrow::Cow::Owned(values.join(", ")),
                };
                self.branch = (!val.is_empty()).then(|| val.into_owned());
            }
            "as_of" => {
                if let [raw] = values
                    && let Ok(seq) = raw.parse::<u64>()
                {
                    self.as_of = Some(AsOfPoint::Generation(seq));
                }
            }
            other => {
                let val = match values {
                    [single] => single.clone(),
                    _ => values.join(", "),
                };
                self.params.insert(other.to_owned(), val);
            }
        }
    }
}

impl Default for RdbSessionContext {
    fn default() -> Self {
        Self {
            cluster: "default".into(),
            database: "postgres".into(),
            schema: "public".into(),
            user: "postgres".into(),
            tx_id: None,
            isolation: RdbIsolationLevel::ReadCommitted,
            read_only: false,
            as_of: None,
            branch: None,
            search_path: vec!["public".into()],
            params: BTreeMap::new(),
        }
    }
}

/// Transactional outbox message staged by `aws_sqs.send_message(...)` inside SQL MVCC tx.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RdbOutboxMessage {
    pub queue_url_or_arn: String,
    pub body: String,
    pub message_group_id: Option<String>,
    pub message_deduplication_id: Option<String>,
}

/// Role authentication metadata returned to `apps/gw-rdb` for SCRAM-SHA-256 and `rds_iam`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RdbRoleAuthInfo {
    pub role_name: String,
    pub can_login: bool,
    pub is_superuser: bool,
    pub has_rds_iam: bool,
    pub scram_verifier: Option<String>,
}

/// Metadata-only `Describe` result containing parameter OIDs and output column definitions.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RdbDescribeResp {
    pub param_oids: Vec<u32>,
    pub columns: Vec<RdbColumnMeta>,
}

/// Result of `BatchExecuteStatement`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RdbBatchExecuteResp {
    pub results: Vec<RdbQueryResult>,
}

/// Result of `BeginTransaction`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RdbBeginTxResp {
    pub tx_id: RdbTxId,
}

/// Result of `COPY ... TO STDOUT`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RdbCopyOutResp {
    pub payload: Vec<u8>,
    pub rows_exported: u64,
}

/// Single canonical declaration of `:7000` `/v1/rdb/*` operations shared across
/// `contracts::rdb`, `transport::ext_rpc::rdb`, and `transport::client::rdb`.
#[macro_export]
macro_rules! for_each_rdb_op {
    ($cb:ident) => {
        $cb! {
            DescribeStatement, describe_statement, $crate::rdb::PATH_RDB_DESCRIBE, P1, Other, session, opt_tx, Describe($crate::rdb::RdbDescribeResp) {
                session: $crate::rdb::RdbSessionContext = ref(&'a $crate::rdb::RdbSessionContext),
                sql: String = ref(&'a str),
                param_oids: Vec<u32> = ref(&'a [u32]),
            };
            ExecuteStatement, execute_statement_typed, $crate::rdb::PATH_RDB_EXECUTE, P1, Other, session, opt_tx, Query($crate::rdb::RdbQueryResult) {
                session: $crate::rdb::RdbSessionContext = ref(&'a $crate::rdb::RdbSessionContext),
                sql: String = ref(&'a str),
                params: Vec<$crate::rdb::RdbValue> = ref(&'a [$crate::rdb::RdbValue]),
                param_oids: Vec<u32> = ref(&'a [u32]),
                #[serde(default)]
                result_cap: Option<$crate::rdb::RdbResultCap> = val(Option<$crate::rdb::RdbResultCap>),
            };
            BatchExecute, batch_execute, $crate::rdb::PATH_RDB_BATCH, P1, Other, session, opt_tx, Batch($crate::rdb::RdbBatchExecuteResp) {
                session: $crate::rdb::RdbSessionContext = ref(&'a $crate::rdb::RdbSessionContext),
                sql: String = ref(&'a str),
                param_sets: Vec<Vec<$crate::rdb::RdbValue>> = ref(&'a [Vec<$crate::rdb::RdbValue>]),
            };
            BeginTx, begin_tx, $crate::rdb::PATH_RDB_BEGIN, P0, Control, session, no_tx, BeginTx($crate::rdb::RdbBeginTxResp) {
                session: $crate::rdb::RdbSessionContext = ref(&'a $crate::rdb::RdbSessionContext),
                isolation: $crate::rdb::RdbIsolationLevel = val($crate::rdb::RdbIsolationLevel),
                read_only: bool = val(bool),
            };
            CommitTx, commit_tx, $crate::rdb::PATH_RDB_COMMIT, P0, Other, session, tx_id, Ack(()) {
                session: $crate::rdb::RdbSessionContext = ref(&'a $crate::rdb::RdbSessionContext),
                tx_id: $crate::rdb::RdbTxId = val($crate::rdb::RdbTxId),
            };
            RollbackTx, rollback_tx, $crate::rdb::PATH_RDB_ROLLBACK, P0, Control, session, tx_id, Ack(()) {
                session: $crate::rdb::RdbSessionContext = ref(&'a $crate::rdb::RdbSessionContext),
                tx_id: $crate::rdb::RdbTxId = val($crate::rdb::RdbTxId),
            };
            CopyIn, copy_in, $crate::rdb::PATH_RDB_COPY_IN, P1, Other, session, opt_tx, Query($crate::rdb::RdbQueryResult) {
                session: $crate::rdb::RdbSessionContext = ref(&'a $crate::rdb::RdbSessionContext),
                sql: String = ref(&'a str),
                payload: Vec<u8> = ref(&'a [u8]),
            };
            CopyOut, copy_out, $crate::rdb::PATH_RDB_COPY_OUT, P1, Other, session, opt_tx, CopyOut($crate::rdb::RdbCopyOutResp) {
                session: $crate::rdb::RdbSessionContext = ref(&'a $crate::rdb::RdbSessionContext),
                sql: String = ref(&'a str),
            };
            GetRoleAuthInfo, get_role_auth_info, $crate::rdb::PATH_RDB_ROLE_INFO, P0, Control, cluster, no_tx, RoleAuthInfo($crate::rdb::RdbRoleAuthInfo) {
                cluster: String = ref(&'a str),
                role_name: String = ref(&'a str),
            };
        }
    };
}

macro_rules! define_rdb_request {
    ($(
        $var:ident, $method:ident, $path:path, $qos:ident, $class:ident, $shard:ident, $tx:ident,
        $resp_var:ident($resp_ty:ty)
        { $( $(#[$fmeta:meta])* $field:ident : $fty:ty = $mode:ident($aty:ty), )+ };
    )+) => {
        /// `:7000` `/v1/rdb/*` RPC request envelope.
        #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
        pub enum RdbRequest {
            $( $var { $( $(#[$fmeta])* $field: $fty, )+ }, )+
        }

        /// Borrowed outbound `:7000` `/v1/rdb/*` RPC request matching [`RdbRequest`] wire JSON.
        #[derive(Clone, Copy, Debug, Serialize)]
        pub enum RdbRequestRef<'a> {
            $( $var { $( $field: $aty, )+ }, )+
        }

        impl RdbRequest {
            /// Internal `:7000` `/v1/rdb/*` RPC route path for this request.
            pub const fn rpc_path(&self) -> &'static str {
                match self {
                    $( Self::$var { .. } => $path, )+
                }
            }
        }
    };
}
crate::for_each_rdb_op!(define_rdb_request);

/// `:7000` `/v1/rdb/*` RPC response envelope.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RdbResponse {
    Ack,
    Describe(RdbDescribeResp),
    Query(RdbQueryResult),
    Batch(RdbBatchExecuteResp),
    BeginTx(RdbBeginTxResp),
    CopyOut(RdbCopyOutResp),
    RoleAuthInfo(RdbRoleAuthInfo),
    RdbErr(RdbError),
}
