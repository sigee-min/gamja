//! PostgreSQL-compatible SQLSTATE error codes and structured [`RdbError`].

use model::Error;
use serde::{Deserialize, Serialize};
use std::fmt;

macro_rules! define_rdb_error_codes {
    ($($variant:ident => $code:literal, $doc:literal,)+) => {
        /// Canonical PostgreSQL SQLSTATE classifications surfaced by `gamja-rdb`.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
        pub enum RdbErrorCode {
            $(
                #[doc = concat!("`", $code, "` — ", $doc)]
                $variant,
            )+
        }

        impl RdbErrorCode {
            /// Exact 5-character PostgreSQL SQLSTATE code string.
            pub const fn sqlstate(self) -> &'static str {
                match self {
                    $(Self::$variant => $code,)+
                }
            }

            /// Parse a 5-character SQLSTATE code string back into [`RdbErrorCode`].
            pub fn from_sqlstate(code: &str) -> Option<Self> {
                match code {
                    $($code => Some(Self::$variant),)+
                    _ => None,
                }
            }
        }
    };
}

define_rdb_error_codes! {
    UniqueViolation => "23505", "unique_violation",
    NotNullViolation => "23502", "not_null_violation",
    ForeignKeyViolation => "23503", "foreign_key_violation",
    CheckViolation => "23514", "check_violation",
    UndefinedTable => "42P01", "undefined_table",
    DuplicateCursor => "42P03", "duplicate_cursor",
    DuplicateDatabase => "42P04", "duplicate_database",
    DuplicatePreparedStatement => "42P05", "duplicate_prepared_statement",
    DuplicateSchema => "42P06", "duplicate_schema",
    DuplicateTable => "42P07", "duplicate_table",
    UndefinedColumn => "42703", "undefined_column",
    UndefinedObject => "42704", "undefined_object",
    DuplicateObject => "42710", "duplicate_object",
    DuplicateAlias => "42712", "duplicate_alias",
    SyntaxError => "42601", "syntax_error",
    DatatypeMismatch => "42804", "datatype_mismatch",
    UndefinedFunction => "42883", "undefined_function",
    InvalidPassword => "28P01", "invalid_password",
    InvalidAuthorization => "28000", "invalid_authorization_specification",
    SerializationFailure => "40001", "serialization_failure",
    DeadlockDetected => "40P01", "deadlock_detected",
    InvalidTextRepresentation => "22P02", "invalid_text_representation",
    DivisionByZero => "22012", "division_by_zero",
    InFailedSqlTransaction => "25P02", "in_failed_sql_transaction",
    ReadOnlySqlTransaction => "25006", "read_only_sql_transaction",
    InvalidCatalogName => "3D000", "invalid_catalog_name",
    InvalidSchemaName => "3F000", "invalid_schema_name",
    FeatureNotSupported => "0A000", "feature_not_supported",
    OutOfMemory => "53200", "out_of_memory",
    InternalError => "XX000", "internal_error",
    QueryCanceled => "57014", "query_canceled",
    ActiveSqlTransaction => "25001", "active_sql_transaction",
    DependentObjectsStillExist => "2BP01", "dependent_objects_still_exist",
    InvalidRowCountInLimitClause => "2201W", "invalid_row_count_in_limit_clause",
    InvalidRowCountInResultOffsetClause => "2201X", "invalid_row_count_in_result_offset_clause",
    NumericValueOutOfRange => "22003", "numeric_value_out_of_range",
    InvalidEscapeSequence => "22025", "invalid_escape_sequence",
    InvalidTableDefinition => "42P16", "invalid_table_definition",
    DuplicateColumn => "42701", "duplicate_column",
    GroupingError => "42803", "grouping_error",
    CardinalityViolation => "21000", "cardinality_violation",
}

/// Structured PostgreSQL-compatible error returned by [`super::RdbPort`] and `crates/rdb`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RdbError {
    pub code: RdbErrorCode,
    pub message: String,
    pub detail: Option<String>,
    pub hint: Option<String>,
}

impl RdbError {
    pub fn read_only_transaction() -> Self {
        Self::new(
            RdbErrorCode::ReadOnlySqlTransaction,
            "cannot execute write statement in a read-only transaction",
        )
    }

    pub fn new(code: RdbErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            detail: None,
            hint: None,
        }
    }

    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    pub const fn sqlstate(&self) -> &'static str {
        self.code.sqlstate()
    }

    pub fn syntax(msg: impl Into<String>) -> Self {
        Self::new(RdbErrorCode::SyntaxError, msg)
    }

    pub fn unique_violation(msg: impl Into<String>) -> Self {
        Self::new(RdbErrorCode::UniqueViolation, msg)
    }

    pub fn not_null_violation(msg: impl Into<String>) -> Self {
        Self::new(RdbErrorCode::NotNullViolation, msg)
    }

    pub fn foreign_key_violation(msg: impl Into<String>) -> Self {
        Self::new(RdbErrorCode::ForeignKeyViolation, msg)
    }

    pub fn check_violation(msg: impl Into<String>) -> Self {
        Self::new(RdbErrorCode::CheckViolation, msg)
    }

    pub fn undefined_table(msg: impl Into<String>) -> Self {
        Self::new(RdbErrorCode::UndefinedTable, msg)
    }

    pub fn undefined_column(msg: impl Into<String>) -> Self {
        Self::new(RdbErrorCode::UndefinedColumn, msg)
    }

    pub fn grouping_error(msg: impl Into<String>) -> Self {
        Self::new(RdbErrorCode::GroupingError, msg)
    }

    pub fn undefined_object(msg: impl Into<String>) -> Self {
        Self::new(RdbErrorCode::UndefinedObject, msg)
    }

    pub fn duplicate_object(msg: impl Into<String>) -> Self {
        Self::new(RdbErrorCode::DuplicateObject, msg)
    }

    pub fn serialization_failure(msg: impl Into<String>) -> Self {
        Self::new(RdbErrorCode::SerializationFailure, msg)
    }

    pub fn invalid_text_rep(msg: impl Into<String>) -> Self {
        Self::new(RdbErrorCode::InvalidTextRepresentation, msg)
    }

    pub fn datatype_mismatch(msg: impl Into<String>) -> Self {
        Self::new(RdbErrorCode::DatatypeMismatch, msg)
    }

    pub fn feature_not_supported(msg: impl Into<String>) -> Self {
        Self::new(RdbErrorCode::FeatureNotSupported, msg)
    }

    pub fn out_of_memory(msg: impl Into<String>) -> Self {
        Self::new(RdbErrorCode::OutOfMemory, msg)
    }

    pub fn internal(msg: impl Into<String>) -> Self {
        Self::new(RdbErrorCode::InternalError, msg)
    }

    pub fn from_model_error(err: Error) -> Self {
        match err {
            Error::Unauthorized => Self::new(RdbErrorCode::InvalidAuthorization, err.to_string()),
            Error::Conflict(msg) => Self::serialization_failure(msg.to_string()),
            Error::NotFound => Self::undefined_object("requested RDB object not found"),
            Error::InvalidArgument(msg) => Self::invalid_text_rep(msg.to_string()),
            other => Self::internal(other.to_string()),
        }
    }
}

impl From<Error> for RdbError {
    fn from(err: Error) -> Self {
        Self::from_model_error(err)
    }
}

impl fmt::Display for RdbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}", self.code.sqlstate(), self.message)
    }
}

impl std::error::Error for RdbError {}

pub type RdbResult<T> = std::result::Result<T, RdbError>;

#[cfg(test)]
mod tests {
    use super::RdbErrorCode as E;
    use std::collections::HashSet;

    const ORACLE: &str = "UniqueViolation:23505,NotNullViolation:23502,ForeignKeyViolation:23503,\
CheckViolation:23514,UndefinedTable:42P01,DuplicateCursor:42P03,DuplicateDatabase:42P04,\
DuplicatePreparedStatement:42P05,DuplicateSchema:42P06,DuplicateTable:42P07,\
UndefinedColumn:42703,UndefinedObject:42704,DuplicateObject:42710,DuplicateAlias:42712,\
SyntaxError:42601,DatatypeMismatch:42804,UndefinedFunction:42883,InvalidPassword:28P01,\
InvalidAuthorization:28000,SerializationFailure:40001,DeadlockDetected:40P01,\
InvalidTextRepresentation:22P02,DivisionByZero:22012,InFailedSqlTransaction:25P02,\
ReadOnlySqlTransaction:25006,InvalidCatalogName:3D000,InvalidSchemaName:3F000,\
FeatureNotSupported:0A000,OutOfMemory:53200,InternalError:XX000,QueryCanceled:57014,\
ActiveSqlTransaction:25001,DependentObjectsStillExist:2BP01,\
InvalidRowCountInLimitClause:2201W,InvalidRowCountInResultOffsetClause:2201X,\
NumericValueOutOfRange:22003,InvalidEscapeSequence:22025,InvalidTableDefinition:42P16,\
DuplicateColumn:42701,GroupingError:42803,CardinalityViolation:21000";

    #[test]
    fn sqlstate_oracle_order_and_serde_contract() {
        const FWD: &str = E::UniqueViolation.sqlstate();
        assert_eq!(FWD, "23505");
        let mut seen = HashSet::new();
        let rows: Vec<_> = ORACLE
            .split(',')
            .map(|r| r.split_once(':').unwrap())
            .collect();
        assert_eq!(rows.len(), 41);
        for (i, (name, st)) in rows.into_iter().enumerate() {
            assert!(seen.insert(st), "duplicate {st}");
            let json = format!("\"{name}\"");
            let code: E = serde_json::from_str(&json).unwrap();
            assert_eq!(code as usize, i);
            assert_eq!(code.sqlstate(), st);
            assert_eq!(E::from_sqlstate(st), Some(code));
            assert_eq!(serde_json::to_string(&code).unwrap(), json);
        }
        assert_eq!(E::from_sqlstate("00000"), None);
    }
}
