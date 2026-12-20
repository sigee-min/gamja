//! PostgreSQL-compatible SQLSTATE error codes and structured [`RdbError`].

use model::Error;
use serde::{Deserialize, Serialize};
use std::fmt;

/// Canonical PostgreSQL SQLSTATE classifications surfaced by `gamja-rdb`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RdbErrorCode {
    /// `23505` — unique_violation
    UniqueViolation,
    /// `23502` — not_null_violation
    NotNullViolation,
    /// `23503` — foreign_key_violation
    ForeignKeyViolation,
    /// `23514` — check_violation
    CheckViolation,
    /// `42P01` — undefined_table
    UndefinedTable,
    /// `42P03` — duplicate_cursor
    DuplicateCursor,
    /// `42P04` — duplicate_database
    DuplicateDatabase,
    /// `42P05` — duplicate_prepared_statement
    DuplicatePreparedStatement,
    /// `42P06` — duplicate_schema
    DuplicateSchema,
    /// `42P07` — duplicate_table
    DuplicateTable,
    /// `42703` — undefined_column
    UndefinedColumn,
    /// `42704` — undefined_object
    UndefinedObject,
    /// `42710` — duplicate_object
    DuplicateObject,
    /// `42712` — duplicate_alias
    DuplicateAlias,
    /// `42601` — syntax_error
    SyntaxError,
    /// `42804` — datatype_mismatch
    DatatypeMismatch,
    /// `42883` — undefined_function
    UndefinedFunction,
    /// `28P01` — invalid_password
    InvalidPassword,
    /// `28000` — invalid_authorization_specification
    InvalidAuthorization,
    /// `40001` — serialization_failure
    SerializationFailure,
    /// `40P01` — deadlock_detected
    DeadlockDetected,
    /// `22P02` — invalid_text_representation
    InvalidTextRepresentation,
    /// `22012` — division_by_zero
    DivisionByZero,
    /// `25P02` — in_failed_sql_transaction
    InFailedSqlTransaction,
    /// `25006` — read_only_sql_transaction
    ReadOnlySqlTransaction,
    /// `3D000` — invalid_catalog_name
    InvalidCatalogName,
    /// `3F000` — invalid_schema_name
    InvalidSchemaName,
    /// `0A000` — feature_not_supported
    FeatureNotSupported,
    /// `53200` — out_of_memory
    OutOfMemory,
    /// `XX000` — internal_error
    InternalError,
    /// `57014` — query_canceled
    QueryCanceled,
    /// `25001` — active_sql_transaction
    ActiveSqlTransaction,
    /// `2BP01` — dependent_objects_still_exist
    DependentObjectsStillExist,
    /// `2201W` — invalid_row_count_in_limit_clause
    InvalidRowCountInLimitClause,
    /// `2201X` — invalid_row_count_in_result_offset_clause
    InvalidRowCountInResultOffsetClause,
    /// `22003` — numeric_value_out_of_range
    NumericValueOutOfRange,
    /// `22025` — invalid_escape_sequence
    InvalidEscapeSequence,
    /// `42P16` — invalid_table_definition
    InvalidTableDefinition,
    /// `42701` — duplicate_column
    DuplicateColumn,
    /// `42803` — grouping_error
    GroupingError,
    /// `21000` — cardinality_violation
    CardinalityViolation,
}

impl RdbErrorCode {
    /// Exact 5-character PostgreSQL SQLSTATE code string.
    pub const fn sqlstate(self) -> &'static str {
        match self {
            Self::UniqueViolation => "23505",
            Self::NotNullViolation => "23502",
            Self::ForeignKeyViolation => "23503",
            Self::CheckViolation => "23514",
            Self::UndefinedTable => "42P01",
            Self::DuplicateCursor => "42P03",
            Self::DuplicateDatabase => "42P04",
            Self::DuplicatePreparedStatement => "42P05",
            Self::DuplicateSchema => "42P06",
            Self::DuplicateTable => "42P07",
            Self::UndefinedColumn => "42703",
            Self::UndefinedObject => "42704",
            Self::DuplicateObject => "42710",
            Self::DuplicateAlias => "42712",
            Self::SyntaxError => "42601",
            Self::DatatypeMismatch => "42804",
            Self::UndefinedFunction => "42883",
            Self::InvalidPassword => "28P01",
            Self::InvalidAuthorization => "28000",
            Self::SerializationFailure => "40001",
            Self::DeadlockDetected => "40P01",
            Self::InvalidTextRepresentation => "22P02",
            Self::DivisionByZero => "22012",
            Self::InFailedSqlTransaction => "25P02",
            Self::ReadOnlySqlTransaction => "25006",
            Self::InvalidCatalogName => "3D000",
            Self::InvalidSchemaName => "3F000",
            Self::FeatureNotSupported => "0A000",
            Self::OutOfMemory => "53200",
            Self::InternalError => "XX000",
            Self::QueryCanceled => "57014",
            Self::ActiveSqlTransaction => "25001",
            Self::DependentObjectsStillExist => "2BP01",
            Self::InvalidRowCountInLimitClause => "2201W",
            Self::InvalidRowCountInResultOffsetClause => "2201X",
            Self::NumericValueOutOfRange => "22003",
            Self::InvalidEscapeSequence => "22025",
            Self::InvalidTableDefinition => "42P16",
            Self::DuplicateColumn => "42701",
            Self::GroupingError => "42803",
            Self::CardinalityViolation => "21000",
        }
    }

    /// Parse a 5-character SQLSTATE code string back into [`RdbErrorCode`].
    pub fn from_sqlstate(code: &str) -> Option<Self> {
        match code {
            "23505" => Some(Self::UniqueViolation),
            "23502" => Some(Self::NotNullViolation),
            "23503" => Some(Self::ForeignKeyViolation),
            "23514" => Some(Self::CheckViolation),
            "42P01" => Some(Self::UndefinedTable),
            "42P03" => Some(Self::DuplicateCursor),
            "42P04" => Some(Self::DuplicateDatabase),
            "42P05" => Some(Self::DuplicatePreparedStatement),
            "42P06" => Some(Self::DuplicateSchema),
            "42P07" => Some(Self::DuplicateTable),
            "42703" => Some(Self::UndefinedColumn),
            "42704" => Some(Self::UndefinedObject),
            "42710" => Some(Self::DuplicateObject),
            "42712" => Some(Self::DuplicateAlias),
            "42601" => Some(Self::SyntaxError),
            "42804" => Some(Self::DatatypeMismatch),
            "42883" => Some(Self::UndefinedFunction),
            "28P01" => Some(Self::InvalidPassword),
            "28000" => Some(Self::InvalidAuthorization),
            "40001" => Some(Self::SerializationFailure),
            "40P01" => Some(Self::DeadlockDetected),
            "22P02" => Some(Self::InvalidTextRepresentation),
            "22012" => Some(Self::DivisionByZero),
            "25P02" => Some(Self::InFailedSqlTransaction),
            "25006" => Some(Self::ReadOnlySqlTransaction),
            "3D000" => Some(Self::InvalidCatalogName),
            "3F000" => Some(Self::InvalidSchemaName),
            "0A000" => Some(Self::FeatureNotSupported),
            "53200" => Some(Self::OutOfMemory),
            "XX000" => Some(Self::InternalError),
            "57014" => Some(Self::QueryCanceled),
            "25001" => Some(Self::ActiveSqlTransaction),
            "2BP01" => Some(Self::DependentObjectsStillExist),
            "2201W" => Some(Self::InvalidRowCountInLimitClause),
            "2201X" => Some(Self::InvalidRowCountInResultOffsetClause),
            "22003" => Some(Self::NumericValueOutOfRange),
            "22025" => Some(Self::InvalidEscapeSequence),
            "42P16" => Some(Self::InvalidTableDefinition),
            "42701" => Some(Self::DuplicateColumn),
            "42803" => Some(Self::GroupingError),
            "21000" => Some(Self::CardinalityViolation),
            _ => None,
        }
    }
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
