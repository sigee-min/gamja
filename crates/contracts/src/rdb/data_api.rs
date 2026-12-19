//! Canonical AWS `RDSDataService` wire payloads, error taxonomy, and `Field` codec
//! with single-authority union validation and base64 decoding.

use super::error::RdbErrorCode;
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use serde::{Deserialize, Serialize, ser::SerializeMap};

/// Canonical AWS `x-amzn-errortype` HTTP header name.
pub const AMZN_ERROR_TYPE: &str = "x-amzn-errortype";

macro_rules! data_api_error_kinds {
    ($($variant:ident => $status:literal),+ $(,)?) => {
        /// Canonical AWS RDS Data API error exception names (`x-amzn-errortype`).
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum DataApiErrorKind { $($variant,)+ }

        impl DataApiErrorKind {
            pub const fn aws_type(self) -> &'static str {
                match self { $(Self::$variant => stringify!($variant),)+ }
            }

            pub fn from_aws_type(raw: &str) -> Option<Self> {
                match raw { $(stringify!($variant) => Some(Self::$variant),)+ _ => None }
            }

            pub const fn http_status(self) -> u16 {
                match self { $(Self::$variant => $status,)+ }
            }
        }
    };
}

data_api_error_kinds! {
    BadRequestException => 400,
    AccessDeniedException => 403,
    NotFoundException => 404,
    ThrottlingException => 429,
    StatementTimeoutException => 400,
    DatabaseErrorException => 400,
    InternalServerErrorException => 500,
}

/// Extract a leading `[SQLSTATE]` prefix emitted by [`super::RdbError`]'s `Display` format.
pub fn parse_sqlstate_prefix(message: &str) -> Option<RdbErrorCode> {
    let (code, _) = message.strip_prefix('[')?.split_once(']')?;
    RdbErrorCode::from_sqlstate(code)
}

fn default_true() -> bool {
    true
}

/// `POST /Execute` (`ExecuteStatement`) request payload.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecuteStatementRequest {
    pub resource_arn: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_arn: Option<String>,
    pub sql: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parameters: Vec<SqlParameter>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transaction_id: Option<String>,
    #[serde(default = "default_true")]
    pub include_result_metadata: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub continue_after_timeout: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format_records_as: Option<String>,
}

/// Official AWS `ColumnMetadata` entry (tolerant of omitted optional fields on read).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ColumnMetadata {
    pub name: String,
    pub label: String,
    pub type_name: String,
    #[serde(rename = "type")]
    pub jdbc_type: i32,
    pub nullable: i32,
    pub array_base_column_type: i32,
    pub is_auto_increment: bool,
    pub is_case_sensitive: bool,
    pub is_currency: bool,
    pub is_signed: bool,
    pub precision: i32,
    pub scale: i32,
    pub schema_name: String,
    pub table_name: String,
}

/// `POST /Execute` (`ExecuteStatement`) response payload.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ExecuteStatementResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub column_metadata: Option<Vec<ColumnMetadata>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub records: Option<Vec<Vec<AwsField>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub formatted_records: Option<String>,
    pub number_of_records_updated: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub generated_fields: Option<Vec<AwsField>>,
}

/// `POST /BatchExecute` (`BatchExecuteStatement`) request payload.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BatchExecuteStatementRequest {
    pub resource_arn: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_arn: Option<String>,
    pub sql: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parameter_sets: Vec<Vec<SqlParameter>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transaction_id: Option<String>,
}

/// `POST /BeginTransaction` request payload.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BeginTransactionRequest {
    pub resource_arn: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_arn: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema: Option<String>,
}

/// `POST /CommitTransaction` request payload.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommitTransactionRequest {
    pub resource_arn: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_arn: Option<String>,
    pub transaction_id: String,
}

/// `POST /CommitTransaction` response payload.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommitTransactionResponse {
    pub transaction_status: String,
}

/// Official AWS RDS Data API `Field` tagged JSON union.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(try_from = "RawAwsField")]
pub enum AwsField {
    Null,
    Bool(bool),
    Long(i64),
    Double(f64),
    String(String),
    Blob(Vec<u8>),
    Array(AwsArrayValue),
}

/// Official AWS RDS Data API `ArrayValue` union.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AwsArrayValue {
    BooleanValues(Vec<bool>),
    LongValues(Vec<i64>),
    DoubleValues(Vec<f64>),
    StringValues(Vec<String>),
    ArrayValues(Vec<AwsArrayValue>),
}

/// Official AWS RDS Data API `SqlParameter`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SqlParameter {
    pub name: String,
    pub value: AwsField,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub type_hint: Option<String>,
}

/// Official AWS RDS Data API `UpdateResult`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateResult {
    #[serde(default)]
    pub generated_fields: Vec<AwsField>,
}

/// Official AWS RDS Data API `BatchExecuteStatement` response.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BatchExecuteStatementResponse {
    #[serde(default)]
    pub update_results: Vec<UpdateResult>,
}

/// Official AWS RDS Data API `BeginTransaction` response.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BeginTransactionResponse {
    pub transaction_id: String,
}

/// Official AWS RDS Data API `RollbackTransaction` request.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RollbackTransactionRequest {
    pub resource_arn: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_arn: Option<String>,
    pub transaction_id: String,
}

/// Official AWS RDS Data API `RollbackTransaction` response.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RollbackTransactionResponse {
    pub transaction_status: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawAwsField {
    is_null: Option<bool>,
    boolean_value: Option<bool>,
    long_value: Option<i64>,
    double_value: Option<f64>,
    string_value: Option<String>,
    blob_value: Option<String>,
    array_value: Option<AwsArrayValue>,
}

impl TryFrom<RawAwsField> for AwsField {
    type Error = &'static str;

    fn try_from(raw: RawAwsField) -> Result<Self, Self::Error> {
        let is_null = raw.is_null == Some(true);
        let tags = [
            is_null,
            raw.boolean_value.is_some(),
            raw.long_value.is_some(),
            raw.double_value.is_some(),
            raw.string_value.is_some(),
            raw.blob_value.is_some(),
            raw.array_value.is_some(),
        ]
        .into_iter()
        .filter(|&set| set)
        .count();
        match tags {
            0 => return Err("Field must specify exactly one value member"),
            1 => {}
            _ => return Err("Field specifies multiple contradictory value members"),
        }
        if is_null {
            Ok(Self::Null)
        } else if let Some(b) = raw.boolean_value {
            Ok(Self::Bool(b))
        } else if let Some(n) = raw.long_value {
            Ok(Self::Long(n))
        } else if let Some(f) = raw.double_value {
            Ok(Self::Double(f))
        } else if let Some(s) = raw.string_value {
            Ok(Self::String(s))
        } else if let Some(b64) = raw.blob_value {
            B64.decode(&b64)
                .map(Self::Blob)
                .map_err(|_| "invalid base64 blobValue")
        } else if let Some(arr) = raw.array_value {
            Ok(Self::Array(arr))
        } else {
            Err("Field must specify exactly one value member")
        }
    }
}

impl Serialize for AwsField {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(1))?;
        match self {
            Self::Null => map.serialize_entry("isNull", &true)?,
            Self::Bool(b) => map.serialize_entry("booleanValue", b)?,
            Self::Long(n) => map.serialize_entry("longValue", n)?,
            Self::Double(f) => map.serialize_entry("doubleValue", f)?,
            Self::String(s) => map.serialize_entry("stringValue", s)?,
            Self::Blob(bytes) => map.serialize_entry("blobValue", &B64.encode(bytes))?,
            Self::Array(arr) => map.serialize_entry("arrayValue", arr)?,
        }
        map.end()
    }
}
