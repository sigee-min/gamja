//! AWS Lambda identifier, limit, and ARN validation.

use super::{
    error::{FunctionError, FunctionResult},
    types::SupportedRuntime,
};
use crate::{ports::RuntimePolicyConfig, record::VersionRef};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::Bytes;
use contracts::{
    authz::{Arn, canonical_role_key, normalize_account_to_namespace, parse_arn},
    validation::{validate_bucket_name, validate_object_key},
};
use std::{collections::BTreeMap, fmt};

/// Maximum decoded ZIP bundle accepted by direct upload.
pub const MAX_ZIP_BYTES: usize = 50 * 1024 * 1024;
/// Maximum payload bytes for asynchronous (`InvocationType=Event`) invocations (256 KiB).
pub const MAX_ASYNC_PAYLOAD_BYTES: usize = 262_144;
/// Maximum `X-Amz-Log-Result` tail before base64 encoding.
pub const MAX_LOG_TAIL_BYTES: usize = 4 * 1024;
/// Maximum combined environment variable key and value bytes.
pub const MAX_ENVIRONMENT_BYTES: usize = 4 * 1024;
/// Maximum tags per function.
pub const MAX_TAGS: usize = 50;
/// Maximum records returned in one list page, whatever `MaxItems` asks for.
pub const MAX_PAGE_ITEMS: usize = 50;
pub const MIN_MEMORY_MB: u32 = 128;
pub const DEFAULT_MEMORY_MB: u32 = 128;
pub const DEFAULT_TIMEOUT_SECS: u32 = 3;

const MAX_FUNCTION_NAME_LEN: usize = 64;
const MAX_ALIAS_NAME_LEN: usize = 128;
const MAX_HANDLER_LEN: usize = 128;
const MAX_DESCRIPTION_CHARS: usize = 256;
const MAX_LIST_MAX_ITEMS: usize = 10_000;
const ZIP_LOCAL_HEADER: &[u8] = b"PK\x03\x04";

/// Environment keys Lambda owns; functions cannot override them.
const RESERVED_ENVIRONMENT_KEYS: &[&str] = &[
    "_HANDLER",
    "_X_AMZN_TRACE_ID",
    "AWS_ACCESS_KEY",
    "AWS_ACCESS_KEY_ID",
    "AWS_DEFAULT_REGION",
    "AWS_EXECUTION_ENV",
    "AWS_LAMBDA_FUNCTION_MEMORY_SIZE",
    "AWS_LAMBDA_FUNCTION_NAME",
    "AWS_LAMBDA_FUNCTION_VERSION",
    "AWS_LAMBDA_INITIALIZATION_TYPE",
    "AWS_LAMBDA_LOG_GROUP_NAME",
    "AWS_LAMBDA_LOG_STREAM_NAME",
    "AWS_LAMBDA_RUNTIME_API",
    "AWS_REGION",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "LAMBDA_RUNTIME_DIR",
    "LAMBDA_TASK_ROOT",
];

/// Version or alias selector from `?Qualifier=` or a qualified function name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Qualifier {
    Version(VersionRef),
    Alias(String),
}

impl Qualifier {
    pub fn parse(raw: &str) -> FunctionResult<Self> {
        if raw.starts_with('$') || raw.bytes().all(|b| b.is_ascii_digit()) {
            return raw.parse().map(Self::Version);
        }
        validate_alias_name(raw)?;
        Ok(Self::Alias(raw.to_owned()))
    }
}

impl fmt::Display for Qualifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Version(version) => version.fmt(f),
            Self::Alias(alias) => f.write_str(alias),
        }
    }
}

/// Function addressed by a request, within the caller's region and namespace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FunctionTarget {
    pub name: String,
    pub qualifier: Option<Qualifier>,
}

/// `module.export` handler split into its bundle module path and exported binding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HandlerRef<'a> {
    /// Bundle-relative module path without extension, e.g. `src/index`.
    pub module: &'a str,
    /// Exported binding, possibly nested, e.g. `handler` or `api.handler`.
    pub export: &'a str,
}

fn is_name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')
}

pub fn validate_function_name(name: &str) -> FunctionResult<()> {
    if name.is_empty() || name.len() > MAX_FUNCTION_NAME_LEN || !name.bytes().all(is_name_byte) {
        return Err(FunctionError::invalid(
            "Value at 'functionName' failed to satisfy constraint: Member must satisfy regular expression pattern: [a-zA-Z0-9-_]{1,64}",
        ));
    }
    Ok(())
}

pub fn validate_alias_name(name: &str) -> FunctionResult<()> {
    if name.is_empty()
        || name.len() > MAX_ALIAS_NAME_LEN
        || !name.bytes().all(is_name_byte)
        || name.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(FunctionError::invalid(
            "Value at 'name' failed to satisfy constraint: Member must satisfy regular expression pattern: (?!^[0-9]+$)([a-zA-Z0-9-_]{1,128})",
        ));
    }
    Ok(())
}

/// Canonical function [`Arn`] for `name[:qualifier]`, built by `contracts::authz::Arn::function`.
///
/// Internal authorization and storage use [`Arn::to_gamja_arn`]; AWS Lambda wire fields
/// (`FunctionArn`, `AliasArn`, `invokedFunctionArn`) use [`Arn::to_aws_arn`].
pub fn function_arn(
    region: &str,
    namespace: &str,
    name: &str,
    qualifier: Option<&dyn fmt::Display>,
) -> Arn {
    let qualifier = qualifier.map(ToString::to_string);
    Arn::function(region, namespace, name, qualifier.as_deref())
}

/// Parse a `FunctionName` parameter: `name`, `account:function:name`, or a full ARN, each with an
/// optional `:qualifier`. References outside the caller's region or namespace are rejected.
pub fn parse_function_target(
    raw: &str,
    region: &str,
    namespace: &str,
) -> FunctionResult<FunctionTarget> {
    let tail = if raw.starts_with("arn:") {
        // `parse_arn` is the only ARN authority: it accepts both `arn:gamja:function:` and
        // `arn:aws:lambda:`; anything unparseable or non-function fails closed.
        let arn = parse_arn(raw)?;
        if arn.canonical_service() != "function" {
            return Err(FunctionError::invalid("Expected a Lambda function ARN"));
        }
        if arn.region != region {
            return Err(FunctionError::ResourceNotFound(format!(
                "Functions from '{}' are not reachable in this region ('{region}')",
                arn.region
            )));
        }
        require_namespace(&arn.namespace, namespace)?;
        arn.resource
            .strip_prefix("function:")
            .ok_or_else(|| FunctionError::invalid("Expected a Lambda function ARN"))?
            .to_owned()
    } else if let Some((account, tail)) = raw.split_once(":function:") {
        require_namespace(normalize_account_to_namespace(account), namespace)?;
        tail.to_owned()
    } else {
        raw.to_owned()
    };
    let (name, qualifier) = match tail.split_once(':') {
        Some((name, qualifier)) => (name, Some(Qualifier::parse(qualifier)?)),
        None => (tail.as_str(), None),
    };
    validate_function_name(name)?;
    Ok(FunctionTarget {
        name: name.to_owned(),
        qualifier,
    })
}

fn require_namespace(actual: &str, expected: &str) -> FunctionResult<()> {
    if actual != expected {
        return Err(FunctionError::AccessDenied(
            "Cross-account function access is not allowed".into(),
        ));
    }
    Ok(())
}

/// Validate an execution role ARN. Only roles in the caller's namespace can be passed.
pub fn validate_role_arn(role_arn: &str, namespace: &str) -> FunctionResult<()> {
    let (role_namespace, _) = canonical_role_key(role_arn)?;
    if role_namespace != namespace {
        return Err(FunctionError::AccessDenied(
            "Cross-account pass role is not allowed".into(),
        ));
    }
    Ok(())
}

/// Parse `module.export`. The module path is bundle-relative and cannot traverse upward.
pub fn parse_handler(handler: &str) -> FunctionResult<HandlerRef<'_>> {
    let invalid = || {
        FunctionError::invalid(
            "Value at 'handler' failed to satisfy constraint: Member must be '<module>.<export>'",
        )
    };
    if handler.len() > MAX_HANDLER_LEN {
        return Err(invalid());
    }
    let file_start = handler.rfind('/').map_or(0, |slash| slash + 1);
    let dot = handler[file_start..].find('.').ok_or_else(invalid)? + file_start;
    let (module, export) = (&handler[..dot], &handler[dot + 1..]);
    let module_ok = module
        .split('/')
        .all(|seg| !seg.is_empty() && seg.bytes().all(is_name_byte));
    let export_ok = export.split('.').all(|seg| {
        !seg.is_empty()
            && !seg.as_bytes()[0].is_ascii_digit()
            && seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$'))
    });
    if !module_ok || !export_ok {
        return Err(invalid());
    }
    Ok(HandlerRef { module, export })
}

pub fn validate_memory(memory_mb: u32, policy: &RuntimePolicyConfig) -> FunctionResult<()> {
    if !(MIN_MEMORY_MB..=policy.max_memory_mb).contains(&memory_mb) {
        return Err(FunctionError::invalid(format!(
            "'MemorySize' value failed to satisfy constraint: Member must be between {MIN_MEMORY_MB} and {}",
            policy.max_memory_mb
        )));
    }
    Ok(())
}

pub fn validate_timeout(timeout_secs: u32, policy: &RuntimePolicyConfig) -> FunctionResult<()> {
    if timeout_secs == 0 || u64::from(timeout_secs) > policy.max_timeout_seconds {
        return Err(FunctionError::invalid(format!(
            "'Timeout' value failed to satisfy constraint: Member must be between 1 and {}",
            policy.max_timeout_seconds
        )));
    }
    Ok(())
}

pub fn validate_description(description: &str) -> FunctionResult<()> {
    if description.chars().count() > MAX_DESCRIPTION_CHARS {
        return Err(FunctionError::invalid(
            "Value at 'description' failed to satisfy constraint: Member must have length less than or equal to 256",
        ));
    }
    Ok(())
}

pub fn parse_runtime(raw: &str) -> FunctionResult<SupportedRuntime> {
    SupportedRuntime::parse(raw).ok_or_else(|| {
        FunctionError::invalid(format!(
            "Value at 'runtime' failed to satisfy constraint: Member must satisfy enum value set: [{}]",
            SupportedRuntime::ALL.map(SupportedRuntime::as_str).join(", ")
        ))
    })
}

pub fn validate_environment(variables: &BTreeMap<String, String>) -> FunctionResult<()> {
    let mut total = 0;
    for (key, value) in variables {
        total = validate_variable_key(total, key)?;
        total = validate_variable_value(total, value)?;
    }
    Ok(())
}

pub(super) fn environment_too_large() -> FunctionError {
    FunctionError::invalid(format!(
        "Lambda was unable to configure your environment variables because the environment variables you have provided exceeded the {MAX_ENVIRONMENT_BYTES} byte limit"
    ))
}

fn environment_bytes(total: usize, added: usize) -> FunctionResult<usize> {
    let total = total.saturating_add(added);
    if total > MAX_ENVIRONMENT_BYTES {
        return Err(environment_too_large());
    }
    Ok(total)
}

pub(super) fn validate_variable_key(total: usize, key: &str) -> FunctionResult<usize> {
    let total = environment_bytes(total, key.len())?;
    if RESERVED_ENVIRONMENT_KEYS.contains(&key) {
        return Err(FunctionError::invalid(format!(
            "Lambda was unable to configure your environment variables because the environment variables you have provided contains reserved keys that are currently not supported for modification. Reserved keys used in this request: {key}"
        )));
    }
    let bytes = key.as_bytes();
    if bytes.len() < 2
        || !bytes[0].is_ascii_alphabetic()
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
    {
        return Err(FunctionError::invalid(
            "Value at 'environment.variables' failed to satisfy constraint: Map keys must satisfy regular expression pattern: [a-zA-Z]([a-zA-Z0-9_])+",
        ));
    }
    Ok(total)
}

pub(super) fn validate_variable_value(total: usize, value: &str) -> FunctionResult<usize> {
    let total = environment_bytes(total, value.len())?;
    if value.contains('\0') {
        return Err(FunctionError::invalid(
            "Environment variable values cannot contain NUL",
        ));
    }
    Ok(total)
}

pub(crate) fn validate_tag_count(count: usize) -> FunctionResult<()> {
    if count > MAX_TAGS {
        return Err(FunctionError::invalid(format!(
            "A function can have at most {MAX_TAGS} tags"
        )));
    }
    Ok(())
}

pub fn validate_tags(tags: &BTreeMap<String, String>) -> FunctionResult<()> {
    validate_tag_count(tags.len())?;
    for (key, value) in tags {
        validate_tag_key(key)?;
        validate_tag_value(value)?;
    }
    Ok(())
}

pub(super) const TAG_KEY_CHARS: usize = 128;
pub(super) const TAG_VALUE_CHARS: usize = 256;

pub(super) fn invalid_tag() -> FunctionError {
    FunctionError::invalid(
        "Tag keys must be 1-128 characters without the reserved 'aws:' prefix, and tag values at most 256 characters",
    )
}

fn validate_tag_chars(chars: impl Iterator<Item = char>, limit: usize) -> FunctionResult<()> {
    if chars
        .enumerate()
        .any(|(index, ch)| index == limit || ch.is_control())
    {
        return Err(invalid_tag());
    }
    Ok(())
}

pub(super) fn validate_tag_key(key: &str) -> FunctionResult<()> {
    if key.is_empty()
        || key
            .get(..4)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("aws:"))
    {
        return Err(invalid_tag());
    }
    validate_tag_chars(key.chars(), TAG_KEY_CHARS)
}

pub(super) fn validate_tag_value(value: &str) -> FunctionResult<()> {
    validate_tag_chars(value.chars(), TAG_VALUE_CHARS)
}

/// Validated deployment code source from `CreateFunction` or `UpdateFunctionCode`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CodeSource {
    ZipFile(String),
    S3Object { bucket: String, key: String },
}

/// Validate mutual exclusivity and constraints for `ZipFile` vs. `S3Bucket` + `S3Key`.
pub(super) fn validate_code_source(
    body: Bytes,
    zip_file: Option<super::wire::ZipSpan>,
    s3_bucket: Option<String>,
    s3_key: Option<String>,
    s3_object_version: Option<String>,
) -> FunctionResult<CodeSource> {
    if let Some(version) = s3_object_version.as_deref()
        && version != "null"
    {
        return Err(FunctionError::invalid(
            "S3ObjectVersion is not supported because S3 object versioning is not enabled",
        ));
    }
    let has_s3_field = s3_bucket.is_some() || s3_key.is_some() || s3_object_version.is_some();
    match (zip_file, s3_bucket, s3_key) {
        (Some(zip), None, None) if !has_s3_field => Ok(CodeSource::ZipFile(zip.extract(body)?)),
        (Some(_), _, _) => Err(FunctionError::invalid(
            "Provide either 'ZipFile' or both 'S3Bucket' and 'S3Key', not both",
        )),
        (None, Some(bucket), Some(key)) => {
            validate_bucket_name(&bucket).map_err(|_| {
                FunctionError::invalid(
                    "Value at 's3Bucket' failed to satisfy constraint: Invalid S3 bucket name",
                )
            })?;
            if key.starts_with('/') || validate_object_key(&key).is_err() {
                return Err(FunctionError::invalid(
                    "Value at 's3Key' failed to satisfy constraint: Invalid S3 object key",
                ));
            }
            Ok(CodeSource::S3Object { bucket, key })
        }
        (None, Some(_), None) | (None, None, Some(_)) => Err(FunctionError::invalid(
            "Both 'S3Bucket' and 'S3Key' must be provided when loading code from S3",
        )),
        (None, None, None) => Err(FunctionError::invalid(
            "Provide either 'ZipFile' or both 'S3Bucket' and 'S3Key'",
        )),
    }
}

/// Validate raw ZIP bundle bytes against [`MAX_ZIP_BYTES`] and the ZIP local header signature.
pub fn validate_zip_bytes(bytes: Bytes) -> FunctionResult<Bytes> {
    if bytes.len() > MAX_ZIP_BYTES {
        return Err(FunctionError::RequestTooLarge(format!(
            "Zipped size must be smaller than {MAX_ZIP_BYTES} bytes"
        )));
    }
    if !bytes.starts_with(ZIP_LOCAL_HEADER) {
        return Err(FunctionError::invalid(
            "Could not unzip uploaded file. Please check your file, then try to upload again.",
        ));
    }
    Ok(bytes)
}

/// Maximum base64-encoded length that can represent [`MAX_ZIP_BYTES`].
pub const MAX_ENCODED_ZIP_BYTES: usize = MAX_ZIP_BYTES.div_ceil(3) * 4;

fn zip_too_large_err() -> FunctionError {
    FunctionError::RequestTooLarge(format!(
        "Zipped size must be smaller than {MAX_ZIP_BYTES} bytes"
    ))
}

/// Decode a base64 `ZipFile` in place without allocating a second full-size buffer,
/// rejecting oversized inputs before decoding and enforcing [`MAX_ZIP_BYTES`] during decode.
pub fn decode_zip_file(encoded: String) -> FunctionResult<Bytes> {
    let mut buf = encoded.into_bytes();
    let total_len = buf.len();
    if total_len > MAX_ENCODED_ZIP_BYTES {
        return Err(zip_too_large_err());
    }
    if !total_len.is_multiple_of(4) {
        return Err(FunctionError::invalid("'ZipFile' must be base64-encoded"));
    }

    const CHUNK_ENCODED: usize = 4 * 1024;
    let mut scratch = [0u8; CHUNK_ENCODED];
    let mut read_pos = 0usize;
    let mut write_pos = 0usize;

    while read_pos < total_len {
        let chunk_len = (total_len - read_pos).min(CHUNK_ENCODED);
        let is_last = read_pos + chunk_len == total_len;
        scratch[..chunk_len].copy_from_slice(&buf[read_pos..read_pos + chunk_len]);
        if !is_last && scratch[..chunk_len].contains(&b'=') {
            return Err(FunctionError::invalid("'ZipFile' must be base64-encoded"));
        }
        let max_out = (chunk_len / 4) * 3;
        let written = STANDARD
            .decode_slice(
                &scratch[..chunk_len],
                &mut buf[write_pos..write_pos + max_out],
            )
            .map_err(|_| FunctionError::invalid("'ZipFile' must be base64-encoded"))?;
        write_pos += written;
        if write_pos > MAX_ZIP_BYTES {
            return Err(zip_too_large_err());
        }
        read_pos += chunk_len;
    }

    buf.truncate(write_pos);
    validate_zip_bytes(buf.into())
}

/// Parse `MaxItems`, clamping valid values to [`MAX_PAGE_ITEMS`].
pub fn parse_max_items(raw: Option<&str>) -> FunctionResult<usize> {
    let Some(raw) = raw else {
        return Ok(MAX_PAGE_ITEMS);
    };
    raw.parse::<usize>()
        .ok()
        .filter(|n| (1..=MAX_LIST_MAX_ITEMS).contains(n))
        .map(|n| n.min(MAX_PAGE_ITEMS))
        .ok_or_else(|| {
            FunctionError::invalid(format!(
                "Value at 'maxItems' failed to satisfy constraint: Member must be between 1 and {MAX_LIST_MAX_ITEMS}"
            ))
        })
}

pub fn validate_event_invoke_bounds(
    max_retry_attempts: u32,
    max_event_age_secs: u32,
) -> FunctionResult<()> {
    use crate::record::{MAX_EVENT_AGE_SECS, MAX_RETRY_ATTEMPTS, MIN_EVENT_AGE_SECS};
    if max_retry_attempts > MAX_RETRY_ATTEMPTS {
        return Err(FunctionError::invalid(format!(
            "Value at 'maximumRetryAttempts' failed to satisfy constraint: Member must be between 0 and {MAX_RETRY_ATTEMPTS}"
        )));
    }
    if !(MIN_EVENT_AGE_SECS..=MAX_EVENT_AGE_SECS).contains(&max_event_age_secs) {
        return Err(FunctionError::invalid(format!(
            "Value at 'maximumEventAgeInSeconds' failed to satisfy constraint: Member must be between {MIN_EVENT_AGE_SECS} and {MAX_EVENT_AGE_SECS}"
        )));
    }
    Ok(())
}

/// Validate and normalize an async `DestinationConfig`, accepting only Gamja/AWS SQS queue ARNs
/// in the caller's region and namespace (rejecting SNS/EventBridge/Lambda/system queues).
pub fn validate_destination_config(
    config: &crate::record::DestinationConfig,
    region: &str,
    namespace: &str,
) -> FunctionResult<crate::record::DestinationConfig> {
    Ok(crate::record::DestinationConfig {
        on_success: validate_destination_target(config.on_success.as_ref(), region, namespace)?,
        on_failure: validate_destination_target(config.on_failure.as_ref(), region, namespace)?,
    })
}

fn validate_destination_target(
    target: Option<&crate::record::DestinationTarget>,
    region: &str,
    namespace: &str,
) -> FunctionResult<Option<crate::record::DestinationTarget>> {
    let Some(target) = target else {
        return Ok(None);
    };
    let dest = target.destination.trim();
    if dest.is_empty() {
        return Ok(None);
    }
    let (arn_region, arn_ns, queue_name) = contracts::sqs::parse_queue_arn(dest).map_err(|_| {
        FunctionError::invalid(format!(
            "Unsupported or invalid destination ARN '{dest}'; only SQS queue ARNs are supported"
        ))
    })?;
    if contracts::sqs::is_system_queue_name(&queue_name) {
        return Err(FunctionError::invalid(
            "Internal system SQS queues cannot be used as async invocation destinations",
        ));
    }
    if arn_region != region || arn_ns != namespace {
        return Err(FunctionError::invalid(format!(
            "Destination SQS queue '{dest}' must belong to region '{region}' and namespace '{namespace}'"
        )));
    }
    Ok(Some(crate::record::DestinationTarget {
        destination: dest.to_owned(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tag_checks_stop_at_first_excess_scalar() {
        for unit in ["a", "界", "🦀"] {
            let key = unit.repeat(TAG_KEY_CHARS);
            let value = unit.repeat(TAG_VALUE_CHARS);
            validate_tag_key(&key).unwrap();
            validate_tag_value(&value).unwrap();
            assert!(validate_tag_key(&format!("{key}{unit}")).is_err());
            assert!(validate_tag_value(&format!("{value}{unit}")).is_err());
            let long = unit.repeat(100_000);
            for limit in [TAG_KEY_CHARS, TAG_VALUE_CHARS] {
                let mut examined = 0;
                let chars = long.chars().inspect(|_| examined += 1);
                assert!(validate_tag_chars(chars, limit).is_err());
                assert_eq!(examined, limit + 1);
            }
        }
    }

    fn encoded_zip_of_size(size: usize) -> String {
        let mut raw = vec![0u8; size];
        if size >= ZIP_LOCAL_HEADER.len() {
            raw[..ZIP_LOCAL_HEADER.len()].copy_from_slice(ZIP_LOCAL_HEADER);
        }
        STANDARD.encode(&raw)
    }

    #[test]
    fn decode_zip_file_in_place_reuses_input_buffer() {
        let mut raw = ZIP_LOCAL_HEADER.to_vec();
        raw.extend_from_slice(&vec![0xAB; 12_345]);
        let encoded = STANDARD.encode(&raw);
        let orig_ptr = encoded.as_ptr();

        let decoded = decode_zip_file(encoded).unwrap();
        assert_eq!(decoded.as_ref(), raw.as_slice());
        assert_eq!(
            decoded.as_ptr(),
            orig_ptr,
            "decode_zip_file must decode in-place without allocating a second full buffer"
        );
    }

    #[test]
    fn decode_zip_file_exact_50_mib_and_overflow_boundaries() {
        // Exact MAX_ZIP_BYTES (50 MiB) succeeds in-place.
        let exact = encoded_zip_of_size(MAX_ZIP_BYTES);
        assert_eq!(exact.len(), MAX_ENCODED_ZIP_BYTES);
        let orig_ptr = exact.as_ptr();
        let decoded = decode_zip_file(exact).unwrap();
        assert_eq!(decoded.len(), MAX_ZIP_BYTES);
        assert_eq!(decoded.as_ptr(), orig_ptr);
        assert!(decoded.starts_with(ZIP_LOCAL_HEADER));

        // MAX_ZIP_BYTES + 1 shares MAX_ENCODED_ZIP_BYTES encoded length and must fail mid-decode.
        let over_one = encoded_zip_of_size(MAX_ZIP_BYTES + 1);
        assert_eq!(over_one.len(), MAX_ENCODED_ZIP_BYTES);
        assert!(matches!(
            decode_zip_file(over_one),
            Err(FunctionError::RequestTooLarge(_))
        ));

        // Encoded input exceeding MAX_ENCODED_ZIP_BYTES fails closed before decoding.
        let over_encoded = "A".repeat(MAX_ENCODED_ZIP_BYTES + 4);
        assert!(matches!(
            decode_zip_file(over_encoded),
            Err(FunctionError::RequestTooLarge(_))
        ));
    }

    #[test]
    fn decode_zip_file_rejects_invalid_base64_and_non_zip() {
        for bad in [
            "not base64!",
            "abc",
            // Valid base64 in chunk 1 with premature '=' padding before a second 4 KiB chunk.
            &format!("{}=={}", "A".repeat(4094), "A".repeat(4096)),
        ] {
            let err = decode_zip_file(bad.to_owned()).unwrap_err();
            assert!(
                matches!(err, FunctionError::InvalidParameterValue(_)),
                "expected InvalidParameterValue for {bad:?}, got {err:?}"
            );
            assert_eq!(err.code(), "InvalidParameterValueException");
        }

        // Valid base64 but not a ZIP archive.
        let non_zip = STANDARD.encode(b"not a zip archive");
        let err = decode_zip_file(non_zip).unwrap_err();
        assert!(matches!(err, FunctionError::InvalidParameterValue(_)));
        assert_eq!(err.code(), "InvalidParameterValueException");
    }
}
