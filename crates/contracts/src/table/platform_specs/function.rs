use super::{
    AttributeType, EnsurePlatformTableSpec, GlobalSecondaryIndex, KeySchema, LocalSecondaryIndex,
    PlatformService, Projection, key_attr, spec,
};
use model::{Error, Result};

pub const ESM_BY_POLL_STATE_INDEX: &str = "by_poll_state";

/// Canonical `_gamja.function.aliases` table name (single spelling SSOT).
pub const FUNCTION_ALIASES_TABLE: &str = "_gamja.function.aliases";
/// Canonical `_gamja.function.invocations` TTL table name (single spelling SSOT).
pub const FUNCTION_INVOCATIONS_TABLE: &str = "_gamja.function.invocations";
/// Native TTL attribute on `_gamja.function.invocations` (Unix epoch seconds).
pub const FUNCTION_INVOCATIONS_TTL_ATTR: &str = "ttl";
/// Attribute holding the JSON-encoded record on every `_gamja.function.*` row.
pub const FUNCTION_ROW_PAYLOAD_ATTR: &str = "record";
/// JSON field of the alias record payload naming its target version (`$LATEST` or `N`).
pub const FUNCTION_ALIAS_RECORD_TARGET_FIELD: &str = "target";
const LATEST_TARGET: &str = "$LATEST";
/// LSI over one function's aliases ordered by `(target version, alias name)`.
pub const FUNCTION_ALIAS_BY_TARGET_INDEX: &str = "by_target";
/// LSI sort-key attribute written by [`function_alias_target_key`].
pub const FUNCTION_ALIAS_TARGET_KEY_ATTR: &str = "target_key";

/// LSI sort key `<target>/<alias_name>`. A target is `$LATEST` or decimal digits and never
/// contains `/`, so keys sharing a target form one contiguous range ordered by alias name.
pub fn function_alias_target_key(target: &str, alias_name: &str) -> String {
    format!("{target}/{alias_name}")
}

/// Derives the [`function_alias_target_key`] of a persisted alias row from its JSON record
/// payload, failing closed on any target that is not `$LATEST` or decimal digits.
pub fn function_alias_target_key_from_payload(payload: &str, alias_name: &str) -> Result<String> {
    let record: serde_json::Value = serde_json::from_str(payload)
        .map_err(|e| Error::Corruption(format!("function alias payload: {e}").into()))?;
    match record.get(FUNCTION_ALIAS_RECORD_TARGET_FIELD) {
        Some(serde_json::Value::String(target))
            if target == LATEST_TARGET
                || (!target.is_empty() && target.bytes().all(|b| b.is_ascii_digit())) =>
        {
            Ok(function_alias_target_key(target, alias_name))
        }
        _ => Err(Error::Corruption(
            "function alias payload has no valid target version".into(),
        )),
    }
}

/// Inclusive `BETWEEN` bounds covering every alias of `target` whose name is `>= start`
/// (all aliases of `target` when `start` is empty). `0` is the byte after `/`, so the upper
/// bound sorts after every `<target>/...` key and before every other target's keys.
pub fn function_alias_target_range(target: &str, start: &str) -> (String, String) {
    (
        function_alias_target_key(target, start),
        format!("{target}0"),
    )
}

pub fn function_functions_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Function,
        "_gamja.function.functions",
        ("namespace", AttributeType::String),
        Some(("function_name", AttributeType::String)),
        Vec::new(),
        None,
    )
}

pub fn function_versions_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Function,
        "_gamja.function.versions",
        ("function_key", AttributeType::String),
        Some(("version", AttributeType::String)),
        Vec::new(),
        None,
    )
}

pub fn function_aliases_spec() -> EnsurePlatformTableSpec {
    let mut spec = spec(
        PlatformService::Function,
        FUNCTION_ALIASES_TABLE,
        ("function_key", AttributeType::String),
        Some(("alias_name", AttributeType::String)),
        Vec::new(),
        None,
    );
    spec.lsis = vec![LocalSecondaryIndex {
        name: FUNCTION_ALIAS_BY_TARGET_INDEX.to_owned(),
        sort_key: key_attr(FUNCTION_ALIAS_TARGET_KEY_ATTR, AttributeType::String),
        projection: Projection::All,
    }];
    spec
}

pub fn function_event_invoke_configs_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Function,
        "_gamja.function.event_invoke_configs",
        ("function_key", AttributeType::String),
        Some(("qualifier", AttributeType::String)),
        Vec::new(),
        None,
    )
}

pub fn function_event_source_mappings_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Function,
        "_gamja.function.event_source_mappings",
        ("namespace", AttributeType::String),
        Some(("uuid", AttributeType::String)),
        vec![GlobalSecondaryIndex {
            name: ESM_BY_POLL_STATE_INDEX.to_owned(),
            key_schema: KeySchema {
                partition_key: key_attr("poll_state", AttributeType::String),
                sort_key: Some(key_attr("uuid", AttributeType::String)),
            },
            projection: Projection::All,
        }],
        None,
    )
}

pub fn function_event_source_mapping_claims_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Function,
        "_gamja.function.event_source_mapping_claims",
        ("namespace", AttributeType::String),
        Some(("pair_key", AttributeType::String)),
        Vec::new(),
        None,
    )
}

pub fn function_policies_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Function,
        "_gamja.function.policies",
        ("function_key", AttributeType::String),
        Some(("qualifier", AttributeType::String)),
        Vec::new(),
        None,
    )
}

pub fn function_invocations_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Function,
        FUNCTION_INVOCATIONS_TABLE,
        ("pk", AttributeType::String),
        Some(("sk", AttributeType::String)),
        Vec::new(),
        Some(FUNCTION_INVOCATIONS_TTL_ATTR),
    )
}

pub fn function_esm_checkpoints_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Function,
        "_gamja.function.esm_checkpoints",
        ("esm_key", AttributeType::String),
        Some(("shard_id", AttributeType::String)),
        Vec::new(),
        None,
    )
}

/// Complete ordered set of `_gamja.function.*` platform table specifications.
pub fn function_platform_table_specs() -> Vec<EnsurePlatformTableSpec> {
    vec![
        function_functions_spec(),
        function_versions_spec(),
        function_aliases_spec(),
        function_event_invoke_configs_spec(),
        function_event_source_mappings_spec(),
        function_event_source_mapping_claims_spec(),
        function_policies_spec(),
        function_invocations_spec(),
        function_esm_checkpoints_spec(),
    ]
}
