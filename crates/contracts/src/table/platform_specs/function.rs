pub const ESM_BY_POLL_STATE_INDEX: &str = "by_poll_state";

/// Native TTL attribute on `_gamja.function.invocations` (Unix epoch seconds).
pub const FUNCTION_INVOCATIONS_TTL_ATTR: &str = "ttl";
/// Attribute holding the JSON-encoded record on every `_gamja.function.*` row.
pub const FUNCTION_ROW_PAYLOAD_ATTR: &str = "record";
/// LSI over one function's aliases ordered by `(target version, alias name)`.
pub const FUNCTION_ALIAS_BY_TARGET_INDEX: &str = "by_target";
/// LSI sort-key attribute written by [`function_alias_target_key`].
pub const FUNCTION_ALIAS_TARGET_KEY_ATTR: &str = "target_key";

/// LSI sort key `<target>/<alias_name>`. A target is `$LATEST` or decimal digits and never
/// contains `/`, so keys sharing a target form one contiguous range ordered by alias name.
pub fn function_alias_target_key(target: &str, alias_name: &str) -> String {
    format!("{target}/{alias_name}")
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
