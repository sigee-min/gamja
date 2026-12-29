//! PostgreSQL JSONB `->` / `->>` extractor backed by the canonical `contracts::rdb` JSON grammar.

use contracts::rdb::jsonb_text::{JsonVal, parse_json};
pub(crate) use contracts::rdb::validate_jsonb;
use contracts::rdb::{RdbError, RdbResult, RdbValue};

/// Evaluate PostgreSQL JSONB `lhs -> key` (`as_text = false`) or `lhs ->> key` (`as_text = true`).
pub(crate) fn eval_jsonb_arrow(
    lhs: &RdbValue,
    rhs: &RdbValue,
    as_text: bool,
) -> RdbResult<RdbValue> {
    if lhs.is_null() || rhs.is_null() {
        return Ok(RdbValue::Null);
    }
    let raw = match lhs {
        RdbValue::Jsonb(s) | RdbValue::Text(s) => s.as_str(),
        _ => {
            return Err(RdbError::datatype_mismatch(
                "left operand of ->/->> must be jsonb",
            ));
        }
    };
    let selected = match (parse_json(raw)?, rhs) {
        (JsonVal::Object(pairs), RdbValue::Text(key)) => pairs
            .into_iter()
            .rev()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v),
        (JsonVal::Array(items), RdbValue::Int2(i)) => index_array(items, i64::from(*i)),
        (JsonVal::Array(items), RdbValue::Int4(i)) => index_array(items, i64::from(*i)),
        (JsonVal::Array(items), RdbValue::Int8(i)) => index_array(items, *i),
        _ => None,
    };
    let Some(val) = selected else {
        return Ok(RdbValue::Null);
    };
    Ok(match (as_text, val) {
        (true, JsonVal::Str(s) | JsonVal::Number(s)) => RdbValue::Text(s),
        (true, other) => other.to_text().map_or(RdbValue::Null, RdbValue::Text),
        (false, JsonVal::Number(n)) => RdbValue::Jsonb(n),
        (false, other) => RdbValue::Jsonb(other.to_json_string()),
    })
}

fn index_array(mut items: Vec<JsonVal>, idx: i64) -> Option<JsonVal> {
    let resolved = if idx < 0 {
        items.len().checked_sub(idx.unsigned_abs() as usize)?
    } else {
        idx as usize
    };
    (resolved < items.len()).then(|| items.swap_remove(resolved))
}
