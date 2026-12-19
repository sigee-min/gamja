use model::{Error, Result};
use serde_json::Value;
use std::collections::BTreeMap;

pub(crate) fn req_str<'a>(v: &'a Value, field: &str) -> Result<&'a str> {
    v.get(field)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| Error::InvalidArgument(format!("missing field: {field}").into()))
}

pub(crate) fn parse_tags_kv(
    val: Option<&Value>,
    key_field: &str,
    val_field: &str,
) -> Result<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    let Some(arr) = val.and_then(Value::as_array) else {
        return Ok(out);
    };
    for item in arr {
        let k = req_str(item, key_field)?;
        let v = item.get(val_field).and_then(Value::as_str).unwrap_or("");
        out.insert(k.to_owned(), v.to_owned());
    }
    Ok(out)
}
