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
    let Some(val) = val else {
        return Ok(out);
    };
    let arr = val
        .as_array()
        .ok_or_else(|| Error::InvalidArgument("Tags must be an array".into()))?;
    for item in arr {
        let obj = item
            .as_object()
            .ok_or_else(|| Error::InvalidArgument("tag entry must be an object".into()))?;
        let k = req_str(item, key_field)?;
        let v = match obj.get(val_field) {
            None => "",
            Some(raw) => raw.as_str().ok_or_else(|| {
                Error::InvalidArgument(format!("{val_field} must be a string").into())
            })?,
        };
        out.insert(k.to_owned(), v.to_owned());
    }
    Ok(out)
}
