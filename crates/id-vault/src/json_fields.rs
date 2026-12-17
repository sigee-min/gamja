use model::{Error, Result};
use serde_json::Value;

pub(crate) fn req_str<'a>(v: &'a Value, field: &str) -> Result<&'a str> {
    v.get(field)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| Error::InvalidArgument(format!("missing field: {field}").into()))
}

