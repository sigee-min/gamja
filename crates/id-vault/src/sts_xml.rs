//! STS Query XML formatters and request parameter validators.

use model::{Error, Result, encoding::xml_escape};
use std::collections::BTreeMap;

pub fn format_sts_error_xml(code: &str, message: &str) -> String {
    let req_id = new_request_id().unwrap_or_else(|_| "req-0".to_owned());
    format!(
        "<ErrorResponse xmlns=\"https://sts.amazonaws.com/doc/2011-06-15/\">\
         <Error><Type>Sender</Type><Code>{}</Code><Message>{}</Message></Error>\
         <RequestId>{}</RequestId></ErrorResponse>",
        xml_escape(code),
        xml_escape(message),
        xml_escape(&req_id),
    )
}

pub(crate) fn req_param<'a>(params: &'a BTreeMap<String, String>, key: &str) -> Result<&'a str> {
    params
        .get(key)
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| Error::InvalidArgument(format!("missing STS parameter: {key}").into()))
}

pub(crate) fn parse_sts_tags(
    params: &BTreeMap<String, String>,
) -> (Vec<(String, String)>, Vec<String>) {
    let mut tags_by_idx: BTreeMap<u32, (Option<String>, Option<String>)> = BTreeMap::new();
    let mut trans_by_idx: BTreeMap<u32, String> = BTreeMap::new();
    for (k, v) in params {
        if let Some(rest) = k.strip_prefix("Tags.member.") {
            if let Some((idx_s, field)) = rest.split_once('.')
                && let Ok(idx) = idx_s.parse::<u32>()
            {
                let entry = tags_by_idx.entry(idx).or_default();
                match field {
                    "Key" => entry.0 = Some(v.clone()),
                    "Value" => entry.1 = Some(v.clone()),
                    _ => {}
                }
            }
        } else if let Some(idx_s) = k.strip_prefix("TransitiveTagKeys.member.")
            && let Ok(idx) = idx_s.parse::<u32>()
        {
            trans_by_idx.insert(idx, v.clone());
        }
    }
    let tags = tags_by_idx
        .into_values()
        .filter_map(|(k, v)| match (k, v) {
            (Some(k), Some(v)) => Some((k, v)),
            _ => None,
        })
        .collect();
    let trans = trans_by_idx.into_values().collect();
    (tags, trans)
}

pub(crate) fn new_request_id() -> Result<String> {
    Ok(model::hex::encode(&*crate::crypto::csprng_bytes::<16>()?))
}
