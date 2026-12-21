//! Legacy `2012-11-05` `application/x-www-form-urlencoded` parameter parser for SQS Query API.

use crate::sqs::{MsgAttrs, SqsRequestReader, build_sqs_request};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use contracts::sqs::{
    SqsError, SqsErrorCode, SqsMessageAttributeValue, SqsOperation, SqsResult, SqsRpcRequest,
};
use std::{
    borrow::Cow,
    collections::{BTreeMap, HashMap},
};

const MAX_SQS_FORM_PARAMS: usize = 512;

fn parse_form_params(query: &str, body: &[u8]) -> SqsResult<HashMap<String, String>> {
    let mut map = HashMap::new();
    let pairs = model::encoding::parse_urlencoded_pairs(query.as_bytes())
        .chain(model::encoding::parse_urlencoded_pairs(body));
    for (count, (k, v)) in pairs.enumerate() {
        if count >= MAX_SQS_FORM_PARAMS {
            return Err(SqsError::invalid_param(format!(
                "Too many SQS Query parameters (max {MAX_SQS_FORM_PARAMS})"
            )));
        }
        map.insert(k, v);
    }
    Ok(map)
}

struct QueryReader<'a> {
    params: &'a HashMap<String, String>,
    path: &'a str,
    prefix: String,
}

impl QueryReader<'_> {
    fn key<'b>(&self, name: &'b str) -> Cow<'b, str> {
        if self.prefix.is_empty() {
            Cow::Borrowed(name)
        } else {
            Cow::Owned(format!("{}.{name}", self.prefix))
        }
    }

    fn indexed_prefix(&self, name: &str) -> String {
        if self.prefix.is_empty() {
            format!("{name}.")
        } else {
            format!("{}.{name}.", self.prefix)
        }
    }

    fn sorted_indices(&self, dot_prefix: &str, suffix: Option<&str>) -> Vec<usize> {
        let mut indices = Vec::new();
        for k in self.params.keys() {
            let Some(rest) = k.strip_prefix(dot_prefix) else {
                continue;
            };
            let idx_str = match suffix {
                Some(suf) => rest.strip_suffix(suf),
                None => rest.split_once('.').map(|(i, _)| i),
            };
            if let Some(idx) = idx_str.and_then(|s| s.parse::<usize>().ok())
                && (suffix.is_some() || !indices.contains(&idx))
            {
                indices.push(idx);
            }
        }
        indices.sort_unstable();
        indices
    }
}

impl SqsRequestReader for QueryReader<'_> {
    fn url(&self) -> SqsResult<String> {
        if let Some(u) = self.params.get("QueueUrl").filter(|s| !s.is_empty()) {
            return Ok(u.clone());
        }
        let trimmed = self.path.trim_matches('/');
        if !trimmed.is_empty() && trimmed.contains('/') {
            return Ok(format!("https://sqs.local/{trimmed}"));
        }
        Err(SqsError::missing_param(
            "Missing required parameter QueueUrl",
        ))
    }

    fn req(&self, key: &str) -> SqsResult<String> {
        let k = self.key(key);
        self.params
            .get(k.as_ref())
            .filter(|s| !s.is_empty())
            .cloned()
            .ok_or_else(|| SqsError::missing_param(format!("Missing required parameter {k}")))
    }

    fn opt(&self, key: &str) -> SqsResult<Option<String>> {
        Ok(self.params.get(self.key(key).as_ref()).cloned())
    }

    fn opt_u32(&self, key: &str) -> SqsResult<Option<u32>> {
        let k = self.key(key);
        let Some(s) = self.params.get(k.as_ref()) else {
            return Ok(None);
        };
        s.parse::<u32>()
            .map(Some)
            .map_err(|_| SqsError::invalid_param(format!("Invalid integer parameter {k}")))
    }

    fn list(&self, _jk: &str, qk: &str) -> SqsResult<Vec<String>> {
        let dot_prefix = self.indexed_prefix(qk);
        let mut items: Vec<(usize, &str)> = self
            .params
            .iter()
            .filter_map(|(k, v)| Some((k.strip_prefix(&dot_prefix)?.parse().ok()?, v.as_str())))
            .collect();
        items.sort_unstable_by_key(|(idx, _)| *idx);
        Ok(items.into_iter().map(|(_, v)| v.to_owned()).collect())
    }

    fn map(&self, _jk: &str, qk: &str, kn: &str, vn: &str) -> SqsResult<BTreeMap<String, String>> {
        let dot_prefix = self.indexed_prefix(qk);
        let suffix = format!(".{kn}");
        Ok(self
            .sorted_indices(&dot_prefix, Some(&suffix))
            .into_iter()
            .filter_map(|idx| {
                let name = self.params.get(&format!("{dot_prefix}{idx}.{kn}"))?;
                let val = self
                    .params
                    .get(&format!("{dot_prefix}{idx}.{vn}"))
                    .cloned()
                    .unwrap_or_default();
                Some((name.clone(), val))
            })
            .collect())
    }

    fn attrs(&self, _jk: &str, qk: &str) -> SqsResult<MsgAttrs> {
        let dot_prefix = self.indexed_prefix(qk);
        let mut out = BTreeMap::new();
        for idx in self.sorted_indices(&dot_prefix, Some(".Name")) {
            let base = format!("{dot_prefix}{idx}");
            let Some(name) = self.params.get(&format!("{base}.Name")) else {
                continue;
            };
            let data_type = self
                .params
                .get(&format!("{base}.Value.DataType"))
                .cloned()
                .unwrap_or_else(|| "String".to_owned());
            let binary_value = self
                .params
                .get(&format!("{base}.Value.BinaryValue"))
                .map(|b| B64.decode(b))
                .transpose()
                .map_err(|_| SqsError::invalid_param("Invalid base64 BinaryValue"))?;
            out.insert(
                name.clone(),
                SqsMessageAttributeValue {
                    data_type,
                    string_value: self
                        .params
                        .get(&format!("{base}.Value.StringValue"))
                        .cloned(),
                    binary_value,
                    ..Default::default()
                },
            );
        }
        Ok(out)
    }

    fn batch<T>(&self, qk: &str, f: impl Fn(&Self) -> SqsResult<T>) -> SqsResult<Vec<T>> {
        let dot_prefix = self.indexed_prefix(qk);
        self.sorted_indices(&dot_prefix, None)
            .into_iter()
            .map(|idx| {
                f(&QueryReader {
                    params: self.params,
                    path: self.path,
                    prefix: format!("{dot_prefix}{idx}"),
                })
            })
            .collect()
    }
}

/// Parse an AWS Query `2012-11-05` request into `(action_name, SqsRpcRequest)`.
pub fn decode_query_request(
    path: &str,
    query: &str,
    body: &[u8],
) -> SqsResult<(String, SqsRpcRequest)> {
    let params = parse_form_params(query, body)?;
    let reader = QueryReader {
        params: &params,
        path,
        prefix: String::new(),
    };
    let action = reader.req("Action")?;
    let sqs_op = SqsOperation::from_wire_name(&action).ok_or_else(|| {
        SqsError::new(
            SqsErrorCode::InvalidAction,
            format!("Unsupported SQS Query Action: {action}"),
        )
    })?;
    Ok((action, build_sqs_request(sqs_op, &reader)?))
}
