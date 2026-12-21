//! AWS ElastiCache Query XML & `X-Amz-Target` JSON wire parser and response encoder.

use super::{ControlOp, ControlOutput, build_response};
use bytes::Bytes;
use contracts::authz::Arn;
use http::{HeaderMap, Response, StatusCode, header};
use http_body_util::Full;
use kvstore::{
    KvstoreClusterRecord, MAX_CLUSTER_TAGS,
    control::{CreateClusterPayload, PatchClusterPayload},
    validate_tag_keys, validate_tags,
};
use model::encoding::write_xml_escaped;
use serde_json::{Value, json};
use std::{collections::BTreeMap, io::Write as _};

const XML_NS: &str = "http://elasticache.amazonaws.com/doc/2015-02-02/";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WireFormat {
    QueryXml,
    AwsJson,
}

pub(crate) enum TagOp {
    Add(BTreeMap<String, String>),
    Remove(Vec<String>),
    List,
}

pub(crate) enum ElastiCacheOp {
    Ready(ControlOp),
    Describe {
        cluster_id: Option<String>,
        max_records: Option<usize>,
        marker: Option<String>,
    },
    Tag {
        resource: String,
        kind: TagOp,
    },
}

#[derive(Debug)]
pub(crate) struct ElastiCacheErr {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
}

impl ElastiCacheErr {
    fn new(status: StatusCode, code: &'static str, msg: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: msg.into(),
        }
    }
    pub(crate) fn invalid_param(msg: impl Into<String>) -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            "InvalidParameterValueException",
            msg,
        )
    }
    pub(crate) fn access_denied(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, "AccessDeniedException", msg)
    }
    pub(crate) fn not_found(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, "CacheClusterNotFoundFault", msg)
    }
}

pub(crate) fn negotiate_wire_format(headers: &HeaderMap) -> WireFormat {
    if headers.contains_key("x-amz-target") {
        return WireFormat::AwsJson;
    }
    if let Some(ct) = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        && ct.to_ascii_lowercase().contains("json")
    {
        return WireFormat::AwsJson;
    }
    WireFormat::QueryXml
}

enum WireInput {
    Json(Value),
    Query(BTreeMap<String, String>),
}

impl WireInput {
    fn opt_str(&self, k: &str) -> std::result::Result<Option<String>, ElastiCacheErr> {
        match self {
            Self::Json(val) => json_optional(val, k, |v| {
                v.as_str().filter(|s| !s.is_empty()).map(str::to_owned)
            }),
            Self::Query(params) => match params.get(k) {
                Some(s) if s.is_empty() => {
                    Err(ElastiCacheErr::invalid_param(format!("invalid {k}")))
                }
                other => Ok(other.cloned()),
            },
        }
    }

    fn req_str(&self, k: &str) -> std::result::Result<String, ElastiCacheErr> {
        self.opt_str(k)?
            .ok_or_else(|| ElastiCacheErr::invalid_param(format!("missing required parameter {k}")))
    }

    fn opt_port(&self, k: &str) -> std::result::Result<Option<u16>, ElastiCacheErr> {
        match self {
            Self::Json(val) => json_optional(val, k, |v| {
                v.as_u64()
                    .and_then(|n| u16::try_from(n).ok())
                    .filter(|n| *n > 0)
            }),
            Self::Query(params) => params
                .get(k)
                .map(|s| {
                    s.parse::<u16>()
                        .ok()
                        .filter(|p| *p > 0)
                        .ok_or_else(|| ElastiCacheErr::invalid_param(format!("invalid {k}")))
                })
                .transpose(),
        }
    }

    fn opt_bool(&self, k: &str) -> std::result::Result<Option<bool>, ElastiCacheErr> {
        match self {
            Self::Json(val) => json_optional(val, k, Value::as_bool),
            Self::Query(params) => params
                .get(k)
                .map(|s| match s.as_str() {
                    "true" | "True" | "1" => Ok(true),
                    "false" | "False" | "0" => Ok(false),
                    _ => Err(ElastiCacheErr::invalid_param(format!("invalid {k}"))),
                })
                .transpose(),
        }
    }

    fn opt_limit(&self, k: &str) -> std::result::Result<Option<usize>, ElastiCacheErr> {
        match self {
            Self::Json(val) => {
                json_optional(val, k, |v| v.as_u64().and_then(|n| usize::try_from(n).ok()))
            }
            Self::Query(params) => params
                .get(k)
                .map(|s| {
                    s.parse::<usize>()
                        .map_err(|_| ElastiCacheErr::invalid_param(format!("invalid {k}")))
                })
                .transpose(),
        }
    }

    fn tags(
        &self,
        required: bool,
    ) -> std::result::Result<BTreeMap<String, String>, ElastiCacheErr> {
        let tags = match self {
            Self::Json(val) => parse_json_tags(val.get("Tags"), required)?,
            Self::Query(params) => parse_query_tags(params, required)?,
        };
        validate_tags(&tags).map_err(|e| ElastiCacheErr::invalid_param(e.to_string()))?;
        Ok(tags)
    }

    fn tag_keys(&self) -> std::result::Result<Vec<String>, ElastiCacheErr> {
        let keys = match self {
            Self::Json(val) => {
                let raw = val
                    .get("TagKeys")
                    .and_then(Value::as_array)
                    .ok_or_else(|| ElastiCacheErr::invalid_param("TagKeys must be an array"))?;
                if raw.is_empty() || raw.len() > MAX_CLUSTER_TAGS {
                    return Err(ElastiCacheErr::invalid_param("invalid TagKeys count"));
                }
                raw.iter()
                    .map(|v| {
                        v.as_str()
                            .map(str::to_owned)
                            .ok_or_else(|| ElastiCacheErr::invalid_param("TagKeys must be strings"))
                    })
                    .collect::<std::result::Result<Vec<_>, _>>()?
            }
            Self::Query(params) => {
                let entries = query_list(params, "TagKeys", "TagKey", &[""])?;
                if entries.is_empty() {
                    return Err(ElastiCacheErr::invalid_param(
                        "missing required parameter TagKeys",
                    ));
                }
                entries
                    .into_values()
                    .map(|entry| {
                        entry
                            .get("")
                            .map(|v| (*v).to_owned())
                            .ok_or_else(|| ElastiCacheErr::invalid_param("invalid TagKeys entry"))
                    })
                    .collect::<std::result::Result<Vec<_>, _>>()?
            }
        };
        validate_tag_keys(&keys).map_err(|e| ElastiCacheErr::invalid_param(e.to_string()))?;
        Ok(keys)
    }
}

pub(crate) fn parse_request(
    fmt: WireFormat,
    headers: &HeaderMap,
    query: &str,
    body: &[u8],
) -> std::result::Result<(&'static str, ElastiCacheOp), ElastiCacheErr> {
    let (action, input) = match fmt {
        WireFormat::AwsJson => {
            let target = headers
                .get("x-amz-target")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.rsplit_once('.'))
                .map(|(_, op)| op.to_owned())
                .unwrap_or_default();
            let val: Value = if body.is_empty() {
                json!({})
            } else {
                serde_json::from_slice(body)
                    .map_err(|e| ElastiCacheErr::invalid_param(format!("invalid JSON body: {e}")))?
            };
            if !val.is_object() {
                return Err(ElastiCacheErr::invalid_param("JSON body must be an object"));
            }
            (target, WireInput::Json(val))
        }
        WireFormat::QueryXml => {
            let mut params = BTreeMap::new();
            for (k, v) in url::form_urlencoded::parse(query.as_bytes())
                .chain(url::form_urlencoded::parse(body))
            {
                if params.insert(k.into_owned(), v.into_owned()).is_some() {
                    return Err(ElastiCacheErr::invalid_param("duplicate Query parameter"));
                }
            }
            let action = params.get("Action").cloned().unwrap_or_default();
            (action, WireInput::Query(params))
        }
    };
    match action.as_str() {
        "CreateCacheCluster" => Ok((
            "CreateCacheCluster",
            ElastiCacheOp::Ready(ControlOp::Create(
                CreateClusterPayload {
                    cluster_id: input.req_str("CacheClusterId")?,
                    engine: input.opt_str("Engine")?,
                    tls_enabled: input.opt_bool("TransitEncryptionEnabled")?,
                    tags: input.tags(false)?,
                },
                input.opt_port("Port")?,
            )),
        )),
        "DescribeCacheClusters" => Ok((
            "DescribeCacheClusters",
            ElastiCacheOp::Describe {
                cluster_id: input.opt_str("CacheClusterId")?,
                max_records: input.opt_limit("MaxRecords")?,
                marker: input.opt_str("Marker")?,
            },
        )),
        "DeleteCacheCluster" => Ok((
            "DeleteCacheCluster",
            ElastiCacheOp::Ready(ControlOp::Delete(input.req_str("CacheClusterId")?)),
        )),
        "ModifyCacheCluster" => Ok((
            "ModifyCacheCluster",
            ElastiCacheOp::Ready(ControlOp::Modify(
                input.req_str("CacheClusterId")?,
                PatchClusterPayload {
                    tls_enabled: input.opt_bool("TransitEncryptionEnabled")?,
                    tags: None,
                },
                input.opt_port("Port")?,
            )),
        )),
        "AddTagsToResource" => Ok((
            "AddTagsToResource",
            ElastiCacheOp::Tag {
                resource: input.req_str("ResourceName")?,
                kind: TagOp::Add(input.tags(true)?),
            },
        )),
        "RemoveTagsFromResource" => Ok((
            "RemoveTagsFromResource",
            ElastiCacheOp::Tag {
                kind: TagOp::Remove(input.tag_keys()?),
                resource: input.req_str("ResourceName")?,
            },
        )),
        "ListTagsForResource" => Ok((
            "ListTagsForResource",
            ElastiCacheOp::Tag {
                resource: input.req_str("ResourceName")?,
                kind: TagOp::List,
            },
        )),
        other => Err(unsupported_or_invalid_action(other)),
    }
}

fn json_optional<T>(
    body: &Value,
    key: &str,
    parse: impl FnOnce(&Value) -> Option<T>,
) -> std::result::Result<Option<T>, ElastiCacheErr> {
    body.get(key)
        .map(|v| parse(v).ok_or_else(|| ElastiCacheErr::invalid_param(format!("invalid {key}"))))
        .transpose()
}

fn parse_json_tags(
    raw: Option<&Value>,
    required: bool,
) -> std::result::Result<BTreeMap<String, String>, ElastiCacheErr> {
    let mut tags = BTreeMap::new();
    let Some(raw) = raw else {
        return if required {
            Err(ElastiCacheErr::invalid_param(
                "missing required parameter Tags",
            ))
        } else {
            Ok(tags)
        };
    };
    let arr = raw
        .as_array()
        .ok_or_else(|| ElastiCacheErr::invalid_param("Tags must be an array"))?;
    if arr.len() > MAX_CLUSTER_TAGS || (required && arr.is_empty()) {
        return Err(ElastiCacheErr::invalid_param("invalid Tags count"));
    }
    for entry in arr {
        if !entry
            .as_object()
            .is_some_and(|entry| entry.keys().all(|key| key == "Key" || key == "Value"))
        {
            return Err(ElastiCacheErr::invalid_param("invalid tag entry"));
        }
        let key = entry
            .get("Key")
            .and_then(Value::as_str)
            .ok_or_else(|| ElastiCacheErr::invalid_param("tag entry must have a string Key"))?;
        let value = match entry.get("Value") {
            None => "",
            Some(v) => v
                .as_str()
                .ok_or_else(|| ElastiCacheErr::invalid_param("tag Value must be a string"))?,
        };
        insert_tag(&mut tags, key, value)?;
    }
    Ok(tags)
}

fn insert_tag(
    tags: &mut BTreeMap<String, String>,
    key: &str,
    value: &str,
) -> std::result::Result<(), ElastiCacheErr> {
    if tags.insert(key.to_owned(), value.to_owned()).is_some() {
        return Err(ElastiCacheErr::invalid_param("duplicate tag key"));
    }
    Ok(())
}

type QueryList<'a> = BTreeMap<usize, BTreeMap<&'a str, &'a str>>;

/// Inspect every supplied list member, not just a contiguous prefix of valid
/// entries. Both AWS Query member spellings use the same strict index grammar.
fn query_list<'a>(
    params: &'a BTreeMap<String, String>,
    list: &str,
    element: &str,
    fields: &[&str],
) -> std::result::Result<QueryList<'a>, ElastiCacheErr> {
    let mut entries = BTreeMap::new();
    let mut spelling = None;
    for (key, value) in params {
        if key == list {
            return Err(ElastiCacheErr::invalid_param(format!(
                "invalid {list} list"
            )));
        }
        let Some(rest) = key.strip_prefix(list).and_then(|s| s.strip_prefix('.')) else {
            continue;
        };
        let invalid = || ElastiCacheErr::invalid_param(format!("invalid {list} member"));
        let (kind, rest) = rest.split_once('.').ok_or_else(invalid)?;
        if (kind != "member" && kind != element) || spelling.is_some_and(|s| s != kind) {
            return Err(invalid());
        }
        spelling = Some(kind);
        let (index, field) = rest.split_once('.').unwrap_or((rest, ""));
        let i = index
            .parse::<usize>()
            .ok()
            .filter(|i| (1..=MAX_CLUSTER_TAGS).contains(i) && i.to_string() == index)
            .ok_or_else(invalid)?;
        if !fields.contains(&field) {
            return Err(invalid());
        }
        let entry: &mut BTreeMap<_, _> = entries.entry(i).or_default();
        if entry.insert(field, value.as_str()).is_some() {
            return Err(invalid());
        }
    }
    if entries.keys().copied().ne(1..=entries.len()) {
        return Err(ElastiCacheErr::invalid_param(format!(
            "{list} indices must be contiguous"
        )));
    }
    Ok(entries)
}

fn parse_query_tags(
    params: &BTreeMap<String, String>,
    required: bool,
) -> std::result::Result<BTreeMap<String, String>, ElastiCacheErr> {
    let entries = query_list(params, "Tags", "Tag", &["Key", "Value"])?;
    if required && entries.is_empty() {
        return Err(ElastiCacheErr::invalid_param(
            "missing required parameter Tags",
        ));
    }
    let mut tags = BTreeMap::new();
    for entry in entries.into_values() {
        let key = entry
            .get("Key")
            .ok_or_else(|| ElastiCacheErr::invalid_param("tag entry missing Key"))?;
        insert_tag(&mut tags, key, entry.get("Value").copied().unwrap_or(""))?;
    }
    Ok(tags)
}

fn unsupported_or_invalid_action(action: &str) -> ElastiCacheErr {
    match action {
        "CreateSnapshot"
        | "DeleteSnapshot"
        | "DescribeSnapshots"
        | "CreateReplicationGroup"
        | "DeleteReplicationGroup"
        | "ModifyReplicationGroup"
        | "CreateCacheParameterGroup"
        | "ModifyCacheParameterGroup"
        | "DeleteCacheParameterGroup" => ElastiCacheErr {
            status: StatusCode::BAD_REQUEST,
            code: "UnsupportedOperation",
            message: format!("ElastiCache action '{action}' is not supported"),
        },
        _ => ElastiCacheErr {
            status: StatusCode::BAD_REQUEST,
            code: "InvalidAction",
            message: format!("unknown or invalid ElastiCache action '{action}'"),
        },
    }
}

const JSON_ORDER: [u8; 10] = [0, 7, 1, 2, 4, 9, 8, 3, 5, 6];
const XML_ORDER: [u8; 10] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9];

struct WireSink<'a> {
    out: &'a mut Vec<u8>,
    json: bool,
    first: bool,
}

impl WireSink<'_> {
    fn key(&mut self, name: &str) {
        if self.json {
            if !std::mem::replace(&mut self.first, false) {
                self.out.push(b',');
            }
            let _ = write!(self.out, "\"{name}\":");
        }
    }
    fn open(&mut self, name: &str, ch: u8) {
        if self.json {
            self.out.push(ch);
            self.first = true;
        } else {
            let _ = write!(self.out, "<{name}>");
        }
    }
    fn close(&mut self, name: &str, ch: u8) {
        if self.json {
            self.out.push(ch);
            self.first = false;
        } else {
            let _ = write!(self.out, "</{name}>");
        }
    }
    fn sep(&mut self, i: usize) {
        if self.json && i > 0 {
            self.out.push(b',');
        }
    }
    fn str(&mut self, name: &str, val: &str) {
        self.key(name);
        if self.json {
            let _ = serde_json::to_writer(&mut *self.out, val);
        } else {
            let _ = write!(self.out, "<{name}>");
            let _ = write_xml_escaped(self.out, val);
            let _ = write!(self.out, "</{name}>");
        }
    }
    fn scalar(&mut self, name: &str, val: impl std::fmt::Display) {
        self.key(name);
        if self.json {
            let _ = write!(self.out, "{val}");
        } else {
            let _ = write!(self.out, "<{name}>{val}</{name}>");
        }
    }
    fn endpoint(&mut self, name: &str, host: &str, port: u16) {
        self.key(name);
        self.open(name, b'{');
        self.str("Address", host);
        self.scalar("Port", port);
        self.close(name, b'}');
    }
    fn cluster(&mut self, region: &str, rec: &KvstoreClusterRecord) {
        let arn = Arn::kvstore_cluster(region, &rec.namespace, &rec.cluster_id).to_aws_arn();
        let order = if self.json { JSON_ORDER } else { XML_ORDER };
        self.open("CacheCluster", b'{');
        for idx in order {
            match idx {
                0 => self.str("ARN", &arn),
                1 => self.str("CacheClusterId", &rec.cluster_id),
                2 => self.str("CacheClusterStatus", &rec.status),
                3 => self.str("Engine", rec.aws_wire_engine()),
                4 => self.str("CacheNodeType", "cache.gamja.serverless"),
                5 => self.scalar("NumCacheNodes", 1),
                6 => self.scalar("TransitEncryptionEnabled", rec.tls_enabled),
                7 => self.scalar("CacheClusterCreateTime", rec.created_at_secs),
                8 => self.endpoint(
                    "ConfigurationEndpoint",
                    &rec.endpoint_host,
                    rec.endpoint_port,
                ),
                _ => {
                    self.key("CacheNodes");
                    self.open("CacheNodes", b'[');
                    self.open("CacheNode", b'{');
                    self.str("CacheNodeId", "0001");
                    self.str("CacheNodeStatus", &rec.status);
                    self.endpoint("Endpoint", &rec.endpoint_host, rec.endpoint_port);
                    self.close("CacheNode", b'}');
                    self.close("CacheNodes", b']');
                }
            }
        }
        self.close("CacheCluster", b'}');
    }
    fn clusters(&mut self, region: &str, records: &[KvstoreClusterRecord]) {
        self.key("CacheClusters");
        self.open("CacheClusters", b'[');
        for (i, rec) in records.iter().enumerate() {
            self.sep(i);
            self.cluster(region, rec);
        }
        self.close("CacheClusters", b']');
    }
}

pub(crate) fn ok_response(
    fmt: WireFormat,
    action: &str,
    result: &ControlOutput,
    region: &str,
    req_id: &str,
) -> Response<Full<Bytes>> {
    let cap = match result {
        ControlOutput::Page(page) => page.records.len().saturating_mul(384) + 128,
        ControlOutput::Tags(tags) => tags.len().saturating_mul(64) + 128,
        _ => 512,
    };
    let mut out = Vec::with_capacity(cap);
    let json = fmt == WireFormat::AwsJson;
    if json {
        out.push(b'{');
    } else {
        let _ = write!(out, "<{action}Response xmlns=\"{XML_NS}\"><{action}Result>");
    }
    let mut sink = WireSink {
        out: &mut out,
        json,
        first: true,
    };
    match result {
        ControlOutput::Cluster(rec) => {
            sink.key("CacheCluster");
            sink.cluster(region, rec);
        }
        ControlOutput::OptionalCluster(Some(rec)) => {
            sink.clusters(region, std::slice::from_ref(rec));
        }
        ControlOutput::Page(page) => {
            if !json && let Some(marker) = &page.next_token {
                sink.str("Marker", marker);
            }
            sink.clusters(region, &page.records);
            if json && let Some(marker) = &page.next_token {
                sink.str("Marker", marker);
            }
        }
        ControlOutput::Tags(tags) => {
            sink.key("TagList");
            sink.open("TagList", b'[');
            for (i, (k, v)) in tags.iter().enumerate() {
                sink.sep(i);
                sink.open("Tag", b'{');
                sink.str("Key", k);
                sink.str("Value", v);
                sink.close("Tag", b'}');
            }
            sink.close("TagList", b']');
        }
        ControlOutput::OptionalCluster(None) | ControlOutput::Snapshot(_) => {}
    }
    let content_type = if json {
        out.push(b'}');
        "application/x-amz-json-1.1"
    } else {
        let _ = write!(out, "</{action}Result><ResponseMetadata><RequestId>");
        let _ = write_xml_escaped(&mut out, req_id);
        let _ = write!(out, "</RequestId></ResponseMetadata></{action}Response>");
        "text/xml"
    };
    build_response(StatusCode::OK, content_type, out, req_id)
}

pub(crate) fn error_response(
    fmt: WireFormat,
    err: &ElastiCacheErr,
    req_id: &str,
) -> Response<Full<Bytes>> {
    let mut out = Vec::with_capacity(192 + err.message.len());
    let content_type = if fmt == WireFormat::AwsJson {
        let mut sink = WireSink {
            out: &mut out,
            json: true,
            first: true,
        };
        sink.out.push(b'{');
        sink.str("RequestId", req_id);
        sink.str("__type", err.code);
        sink.str("message", &err.message);
        sink.out.push(b'}');
        "application/x-amz-json-1.1"
    } else {
        let _ = write!(
            out,
            "<ErrorResponse xmlns=\"{XML_NS}\"><Error><Type>Sender</Type><Code>"
        );
        let _ = write_xml_escaped(&mut out, err.code);
        out.extend_from_slice(b"</Code><Message>");
        let _ = write_xml_escaped(&mut out, &err.message);
        out.extend_from_slice(b"</Message></Error><RequestId>");
        let _ = write_xml_escaped(&mut out, req_id);
        out.extend_from_slice(b"</RequestId></ErrorResponse>");
        "text/xml"
    };
    build_response(err.status, content_type, out, req_id)
}
