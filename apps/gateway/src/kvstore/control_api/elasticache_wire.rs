//! AWS ElastiCache Query XML & `X-Amz-Target` JSON wire parser and response encoder.

use super::build_response;
use bytes::Bytes;
use contracts::authz::Arn;
use http::{HeaderMap, Response, StatusCode, header};
use http_body_util::Full;
use kvstore::{
    ClusterPage, KvstoreClusterRecord, MAX_CLUSTER_TAGS, validate_tag_keys, validate_tags,
};
use model::encoding::xml_escape;
use serde_json::{Value, json};
use std::{collections::BTreeMap, fmt::Write as _};

const XML_NS: &str = "http://elasticache.amazonaws.com/doc/2015-02-02/";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WireFormat {
    QueryXml,
    AwsJson,
}

pub(crate) enum ElastiCacheOp {
    CreateCacheCluster {
        cluster_id: String,
        engine: Option<String>,
        port: Option<u16>,
        tls_enabled: Option<bool>,
        tags: BTreeMap<String, String>,
    },
    DescribeCacheClusters {
        cluster_id: Option<String>,
        max_records: Option<usize>,
        marker: Option<String>,
    },
    DeleteCacheCluster {
        cluster_id: String,
    },
    ModifyCacheCluster {
        cluster_id: String,
        port: Option<u16>,
        tls_enabled: Option<bool>,
    },
    AddTagsToResource {
        resource_name: String,
        tags: BTreeMap<String, String>,
    },
    RemoveTagsFromResource {
        resource_name: String,
        tag_keys: Vec<String>,
    },
    ListTagsForResource {
        resource_name: String,
    },
}

pub(crate) enum OpResult {
    SingleCluster(KvstoreClusterRecord),
    ClusterList(ClusterPage),
    TagList(BTreeMap<String, String>),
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
    pub(crate) fn already_exists(msg: impl Into<String>) -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            "CacheClusterAlreadyExistsFault",
            msg,
        )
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
        match self {
            Self::Json(val) => parse_json_tags(val.get("Tags"), required),
            Self::Query(params) => parse_query_tags(params, required),
        }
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
) -> std::result::Result<ElastiCacheOp, ElastiCacheErr> {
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
        "CreateCacheCluster" => Ok(ElastiCacheOp::CreateCacheCluster {
            cluster_id: input.req_str("CacheClusterId")?,
            engine: input.opt_str("Engine")?,
            port: input.opt_port("Port")?,
            tls_enabled: input.opt_bool("TransitEncryptionEnabled")?,
            tags: input.tags(false)?,
        }),
        "DescribeCacheClusters" => Ok(ElastiCacheOp::DescribeCacheClusters {
            cluster_id: input.opt_str("CacheClusterId")?,
            max_records: input.opt_limit("MaxRecords")?,
            marker: input.opt_str("Marker")?,
        }),
        "DeleteCacheCluster" => Ok(ElastiCacheOp::DeleteCacheCluster {
            cluster_id: input.req_str("CacheClusterId")?,
        }),
        "ModifyCacheCluster" => Ok(ElastiCacheOp::ModifyCacheCluster {
            cluster_id: input.req_str("CacheClusterId")?,
            port: input.opt_port("Port")?,
            tls_enabled: input.opt_bool("TransitEncryptionEnabled")?,
        }),
        "AddTagsToResource" => Ok(ElastiCacheOp::AddTagsToResource {
            resource_name: input.req_str("ResourceName")?,
            tags: input.tags(true)?,
        }),
        "RemoveTagsFromResource" => Ok(ElastiCacheOp::RemoveTagsFromResource {
            tag_keys: input.tag_keys()?,
            resource_name: input.req_str("ResourceName")?,
        }),
        "ListTagsForResource" => Ok(ElastiCacheOp::ListTagsForResource {
            resource_name: input.req_str("ResourceName")?,
        }),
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
    validate_tags(&tags).map_err(|e| ElastiCacheErr::invalid_param(e.to_string()))?;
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
    validate_tags(&tags).map_err(|e| ElastiCacheErr::invalid_param(e.to_string()))?;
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

fn cluster_to_json(region: &str, rec: &KvstoreClusterRecord) -> Value {
    let aws_arn = Arn::kvstore_cluster(region, &rec.namespace, &rec.cluster_id).to_aws_arn();
    json!({
        "ARN": aws_arn,
        "CacheClusterId": rec.cluster_id,
        "CacheClusterStatus": rec.status,
        "Engine": rec.aws_wire_engine(),
        "CacheNodeType": "cache.gamja.serverless",
        "NumCacheNodes": 1,
        "TransitEncryptionEnabled": rec.tls_enabled,
        "CacheClusterCreateTime": rec.created_at_secs,
        "ConfigurationEndpoint": { "Address": rec.endpoint_host, "Port": rec.endpoint_port },
        "CacheNodes": [{
            "CacheNodeId": "0001",
            "CacheNodeStatus": rec.status,
            "Endpoint": { "Address": rec.endpoint_host, "Port": rec.endpoint_port }
        }]
    })
}

fn write_cluster_xml(out: &mut String, region: &str, rec: &KvstoreClusterRecord) {
    let aws_arn = Arn::kvstore_cluster(region, &rec.namespace, &rec.cluster_id).to_aws_arn();
    let _ = write!(
        out,
        "<CacheCluster><ARN>{arn}</ARN><CacheClusterId>{id}</CacheClusterId>\
         <CacheClusterStatus>{status}</CacheClusterStatus><Engine>{engine}</Engine>\
         <CacheNodeType>cache.gamja.serverless</CacheNodeType><NumCacheNodes>1</NumCacheNodes>\
         <TransitEncryptionEnabled>{tls}</TransitEncryptionEnabled>\
         <CacheClusterCreateTime>{created}</CacheClusterCreateTime>\
         <ConfigurationEndpoint><Address>{host}</Address><Port>{port}</Port></ConfigurationEndpoint>\
         <CacheNodes><CacheNode><CacheNodeId>0001</CacheNodeId><CacheNodeStatus>{status}</CacheNodeStatus>\
         <Endpoint><Address>{host}</Address><Port>{port}</Port></Endpoint></CacheNode></CacheNodes>\
         </CacheCluster>",
        arn = xml_escape(&aws_arn),
        id = xml_escape(&rec.cluster_id),
        status = xml_escape(&rec.status),
        engine = xml_escape(rec.aws_wire_engine()),
        tls = rec.tls_enabled,
        created = rec.created_at_secs,
        host = xml_escape(&rec.endpoint_host),
        port = rec.endpoint_port,
    );
}

pub(crate) fn ok_response(
    fmt: WireFormat,
    action: &str,
    result: OpResult,
    region: &str,
    req_id: &str,
) -> Response<Full<Bytes>> {
    match fmt {
        WireFormat::AwsJson => {
            let payload = match result {
                OpResult::SingleCluster(rec) => {
                    json!({ "CacheCluster": cluster_to_json(region, &rec) })
                }
                OpResult::ClusterList(page) => {
                    let mut payload = json!({
                        "CacheClusters": page.records.iter().map(|r| cluster_to_json(region, r)).collect::<Vec<_>>()
                    });
                    if let Some(marker) = page.next_token {
                        payload["Marker"] = json!(marker);
                    }
                    payload
                }
                OpResult::TagList(tags) => json!({
                    "TagList": tags.into_iter().map(|(k, v)| json!({"Key": k, "Value": v})).collect::<Vec<_>>()
                }),
            };
            let body = serde_json::to_vec(&payload).unwrap_or_else(|_| b"{}".to_vec());
            build_response(StatusCode::OK, "application/x-amz-json-1.1", body, req_id)
        }
        WireFormat::QueryXml => {
            let mut xml = format!("<{action}Response xmlns=\"{XML_NS}\"><{action}Result>");
            match result {
                OpResult::SingleCluster(rec) => write_cluster_xml(&mut xml, region, &rec),
                OpResult::ClusterList(page) => {
                    if let Some(marker) = page.next_token {
                        let _ = write!(xml, "<Marker>{}</Marker>", xml_escape(&marker));
                    }
                    xml.push_str("<CacheClusters>");
                    for rec in &page.records {
                        write_cluster_xml(&mut xml, region, rec);
                    }
                    xml.push_str("</CacheClusters>");
                }
                OpResult::TagList(tags) => {
                    xml.push_str("<TagList>");
                    for (k, v) in tags {
                        let _ = write!(
                            xml,
                            "<Tag><Key>{}</Key><Value>{}</Value></Tag>",
                            xml_escape(&k),
                            xml_escape(&v)
                        );
                    }
                    xml.push_str("</TagList>");
                }
            }
            let _ = write!(
                xml,
                "</{action}Result><ResponseMetadata><RequestId>{}</RequestId></ResponseMetadata></{action}Response>",
                xml_escape(req_id)
            );
            build_response(StatusCode::OK, "text/xml", xml.into_bytes(), req_id)
        }
    }
}

pub(crate) fn error_response(
    fmt: WireFormat,
    err: &ElastiCacheErr,
    req_id: &str,
) -> Response<Full<Bytes>> {
    match fmt {
        WireFormat::AwsJson => {
            let body = json!({ "__type": err.code, "message": err.message, "RequestId": req_id })
                .to_string()
                .into_bytes();
            build_response(err.status, "application/x-amz-json-1.1", body, req_id)
        }
        WireFormat::QueryXml => {
            let xml = format!(
                "<ErrorResponse xmlns=\"{XML_NS}\"><Error><Type>Sender</Type><Code>{}</Code><Message>{}</Message></Error><RequestId>{}</RequestId></ErrorResponse>",
                xml_escape(err.code),
                xml_escape(&err.message),
                xml_escape(req_id)
            );
            build_response(err.status, "text/xml", xml.into_bytes(), req_id)
        }
    }
}
