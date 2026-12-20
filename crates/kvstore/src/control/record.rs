//! Cluster record declarations, storage encoding, keys, and condition builders.

use super::validation::valid_public_host;
use contracts::table::{
    AttributeValue::{self, Bool, M, N, S},
    ConditionExpr, GetItemReq, Item, KeyScalar, TableId, TableKey, validate_item,
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, hash_map::RandomState},
    hash::BuildHasher,
};

pub const AWS_WIRE_ENGINE: &str = "valkey";
pub(super) const ATTR_PK: &str = "pk";
const ATTR_SK: &str = "sk";
pub(super) const ATTR_STATUS: &str = "status";
const ATTR_ENGINE: &str = "engine";
pub(super) const ATTR_TLS_ENABLED: &str = "tls_enabled";
const ATTR_CREATED_AT_SECS: &str = "created_at_secs";
pub(super) const ATTR_TAGS: &str = "tags";
pub(super) const ATTR_VERSION: &str = "record_version";
pub(super) const STACK_ID: &str = "stack_id";
pub(super) const STACK_SCOPE: &str = "stack_scope";
pub(super) const STACK_REV: &str = "stack_revision";

/// Canonical cluster metadata record stored in `_gamja.kvstore.clusters`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KvstoreClusterRecord {
    pub namespace: String,
    pub cluster_id: String,
    pub status: String,
    pub engine: String,
    pub endpoint_host: String,
    pub endpoint_port: u16,
    pub tls_enabled: bool,
    pub created_at_secs: u64,
    pub tags: BTreeMap<String, String>,
}

impl KvstoreClusterRecord {
    pub const fn aws_wire_engine(&self) -> &'static str {
        AWS_WIRE_ENGINE
    }
}

/// Validated, deployment-wide RESP endpoint. It is configuration, not mutable
/// cluster metadata; records project it from this single authority on every read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClusterEndpoint {
    pub(super) host: String,
    pub(super) port: u16,
}

impl ClusterEndpoint {
    pub fn new(host: &str, port: u16) -> Result<Self> {
        if !valid_public_host(host) || port == 0 {
            return Err(Error::InvalidArgument(
                "public_endpoint_host and public_endpoint_port must specify the client-facing RESP endpoint".into(),
            ));
        }
        Ok(Self {
            host: host.to_owned(),
            port,
        })
    }
}

// Distinct opaque revision tokens across gateway processes and record lifetimes.
// RandomState provides independently seeded hashers; these are equality tokens,
// not credentials or externally exposed identifiers.
pub(super) fn new_version() -> String {
    format!(
        "{}-{}",
        RandomState::new().hash_one(0_u8),
        RandomState::new().hash_one(1_u8)
    )
}

pub(super) fn cluster_key(namespace: &str, cluster_id: &str) -> TableKey {
    TableKey {
        pk: KeyScalar::String(namespace.to_owned()),
        sk: Some(KeyScalar::String(cluster_id.to_owned())),
    }
}

pub(super) fn get_item_req(table_id: TableId, namespace: &str, cluster_id: &str) -> GetItemReq {
    GetItemReq {
        table_id,
        key: cluster_key(namespace, cluster_id),
        consistent_read: true,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
    }
}

pub(super) fn cond_expr(expression: &str) -> ConditionExpr {
    ConditionExpr {
        expression: expression.to_owned(),
        expr_attr_names: BTreeMap::new(),
        expr_attr_values: BTreeMap::new(),
    }
}

pub(super) fn version_condition(version: AttributeValue) -> ConditionExpr {
    ConditionExpr {
        expr_attr_values: BTreeMap::from([(":version".into(), version)]),
        ..cond_expr(&format!("{ATTR_VERSION} = :version"))
    }
}

pub(super) fn encode_tags(tags: &BTreeMap<String, String>) -> AttributeValue {
    M(tags
        .iter()
        .map(|(k, v)| (k.clone(), S(v.clone())))
        .collect())
}

pub(super) fn record_to_item(r: &KvstoreClusterRecord) -> Item {
    Item::from([
        (ATTR_PK.to_owned(), S(r.namespace.clone())),
        (ATTR_SK.to_owned(), S(r.cluster_id.clone())),
        (ATTR_STATUS.to_owned(), S(r.status.clone())),
        (ATTR_ENGINE.to_owned(), S(r.engine.clone())),
        (ATTR_TLS_ENABLED.to_owned(), Bool(r.tls_enabled)),
        (
            ATTR_CREATED_AT_SECS.to_owned(),
            N(r.created_at_secs.to_string()),
        ),
        (ATTR_TAGS.to_owned(), encode_tags(&r.tags)),
        (ATTR_VERSION.to_owned(), S(new_version())),
    ])
}

pub(super) fn item_to_record(
    item: &Item,
    endpoint: &ClusterEndpoint,
) -> Result<KvstoreClusterRecord> {
    let get_s = |k: &str| match item.get(k) {
        Some(S(v)) => Ok(v.clone()),
        _ => Err(Error::corruption(format!("missing string attribute '{k}'"))),
    };
    if get_s(ATTR_VERSION)?.is_empty() {
        return Err(Error::corruption("empty cluster record version"));
    }
    let Some(Bool(tls_enabled)) = item.get(ATTR_TLS_ENABLED) else {
        return Err(Error::corruption("missing boolean attribute 'tls_enabled'"));
    };
    let Some(N(raw)) = item.get(ATTR_CREATED_AT_SECS) else {
        return Err(Error::corruption(
            "missing numeric attribute 'created_at_secs'",
        ));
    };
    let created_at_secs = raw
        .parse::<u64>()
        .map_err(|_| Error::corruption("invalid numeric attribute 'created_at_secs'"))?;
    let tags = match item.get(ATTR_TAGS) {
        Some(M(map)) => map
            .iter()
            .map(|(k, v)| match v {
                S(s) => Ok((k.clone(), s.clone())),
                _ => Err(Error::corruption("invalid non-string tag value")),
            })
            .collect::<Result<BTreeMap<_, _>>>()?,
        None => BTreeMap::new(),
        _ => return Err(Error::corruption("invalid tags attribute")),
    };
    Ok(KvstoreClusterRecord {
        namespace: get_s(ATTR_PK)?,
        cluster_id: get_s(ATTR_SK)?,
        status: get_s(ATTR_STATUS)?,
        engine: get_s(ATTR_ENGINE)?,
        endpoint_host: endpoint.host.clone(),
        endpoint_port: endpoint.port,
        tls_enabled: *tls_enabled,
        created_at_secs,
        tags,
    })
}

pub(super) fn stack_binding(item: &Item) -> Result<(&str, &str, u64)> {
    match (
        item.get(STACK_ID),
        item.get(STACK_SCOPE),
        item.get(STACK_REV),
    ) {
        (Some(S(id)), Some(S(scope)), Some(N(rev))) => Ok((
            id,
            scope,
            rev.parse()
                .map_err(|_| Error::corruption("invalid stack revision"))?,
        )),
        _ => Err(Error::conflict("cluster has no stack binding")),
    }
}

pub(super) fn bind(item: &mut Item, id: &str, scope: &str, previous: u64) -> Result<()> {
    let next = previous
        .checked_add(1)
        .ok_or_else(|| Error::conflict("cluster revision exhausted"))?;
    item.insert(STACK_ID.into(), S(id.into()));
    item.insert(STACK_SCOPE.into(), S(scope.into()));
    item.insert(STACK_REV.into(), N(next.to_string()));
    validate_item(item)
}
