//! Single-authority KVStore cluster control store backed by `_gamja.kvstore.clusters`.
//!
//! Both the Gamja native `/v1/kvstore/clusters` JSON API and the AWS ElastiCache
//! compatibility adapter delegate all cluster lifecycle and tag operations here.

use contracts::table::{
    AttributeValue, ConditionExpr, DeleteItemReq, GetItemReq, Item, KeyCondition, KeyScalar,
    PutItemReq, QueryReq, ReturnValues, TableId, TableKey, TablePort, validate_item,
};
use model::{Error, ErrorKind, Result, time::Clock};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, hash_map::RandomState},
    hash::BuildHasher,
    net::IpAddr,
    sync::Arc,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateClusterPayload {
    pub cluster_id: String,
    #[serde(default)]
    pub engine: Option<String>,
    #[serde(default)]
    pub tls_enabled: Option<bool>,
    #[serde(default)]
    pub tags: BTreeMap<String, String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PatchClusterPayload {
    #[serde(default)]
    pub tls_enabled: Option<bool>,
    #[serde(default)]
    pub tags: Option<BTreeMap<String, String>>,
}

pub const DEFAULT_KVSTORE_PORT: u16 = 6379;
pub const CLUSTER_STATUS_AVAILABLE: &str = "available";
pub const CANONICAL_ENGINE: &str = "kvstore";
pub const AWS_WIRE_ENGINE: &str = "valkey";
pub const MAX_CLUSTER_TAGS: usize = 50;
pub const MAX_TAG_KEY_LEN: usize = 128;
pub const MAX_TAG_VALUE_LEN: usize = 256;
pub const MAX_CLUSTER_ID_LEN: usize = 63;
pub const MAX_NAMESPACE_LEN: usize = 128;
pub const MAX_ENDPOINT_HOST_LEN: usize = 255;
pub const MAX_LIST_CLUSTERS_LIMIT: usize = 100;

const ATTR_PK: &str = "pk";
const ATTR_SK: &str = "sk";
const ATTR_STATUS: &str = "status";
const ATTR_ENGINE: &str = "engine";
const ATTR_TLS_ENABLED: &str = "tls_enabled";
const ATTR_CREATED_AT_SECS: &str = "created_at_secs";
const ATTR_TAGS: &str = "tags";
const ATTR_VERSION: &str = "record_version";
const MAX_UPDATE_ATTEMPTS: usize = 8;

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

/// Public ownership evidence read with the cluster in one consistent GET.
#[derive(Serialize)]
pub struct ClusterIdentity {
    pub incarnation: String,
    pub revision: u64,
}

impl KvstoreClusterRecord {
    pub const fn aws_wire_engine(&self) -> &'static str {
        AWS_WIRE_ENGINE
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreateClusterInput {
    pub namespace: String,
    pub cluster_id: String,
    pub engine: Option<String>,
    pub tls_enabled: bool,
    pub tags: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ModifyClusterInput {
    pub namespace: String,
    pub cluster_id: String,
    pub tls_enabled: Option<bool>,
    pub tags: Option<BTreeMap<String, String>>,
}

/// One bounded, namespace-scoped page. The continuation is a cluster ID (sort key);
/// callers never supply a partition key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClusterPage {
    pub records: Vec<KvstoreClusterRecord>,
    pub next_token: Option<String>,
}

/// Validated, deployment-wide RESP endpoint. It is configuration, not mutable
/// cluster metadata; records project it from this single authority on every read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClusterEndpoint {
    host: String,
    port: u16,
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

/// Single-authority cluster catalog store over `_gamja.kvstore.clusters` (`TablePort`).
pub struct KvstoreControlStore {
    table_id: TableId,
    table: Arc<dyn TablePort>,
    clock: Arc<dyn Clock>,
    endpoint: ClusterEndpoint,
}

impl KvstoreControlStore {
    pub fn new(
        table_id: TableId,
        table: Arc<dyn TablePort>,
        clock: Arc<dyn Clock>,
        endpoint: ClusterEndpoint,
    ) -> Self {
        Self {
            table_id,
            table,
            clock,
            endpoint,
        }
    }

    pub const fn endpoint_port(&self) -> u16 {
        self.endpoint.port
    }

    pub fn create_cluster(&self, input: CreateClusterInput) -> Result<KvstoreClusterRecord> {
        validate_namespace(&input.namespace)?;
        validate_cluster_id(&input.cluster_id)?;
        let engine = normalize_engine(input.engine.as_deref())?;
        validate_tags(&input.tags)?;

        let record = KvstoreClusterRecord {
            namespace: input.namespace,
            cluster_id: input.cluster_id,
            status: CLUSTER_STATUS_AVAILABLE.to_owned(),
            engine,
            endpoint_host: self.endpoint.host.clone(),
            endpoint_port: self.endpoint.port,
            tls_enabled: input.tls_enabled,
            created_at_secs: self.clock.now_secs(),
            tags: input.tags,
        };
        let item = record_to_item(&record, &new_version());
        validate_item(&item)?;
        self.table
            .put_item(&PutItemReq {
                table_id: self.table_id,
                item,
                condition: Some(cond_expr("attribute_not_exists(pk)")),
                return_values: ReturnValues::None,
            })
            .map_err(|err| {
                if err.kind() == ErrorKind::Conflict {
                    Error::Conflict("KVStore cluster already exists".into())
                } else {
                    err
                }
            })?;
        Ok(record)
    }

    pub fn get_cluster(
        &self,
        namespace: &str,
        cluster_id: &str,
    ) -> Result<Option<KvstoreClusterRecord>> {
        Ok(self
            .cluster_snapshot(namespace, cluster_id)?
            .map(|(record, _)| record))
    }

    pub fn cluster_snapshot(
        &self,
        namespace: &str,
        cluster_id: &str,
    ) -> Result<Option<(KvstoreClusterRecord, Option<ClusterIdentity>)>> {
        self.read_cluster(namespace, cluster_id)?
            .map(|item| {
                let identity = if [STACK_ID, STACK_SCOPE, STACK_REV]
                    .iter()
                    .any(|key| item.contains_key(*key))
                {
                    let (id, _, revision) = stack_binding(&item)?;
                    Some(ClusterIdentity {
                        incarnation: id.into(),
                        revision,
                    })
                } else {
                    None
                };
                Ok((item_to_record(&item, &self.endpoint)?, identity))
            })
            .transpose()
    }

    fn read_cluster(&self, namespace: &str, cluster_id: &str) -> Result<Option<Item>> {
        read_cluster(self.table.as_ref(), self.table_id, namespace, cluster_id)
    }

    pub fn list_clusters(
        &self,
        namespace: &str,
        limit: Option<usize>,
        next_token: Option<&str>,
    ) -> Result<ClusterPage> {
        validate_namespace(namespace)?;
        let capped = limit.unwrap_or(MAX_LIST_CLUSTERS_LIMIT);
        if !(1..=MAX_LIST_CLUSTERS_LIMIT).contains(&capped) {
            return Err(Error::InvalidArgument(
                "cluster list limit must be 1..=100".into(),
            ));
        }
        let exclusive_start_key = next_token
            .map(|id| {
                validate_cluster_id(id)?;
                Ok::<_, Error>(cluster_key(namespace, id))
            })
            .transpose()?;
        let resp = self.table.query(&QueryReq {
            table_id: self.table_id,
            index_name: None,
            key_condition: KeyCondition {
                expression: format!("{ATTR_PK} = :pk"),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([(
                    ":pk".to_owned(),
                    AttributeValue::S(namespace.to_owned()),
                )]),
            },
            filter: None,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: true,
            scan_index_forward: true,
            limit: capped,
            exclusive_start_key,
        })?;
        let next_token = resp
            .last_evaluated_key
            .map(|key| match (key.pk, key.sk) {
                (KeyScalar::String(pk), Some(KeyScalar::String(sk))) if pk == namespace => {
                    validate_cluster_id(&sk)
                        .map_err(|_| Error::corruption("invalid cluster continuation"))?;
                    Ok(sk)
                }
                _ => Err(Error::corruption("invalid cluster continuation key")),
            })
            .transpose()?;
        Ok(ClusterPage {
            records: resp
                .items
                .into_iter()
                .map(|item| item_to_record(&item, &self.endpoint))
                .collect::<Result<_>>()?,
            next_token,
        })
    }

    pub fn modify_cluster(&self, input: ModifyClusterInput) -> Result<KvstoreClusterRecord> {
        self.mutate_cluster(&input.namespace, &input.cluster_id, |record| {
            if let Some(tls) = input.tls_enabled {
                record.tls_enabled = tls;
            }
            if let Some(ref tags) = input.tags {
                validate_tags(tags)?;
                record.tags.clone_from(tags);
            }
            Ok(())
        })
    }

    pub fn delete_cluster(
        &self,
        namespace: &str,
        cluster_id: &str,
    ) -> Result<KvstoreClusterRecord> {
        validate_namespace(namespace)?;
        validate_cluster_id(cluster_id)?;
        let resp = self
            .table
            .delete_item(&DeleteItemReq {
                table_id: self.table_id,
                key: cluster_key(namespace, cluster_id),
                condition: Some(cond_expr("attribute_exists(pk)")),
                return_values: ReturnValues::AllOld,
            })
            .map_err(|err| {
                if err.kind() == ErrorKind::Conflict {
                    Error::NotFound
                } else {
                    err
                }
            })?;
        item_to_record(&resp.attributes.ok_or(Error::NotFound)?, &self.endpoint)
    }

    pub fn add_tags(
        &self,
        namespace: &str,
        cluster_id: &str,
        tags: BTreeMap<String, String>,
    ) -> Result<BTreeMap<String, String>> {
        validate_tags(&tags)?;
        Ok(self
            .mutate_cluster(namespace, cluster_id, |record| {
                record.tags.extend(tags.clone());
                // Recheck against the latest committed row on every CAS attempt.
                validate_tags(&record.tags)
            })?
            .tags)
    }

    pub fn remove_tags(
        &self,
        namespace: &str,
        cluster_id: &str,
        tag_keys: &[String],
    ) -> Result<BTreeMap<String, String>> {
        validate_tag_keys(tag_keys)?;
        Ok(self
            .mutate_cluster(namespace, cluster_id, |record| {
                for key in tag_keys {
                    record.tags.remove(key);
                }
                Ok(())
            })?
            .tags)
    }

    pub fn list_tags(&self, namespace: &str, cluster_id: &str) -> Result<BTreeMap<String, String>> {
        Ok(self
            .get_cluster(namespace, cluster_id)?
            .ok_or(Error::NotFound)?
            .tags)
    }

    /// Conditional replacement is the only metadata mutation path. A new version
    /// on every write (including create) prevents stale writes after delete/recreate.
    fn mutate_cluster(
        &self,
        namespace: &str,
        cluster_id: &str,
        mutate: impl Fn(&mut KvstoreClusterRecord) -> Result<()>,
    ) -> Result<KvstoreClusterRecord> {
        for _ in 0..MAX_UPDATE_ATTEMPTS {
            let old = self
                .read_cluster(namespace, cluster_id)?
                .ok_or(Error::NotFound)?;
            let version = old
                .get(ATTR_VERSION)
                .cloned()
                .ok_or_else(|| Error::corruption("missing cluster record version"))?;
            let mut record = item_to_record(&old, &self.endpoint)?;
            mutate(&mut record)?;
            let mut item = record_to_item(&record, &new_version());
            if old.contains_key(STACK_ID) {
                let (id, scope, revision) = stack_binding(&old)?;
                bind(&mut item, id, scope, revision)?;
            }
            validate_item(&item)?;
            let mut condition = cond_expr(&format!("{ATTR_VERSION} = :version"));
            condition
                .expr_attr_values
                .insert(":version".into(), version);
            match self.table.put_item(&PutItemReq {
                table_id: self.table_id,
                item,
                condition: Some(condition),
                return_values: ReturnValues::None,
            }) {
                Ok(_) => return Ok(record),
                Err(err) if err.kind() == ErrorKind::Conflict => continue,
                Err(err) => return Err(err),
            }
        }
        Err(Error::resource_exhausted(
            "KVStore cluster metadata contention; retry the request",
        ))
    }
}

// Distinct opaque revision tokens across gateway processes and record lifetimes.
// RandomState provides independently seeded hashers; these are equality tokens,
// not credentials or externally exposed identifiers.
fn new_version() -> String {
    format!(
        "{}-{}",
        RandomState::new().hash_one(0_u8),
        RandomState::new().hash_one(1_u8)
    )
}

pub fn validate_cluster_id(cluster_id: &str) -> Result<()> {
    let valid = !cluster_id.is_empty()
        && cluster_id.len() <= MAX_CLUSTER_ID_LEN
        && !cluster_id.starts_with("__")
        && cluster_id
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && cluster_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if !valid {
        return Err(Error::InvalidArgument(
            "cluster_id must be 1..=63 ASCII alphanumeric, '-' or '_' chars".into(),
        ));
    }
    Ok(())
}

pub fn validate_namespace(namespace: &str) -> Result<()> {
    if namespace.is_empty()
        || namespace.len() > MAX_NAMESPACE_LEN
        || namespace.contains(':')
        || namespace.contains('/')
        || namespace.contains("..")
        || namespace.starts_with("__")
    {
        return Err(Error::InvalidArgument("invalid namespace".into()));
    }
    Ok(())
}

pub fn validate_tags(tags: &BTreeMap<String, String>) -> Result<()> {
    if tags.len() > MAX_CLUSTER_TAGS {
        return Err(Error::InvalidArgument(
            format!("cluster tags exceed maximum of {MAX_CLUSTER_TAGS}").into(),
        ));
    }
    for (k, v) in tags {
        validate_tag_key(k)?;
        if v.len() > MAX_TAG_VALUE_LEN {
            return Err(Error::InvalidArgument(
                format!("tag value exceeds {MAX_TAG_VALUE_LEN} bytes").into(),
            ));
        }
    }
    Ok(())
}

pub fn validate_tag_keys(keys: &[String]) -> Result<()> {
    if keys.len() > MAX_CLUSTER_TAGS {
        return Err(Error::InvalidArgument(
            format!("tag keys exceed maximum of {MAX_CLUSTER_TAGS}").into(),
        ));
    }
    for key in keys {
        validate_tag_key(key)?;
    }
    Ok(())
}

fn validate_tag_key(key: &str) -> Result<()> {
    if key.is_empty() || key.len() > MAX_TAG_KEY_LEN || key.starts_with("__") {
        return Err(Error::InvalidArgument(
            format!("tag key must be 1..={MAX_TAG_KEY_LEN} bytes and not start with '__'").into(),
        ));
    }
    Ok(())
}

fn normalize_engine(raw: Option<&str>) -> Result<String> {
    match raw.map(str::trim) {
        None | Some("kvstore") | Some("valkey") | Some("redis") => Ok(CANONICAL_ENGINE.to_owned()),
        Some(other) => Err(Error::InvalidArgument(
            format!("unsupported engine '{other}'; expected 'kvstore' or 'valkey'").into(),
        )),
    }
}

fn valid_public_host(host: &str) -> bool {
    if let Ok(ip) = host.parse::<IpAddr>() {
        let ip = ip.to_canonical();
        return !ip.is_unspecified()
            && !ip.is_multicast()
            && !matches!(ip, IpAddr::V4(v4) if v4.is_broadcast());
    }
    !host.is_empty()
        && host.len() <= MAX_ENDPOINT_HOST_LEN
        && host.strip_suffix('.').unwrap_or(host).split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
                && label.as_bytes().last().is_some_and(u8::is_ascii_alphanumeric)
                && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        // Do not accept malformed IP literals as DNS names.
        && !host.bytes().all(|b| b.is_ascii_digit() || b == b'.')
}

pub fn cluster_available(
    table: &dyn TablePort,
    table_id: TableId,
    namespace: &str,
    cluster_id: &str,
) -> Result<bool> {
    Ok(read_cluster(table, table_id, namespace, cluster_id)?.is_some_and(|item|
        matches!(item.get(ATTR_STATUS), Some(AttributeValue::S(status)) if status == CLUSTER_STATUS_AVAILABLE)))
}

fn read_cluster(
    table: &dyn TablePort,
    table_id: TableId,
    namespace: &str,
    cluster_id: &str,
) -> Result<Option<Item>> {
    validate_namespace(namespace)?;
    validate_cluster_id(cluster_id)?;
    Ok(table
        .get_item(&GetItemReq {
            table_id,
            key: cluster_key(namespace, cluster_id),
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })?
        .item)
}

fn cluster_key(namespace: &str, cluster_id: &str) -> TableKey {
    TableKey {
        pk: KeyScalar::String(namespace.to_owned()),
        sk: Some(KeyScalar::String(cluster_id.to_owned())),
    }
}

fn cond_expr(expression: &str) -> ConditionExpr {
    ConditionExpr {
        expression: expression.to_owned(),
        expr_attr_names: BTreeMap::new(),
        expr_attr_values: BTreeMap::new(),
    }
}

fn record_to_item(r: &KvstoreClusterRecord, version: &str) -> Item {
    let tags = r
        .tags
        .iter()
        .map(|(k, v)| (k.clone(), AttributeValue::S(v.clone())))
        .collect();
    Item::from([
        (ATTR_PK.to_owned(), AttributeValue::S(r.namespace.clone())),
        (ATTR_SK.to_owned(), AttributeValue::S(r.cluster_id.clone())),
        (ATTR_STATUS.to_owned(), AttributeValue::S(r.status.clone())),
        (ATTR_ENGINE.to_owned(), AttributeValue::S(r.engine.clone())),
        (
            ATTR_TLS_ENABLED.to_owned(),
            AttributeValue::Bool(r.tls_enabled),
        ),
        (
            ATTR_CREATED_AT_SECS.to_owned(),
            AttributeValue::N(r.created_at_secs.to_string()),
        ),
        (ATTR_TAGS.to_owned(), AttributeValue::M(tags)),
        (
            ATTR_VERSION.to_owned(),
            AttributeValue::S(version.to_owned()),
        ),
    ])
}

fn item_to_record(item: &Item, endpoint: &ClusterEndpoint) -> Result<KvstoreClusterRecord> {
    let get_s = |k: &str| match item.get(k) {
        Some(AttributeValue::S(v)) => Ok(v.clone()),
        _ => Err(Error::Corruption(
            format!("missing string attribute '{k}'").into(),
        )),
    };
    let get_u64 = |k: &str| match item.get(k) {
        Some(AttributeValue::N(raw)) => raw
            .parse::<u64>()
            .map_err(|_| Error::Corruption(format!("invalid numeric attribute '{k}'").into())),
        _ => Err(Error::Corruption(
            format!("missing numeric attribute '{k}'").into(),
        )),
    };
    if get_s(ATTR_VERSION)?.is_empty() {
        return Err(Error::corruption("empty cluster record version"));
    }
    let Some(AttributeValue::Bool(tls_enabled)) = item.get(ATTR_TLS_ENABLED) else {
        return Err(Error::Corruption(
            "missing boolean attribute 'tls_enabled'".into(),
        ));
    };
    let tags = match item.get(ATTR_TAGS) {
        Some(AttributeValue::M(map)) => map
            .iter()
            .map(|(k, v)| match v {
                AttributeValue::S(s) => Ok((k.clone(), s.clone())),
                _ => Err(Error::Corruption("invalid non-string tag value".into())),
            })
            .collect::<Result<BTreeMap<_, _>>>()?,
        None => BTreeMap::new(),
        _ => return Err(Error::Corruption("invalid tags attribute".into())),
    };
    Ok(KvstoreClusterRecord {
        namespace: get_s(ATTR_PK)?,
        cluster_id: get_s(ATTR_SK)?,
        status: get_s(ATTR_STATUS)?,
        engine: get_s(ATTR_ENGINE)?,
        endpoint_host: endpoint.host.clone(),
        endpoint_port: endpoint.port,
        tls_enabled: *tls_enabled,
        created_at_secs: get_u64(ATTR_CREATED_AT_SECS)?,
        tags,
    })
}

const STACK_ID: &str = "stack_id";
const STACK_SCOPE: &str = "stack_scope";
const STACK_REV: &str = "stack_revision";

fn stack_binding(item: &Item) -> Result<(&str, &str, u64)> {
    match (
        item.get(STACK_ID),
        item.get(STACK_SCOPE),
        item.get(STACK_REV),
    ) {
        (
            Some(AttributeValue::S(id)),
            Some(AttributeValue::S(scope)),
            Some(AttributeValue::N(rev)),
        ) => Ok((
            id,
            scope,
            rev.parse()
                .map_err(|_| Error::corruption("invalid stack revision"))?,
        )),
        _ => Err(Error::conflict("cluster has no stack binding")),
    }
}

fn bind(item: &mut Item, id: &str, scope: &str, previous: u64) -> Result<()> {
    let next = previous
        .checked_add(1)
        .ok_or_else(|| Error::conflict("cluster revision exhausted"))?;
    item.insert(STACK_ID.into(), AttributeValue::S(id.into()));
    item.insert(STACK_SCOPE.into(), AttributeValue::S(scope.into()));
    item.insert(STACK_REV.into(), AttributeValue::N(next.to_string()));
    validate_item(item)
}

use contracts::{
    stack_rpc::mutation::{Action, MutationContext},
    table::TransactWriteAction as Write,
};

/// Reads only the existing cluster table. The publication owner commits this
/// conditional image together with the lease, epoch checks and receipt.
pub struct ClusterPublication<'a> {
    pub table: &'a dyn TablePort,
    pub table_id: TableId,
    pub context: &'a MutationContext,
    pub scope: &'a str,
}

impl ClusterPublication<'_> {
    fn live(&self, id: &str) -> Result<(Item, u64)> {
        let c = self.context;
        let item = self
            .table
            .get_item(&GetItemReq {
                table_id: self.table_id,
                key: cluster_key(&c.target.account, &c.name),
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            })?
            .item
            .ok_or_else(|| Error::conflict("cluster removed"))?;
        let (owner, scope, revision) = stack_binding(&item)?;
        if owner != id || self.scope != scope || revision == 0 {
            return Err(Error::conflict("cluster incarnation changed"));
        }
        Ok((item, revision))
    }

    pub fn recover(&self, id: &str) -> Result<u64> {
        Ok(self.live(id)?.1)
    }

    pub fn plan(&self, body: &[u8]) -> Result<(String, Write)> {
        let c = self.context;
        let table_id = self.table_id;
        let invalid = || Error::InvalidArgument("invalid signed cluster operation".into());
        validate_namespace(&c.target.account)?;
        validate_cluster_id(&c.name)?;
        if model::ChunkId::from_bytes(body).0 != c.payload {
            return Err(Error::Unauthorized);
        }
        let (id, mut item, condition, revision) = match &c.action {
            Action::Create => {
                let input: CreateClusterPayload =
                    serde_json::from_slice(body).map_err(|_| invalid())?;
                if input.cluster_id != c.name {
                    return Err(Error::Unauthorized);
                }
                validate_tags(&input.tags)?;
                let record = KvstoreClusterRecord {
                    namespace: c.target.account.clone(),
                    cluster_id: input.cluster_id,
                    status: CLUSTER_STATUS_AVAILABLE.into(),
                    engine: normalize_engine(input.engine.as_deref())?,
                    endpoint_host: String::new(),
                    endpoint_port: 0,
                    tls_enabled: input.tls_enabled.ok_or_else(invalid)?,
                    created_at_secs: model::time::now_secs(),
                    tags: input.tags,
                };
                (
                    new_version(),
                    record_to_item(&record, &new_version()),
                    cond_expr("attribute_not_exists(pk)"),
                    0,
                )
            }
            Action::Update(id) | Action::Delete(id) => {
                let (mut item, revision) = self.live(id)?;
                if c.expected_revision != Some(revision) {
                    return Err(Error::conflict("stale cluster revision"));
                }
                let Some(AttributeValue::S(version)) = item.get(ATTR_VERSION) else {
                    return Err(Error::corruption("missing cluster record version"));
                };
                let mut condition = cond_expr("record_version = :version");
                condition
                    .expr_attr_values
                    .insert(":version".into(), AttributeValue::S(version.clone()));
                if matches!(c.action, Action::Delete(_)) {
                    if !body.is_empty() {
                        return Err(invalid());
                    }
                    return Ok((
                        id.clone(),
                        Write::Delete {
                            table_id,
                            key: cluster_key(&c.target.account, &c.name),
                            condition: Some(condition),
                        },
                    ));
                }
                let patch: PatchClusterPayload =
                    serde_json::from_slice(body).map_err(|_| invalid())?;
                if patch.tls_enabled.is_none() && patch.tags.is_none() {
                    return Err(invalid());
                }
                if let Some(tls) = patch.tls_enabled {
                    item.insert(ATTR_TLS_ENABLED.into(), AttributeValue::Bool(tls));
                }
                if let Some(tags) = patch.tags {
                    validate_tags(&tags)?;
                    item.insert(
                        ATTR_TAGS.into(),
                        AttributeValue::M(
                            tags.into_iter()
                                .map(|(k, v)| (k, AttributeValue::S(v)))
                                .collect(),
                        ),
                    );
                }
                item.insert(ATTR_VERSION.into(), AttributeValue::S(new_version()));
                (id.clone(), item, condition, revision)
            }
            Action::Recover => return Err(Error::Unauthorized),
        };
        bind(&mut item, &id, self.scope, revision)?;
        Ok((
            id,
            Write::Put {
                table_id,
                item,
                condition: Some(condition),
            },
        ))
    }
}
