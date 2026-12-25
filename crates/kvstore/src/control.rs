//! Single-authority KVStore cluster control store backed by `_gamja.kvstore.clusters`.
//!
//! Both the Gamja native `/v1/kvstore/clusters` JSON API and the AWS ElastiCache
//! compatibility adapter delegate all cluster lifecycle and tag operations here.

mod record;
mod validation;

pub use self::record::{AWS_WIRE_ENGINE, ClusterEndpoint, KvstoreClusterRecord};
pub use self::validation::{
    CANONICAL_ENGINE, MAX_CLUSTER_ID_LEN, MAX_CLUSTER_TAGS, MAX_ENDPOINT_HOST_LEN,
    MAX_NAMESPACE_LEN, MAX_TAG_KEY_LEN, MAX_TAG_VALUE_LEN, validate_cluster_id, validate_namespace,
    validate_tag_keys, validate_tags,
};

use self::record::{
    ATTR_PK, ATTR_STATUS, ATTR_TAGS, ATTR_TLS_ENABLED, ATTR_VERSION, STACK_ID, STACK_REV,
    STACK_SCOPE, bind, cluster_key, cond_expr, encode_tags, get_item_req, item_to_record,
    new_version, record_to_item, stack_binding, version_condition,
};
use self::validation::{normalize_engine, validate_cluster_ref};
use contracts::{
    stack_rpc::mutation::{Action, MutationContext},
    table::{
        AttributeValue::{Bool, S},
        DeleteItemReq, Item, KeyCondition, KeyScalar, PutItemReq, QueryReq, ReturnValues, TableId,
        TablePort, TransactWriteAction as Write, validate_item,
    },
};
use model::{Error, ErrorKind, Result, time::Clock};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, sync::Arc};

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
pub const MAX_LIST_CLUSTERS_LIMIT: usize = 100;
const MAX_UPDATE_ATTEMPTS: usize = 8;

/// Public ownership evidence read with the cluster in one consistent GET.
#[derive(Serialize)]
pub struct ClusterIdentity {
    pub incarnation: String,
    pub revision: u64,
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
        validate_cluster_ref(&input.namespace, &input.cluster_id)?;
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
        let item = record_to_item(&record);
        validate_item(&item)?;
        self.table
            .put_item(&PutItemReq {
                table_id: self.table_id,
                item,
                condition: Some(cond_expr("attribute_not_exists(pk)")),
                return_values: ReturnValues::None,
            })
            .map_err(|err| match err.kind() {
                ErrorKind::Conflict => Error::Conflict("KVStore cluster already exists".into()),
                _ => err,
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
        read_cluster(self.table.as_ref(), self.table_id, namespace, cluster_id)?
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
            .map(|id| validate_cluster_id(id).map(|()| cluster_key(namespace, id)))
            .transpose()?;
        let resp = self.table.query(&QueryReq {
            table_id: self.table_id,
            index_name: None,
            key_condition: KeyCondition {
                expression: format!("{ATTR_PK} = :pk"),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([(":pk".to_owned(), S(namespace.to_owned()))]),
            },
            filter: None,
            selection: Default::default(),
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
                        .map(|()| sk)
                        .map_err(|_| Error::corruption("invalid cluster continuation"))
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
        validate_cluster_ref(namespace, cluster_id)?;
        let resp = self
            .table
            .delete_item(&DeleteItemReq {
                table_id: self.table_id,
                key: cluster_key(namespace, cluster_id),
                condition: Some(cond_expr("attribute_exists(pk)")),
                return_values: ReturnValues::AllOld,
            })
            .map_err(|err| match err.kind() {
                ErrorKind::Conflict => Error::NotFound,
                _ => err,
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
            let old = read_cluster(self.table.as_ref(), self.table_id, namespace, cluster_id)?
                .ok_or(Error::NotFound)?;
            let version = old
                .get(ATTR_VERSION)
                .cloned()
                .ok_or_else(|| Error::corruption("missing cluster record version"))?;
            let mut record = item_to_record(&old, &self.endpoint)?;
            mutate(&mut record)?;
            let mut item = record_to_item(&record);
            if old.contains_key(STACK_ID) {
                let (id, scope, revision) = stack_binding(&old)?;
                bind(&mut item, id, scope, revision)?;
            }
            validate_item(&item)?;
            match self.table.put_item(&PutItemReq {
                table_id: self.table_id,
                item,
                condition: Some(version_condition(version)),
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

pub fn cluster_available(
    table: &dyn TablePort,
    table_id: TableId,
    namespace: &str,
    cluster_id: &str,
) -> Result<bool> {
    Ok(read_cluster(table, table_id, namespace, cluster_id)?.is_some_and(
        |item| matches!(item.get(ATTR_STATUS), Some(S(status)) if status == CLUSTER_STATUS_AVAILABLE),
    ))
}

fn read_cluster(
    table: &dyn TablePort,
    table_id: TableId,
    namespace: &str,
    cluster_id: &str,
) -> Result<Option<Item>> {
    validate_cluster_ref(namespace, cluster_id)?;
    Ok(table
        .get_item(&get_item_req(table_id, namespace, cluster_id))?
        .item)
}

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
            .get_item(&get_item_req(self.table_id, &c.target.account, &c.name))?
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
        validate_cluster_ref(&c.target.account, &c.name)?;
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
                    record_to_item(&record),
                    cond_expr("attribute_not_exists(pk)"),
                    0,
                )
            }
            Action::Update(id) | Action::Delete(id) => {
                let (mut item, revision) = self.live(id)?;
                if c.expected_revision != Some(revision) {
                    return Err(Error::conflict("stale cluster revision"));
                }
                let Some(S(version)) = item.get(ATTR_VERSION) else {
                    return Err(Error::corruption("missing cluster record version"));
                };
                let condition = version_condition(S(version.clone()));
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
                    item.insert(ATTR_TLS_ENABLED.into(), Bool(tls));
                }
                if let Some(tags) = patch.tags {
                    validate_tags(&tags)?;
                    item.insert(ATTR_TAGS.into(), encode_tags(&tags));
                }
                item.insert(ATTR_VERSION.into(), S(new_version()));
                (id.clone(), item, condition, revision)
            }
            Action::Recover | Action::DisableRetain(_) => return Err(Error::Unauthorized),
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
