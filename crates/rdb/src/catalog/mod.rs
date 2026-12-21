//! Distributed SQL catalog persisted in `_gamja.rdb.{clusters,databases,schemas,tables,indexes,roles,snapshots}`
//! via [`PlatformTableClient`] with conditional CAS OID/epoch allocation and bounded
//! epoch-keyed caches (`model::cache::ShardedCache`).

pub mod codec;
mod ops;
pub mod publication;
pub mod scram;
mod table_io;
pub mod types;

pub use types::{
    ClusterMeta, ColumnDef, DatabaseMeta, ExtensionMeta, IndexMeta, IndexMethod, RoleMeta,
    SchemaMeta, SnapshotMeta, TableConstraint, TableMeta, VectorOpClass,
};

use codec::{CatalogRecord, decode_catalog_record, encode_catalog_record};
use contracts::{
    rdb::{RdbError, RdbErrorCode, RdbResult},
    table::{
        AttributeValue, ConditionExpr, DeleteItemReq, GetItemReq, KeyScalar, PlatformTableClient,
        ReturnValues, TableId, TableKey, platform_specs::rdb_platform_table_specs,
    },
};
use model::{Error, cache::ShardedCache, time::now_ms};
use parking_lot::Mutex;
use std::{
    collections::BTreeMap,
    sync::atomic::{AtomicU64, Ordering},
};

const CATALOG_CACHE_CAP: usize = 4096;
const FIRST_USER_OID: u32 = 16384;
const MAX_CATALOG_CAS_RETRIES: usize = 128;

#[derive(Clone, Copy, Debug)]
pub(super) struct EnsuredRdbTables {
    pub(super) clusters: TableId,
    pub(super) databases: TableId,
    pub(super) schemas: TableId,
    pub(super) tables: TableId,
    pub(super) indexes: TableId,
    pub(super) roles: TableId,
    pub(super) snapshots: TableId,
}

/// Distributed `_gamja.rdb.*` catalog with conditional CAS metadata updates and bounded
/// live-`schema_epoch`-keyed caches.
pub struct RdbCatalog {
    pub(super) client: PlatformTableClient,
    tables: Mutex<Option<EnsuredRdbTables>>,
    bootstrapped: ShardedCache<String, bool>,
    bootstrap_scram_verifier: Option<String>,
    schema_epoch: AtomicU64,
    pub(super) db_cluster_cache: ShardedCache<u32, String>,
    pub(super) table_cache: ShardedCache<(u64, u32, String, String), TableMeta>,
    pub(super) index_cache: ShardedCache<(u64, u32), Vec<IndexMeta>>,
}

impl RdbCatalog {
    pub fn new(client: PlatformTableClient) -> Self {
        Self::with_bootstrap_scram_verifier(client, None)
    }

    pub fn with_bootstrap_scram_verifier(
        client: PlatformTableClient,
        bootstrap_scram_verifier: Option<String>,
    ) -> Self {
        Self {
            client,
            tables: Mutex::new(None),
            bootstrapped: ShardedCache::new(CATALOG_CACHE_CAP),
            bootstrap_scram_verifier,
            schema_epoch: AtomicU64::new(1),
            db_cluster_cache: ShardedCache::new(CATALOG_CACHE_CAP),
            table_cache: ShardedCache::new(CATALOG_CACHE_CAP),
            index_cache: ShardedCache::new(CATALOG_CACHE_CAP),
        }
    }

    pub fn schema_epoch(&self) -> u64 {
        self.schema_epoch.load(Ordering::Acquire)
    }

    /// Read the authoritative live `schema_epoch` for `cluster_id` from `_gamja.rdb.clusters`.
    pub fn live_cluster_epoch(&self, cluster_id: &str) -> RdbResult<u64> {
        let cid = normalize_ident(cluster_id, "default");
        let tables = self.ensure_tables()?;
        let resp = self
            .client
            .tables()
            .get_item(&GetItemReq {
                table_id: tables.clusters,
                key: table_io::table_key(&cid, None),
                consistent_read: true,
                projection_expr: Some("schema_epoch".into()),
                expr_attr_names: BTreeMap::new(),
            })
            .map_err(RdbError::from_model_error)?;
        let Some(item) = resp.item else {
            return Err(RdbError::internal(format!(
                "missing cluster catalog record for \"{cid}\""
            )));
        };
        let ep = match item.get("schema_epoch") {
            Some(AttributeValue::N(raw)) => raw.parse::<u64>().map_err(|_| {
                RdbError::internal(format!("invalid schema_epoch for cluster \"{cid}\""))
            })?,
            _ => {
                return Err(RdbError::internal(format!(
                    "missing numeric schema_epoch for cluster \"{cid}\""
                )));
            }
        };
        self.schema_epoch.store(ep, Ordering::Release);
        Ok(ep)
    }

    pub(super) fn live_epoch_for_db(&self, db_id: u32) -> RdbResult<u64> {
        if let Some(cid) = self.db_cluster_cache.get(&db_id) {
            self.live_cluster_epoch(&cid)
        } else {
            self.live_cluster_epoch("default")
        }
    }

    pub(super) fn bump_epoch(&self, cluster_id: &str) -> RdbResult<u64> {
        self.cas_update_cluster(cluster_id, |cluster| {
            cluster.schema_epoch = cluster.schema_epoch.saturating_add(1);
            cluster.schema_epoch
        })
    }

    pub(super) fn ensure_tables(&self) -> RdbResult<EnsuredRdbTables> {
        let mut guard = self.tables.lock();
        if let Some(t) = *guard {
            return Ok(t);
        }
        let specs = rdb_platform_table_specs();
        let ids = self
            .client
            .ensure_tables(&specs)
            .map_err(RdbError::from_model_error)?;
        if ids.len() != 7 {
            return Err(RdbError::internal("missing ensured _gamja.rdb.* tables"));
        }
        let ensured = EnsuredRdbTables {
            clusters: ids[0],
            databases: ids[1],
            schemas: ids[2],
            tables: ids[3],
            indexes: ids[4],
            roles: ids[5],
            snapshots: ids[6],
        };
        *guard = Some(ensured);
        Ok(ensured)
    }

    /// Ensure default cluster, `postgres` database, `public` schema, `postgres` superuser
    /// (with `rds_iam` membership and optional bootstrap SCRAM verifier), and `rds_iam` role exist.
    pub fn ensure_bootstrap(&self, cluster_id: &str) -> RdbResult<()> {
        let cid = normalize_ident(cluster_id, "default");
        if self.bootstrapped.get(&cid).unwrap_or(false) {
            return Ok(());
        }
        let _ = self.get_or_init_cluster(&cid)?;
        for (name, is_admin) in [("rds_iam", false), ("postgres", true)] {
            if self.get_role(&cid, name)?.is_none() {
                let _ = self.put_role_if_absent(&RoleMeta {
                    role_oid: self.alloc_oid(&cid)?,
                    cluster_id: cid.clone(),
                    name: name.into(),
                    can_login: is_admin,
                    is_superuser: is_admin,
                    scram_verifier: is_admin
                        .then(|| self.bootstrap_scram_verifier.clone())
                        .flatten(),
                    member_of: if is_admin {
                        vec!["rds_iam".into()]
                    } else {
                        Vec::new()
                    },
                    created_at_ms: now_ms(),
                })?;
            }
        }
        if self.get_database(&cid, "postgres")?.is_none() {
            let db_id = self.alloc_oid(&cid)?;
            if self.put_database_if_absent(&DatabaseMeta {
                db_id,
                cluster_id: cid.clone(),
                name: "postgres".into(),
                owner: "postgres".into(),
                parent_db_id: None,
                branch_id: None,
                base_snapshot_seq: 0,
                extensions: Vec::new(),
                created_at_ms: now_ms(),
            })? {
                self.put_schema(&SchemaMeta {
                    schema_oid: self.alloc_oid(&cid)?,
                    db_id,
                    name: "public".into(),
                    owner: "postgres".into(),
                })?;
            }
        }
        self.bootstrapped.insert(cid, true);
        Ok(())
    }

    /// Atomically allocate a strictly unique OID for `cluster_id` using conditional CAS retries.
    pub fn alloc_oid(&self, cluster_id: &str) -> RdbResult<u32> {
        self.cas_update_cluster(cluster_id, |cluster| {
            let oid = cluster.next_oid.max(FIRST_USER_OID);
            cluster.next_oid = oid.saturating_add(1);
            oid
        })
    }

    pub fn require_database(&self, cluster_id: &str, db_name: &str) -> RdbResult<DatabaseMeta> {
        self.ensure_bootstrap(cluster_id)?;
        self.get_database(cluster_id, db_name)?.ok_or_else(|| {
            RdbError::new(
                RdbErrorCode::InvalidCatalogName,
                format!("database \"{db_name}\" does not exist"),
            )
        })
    }

    pub fn clone_database_metadata(
        &self,
        cluster_id: &str,
        src: &DatabaseMeta,
        dst: &DatabaseMeta,
    ) -> RdbResult<()> {
        for mut schema in self.list_schemas(src.db_id)? {
            schema.db_id = dst.db_id;
            self.put_schema(&schema)?;
        }
        for mut tbl in self.list_tables(src.db_id)? {
            tbl.db_id = dst.db_id;
            self.put_table(cluster_id, &tbl)?;
        }
        for mut ix in self.list_indexes(src.db_id)? {
            ix.db_id = dst.db_id;
            self.put_index(cluster_id, &ix)?;
        }
        Ok(())
    }

    fn cas_update_cluster<T>(
        &self,
        cluster_id: &str,
        mut mutate: impl FnMut(&mut ClusterMeta) -> T,
    ) -> RdbResult<T> {
        let tables = self.ensure_tables()?;
        let cid = normalize_ident(cluster_id, "default");
        for attempt in 0..MAX_CATALOG_CAS_RETRIES {
            let mut cluster = self.get_or_init_cluster(&cid)?;
            let expected_epoch = cluster.schema_epoch;
            let expected_next_oid = cluster.next_oid;
            let out = mutate(&mut cluster);
            let item = build_cluster_item(&cluster)?;
            let cond = ConditionExpr {
                expression: "schema_epoch = :expected_epoch AND next_oid = :expected_oid"
                    .to_owned(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([
                    (
                        ":expected_epoch".to_owned(),
                        AttributeValue::N(expected_epoch.to_string()),
                    ),
                    (
                        ":expected_oid".to_owned(),
                        AttributeValue::N(expected_next_oid.to_string()),
                    ),
                ]),
            };
            match self.put_raw_conditional(tables.clusters, item, Some(cond)) {
                Ok(()) => {
                    self.schema_epoch
                        .store(cluster.schema_epoch, Ordering::Release);
                    return Ok(out);
                }
                Err(Error::Conflict(_)) => {
                    if attempt >= 2 {
                        std::thread::yield_now();
                    }
                    continue;
                }
                Err(err) => return Err(RdbError::from_model_error(err)),
            }
        }
        Err(RdbError::serialization_failure(
            "RDB catalog cluster CAS retry limit exceeded",
        ))
    }

    fn get_or_init_cluster(&self, cluster_id: &str) -> RdbResult<ClusterMeta> {
        let tables = self.ensure_tables()?;
        let cid = normalize_ident(cluster_id, "default");
        if let Some(existing) = self.load_cluster(tables.clusters, &cid)? {
            self.schema_epoch
                .store(existing.schema_epoch, Ordering::Release);
            return Ok(existing);
        }
        let created = ClusterMeta {
            cluster_id: cid.clone(),
            schema_epoch: 1,
            next_oid: FIRST_USER_OID,
            created_at_ms: now_ms(),
        };
        let item = build_cluster_item(&created)?;
        let cond = ConditionExpr {
            expression: "attribute_not_exists(cluster_id)".to_owned(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::new(),
        };
        let cluster = match self.put_raw_conditional(tables.clusters, item, Some(cond)) {
            Ok(()) => created,
            Err(Error::Conflict(_)) => self
                .load_cluster(tables.clusters, &cid)?
                .ok_or_else(|| RdbError::internal("cluster disappeared during CAS init"))?,
            Err(err) => return Err(RdbError::from_model_error(err)),
        };
        self.schema_epoch
            .store(cluster.schema_epoch, Ordering::Release);
        Ok(cluster)
    }

    fn load_cluster(&self, table_id: TableId, cid: &str) -> RdbResult<Option<ClusterMeta>> {
        let Some(item) = self.get_raw(table_id, cid, None)? else {
            return Ok(None);
        };
        match decode_item_record(&item)? {
            CatalogRecord::Cluster(c) => Ok(Some(c)),
            _ => Err(RdbError::internal("corrupt cluster catalog record")),
        }
    }
}

fn build_cluster_item(c: &ClusterMeta) -> RdbResult<BTreeMap<String, AttributeValue>> {
    let payload = encode_catalog_record(&CatalogRecord::Cluster(c.clone()))
        .map_err(RdbError::from_model_error)?;
    Ok(BTreeMap::from([
        ("cluster_id".into(), AttributeValue::S(c.cluster_id.clone())),
        (
            "schema_epoch".into(),
            AttributeValue::N(c.schema_epoch.to_string()),
        ),
        ("next_oid".into(), AttributeValue::N(c.next_oid.to_string())),
        ("payload".into(), AttributeValue::B(payload)),
    ]))
}

pub(super) fn decode_item_record(
    item: &BTreeMap<String, AttributeValue>,
) -> RdbResult<CatalogRecord> {
    let Some(AttributeValue::B(bytes)) = item.get("payload") else {
        return Err(RdbError::internal("catalog item missing binary payload"));
    };
    decode_catalog_record(bytes).map_err(RdbError::from_model_error)
}

pub(super) fn normalize_ident(raw: &str, fallback: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        fallback.to_owned()
    } else {
        trimmed.to_ascii_lowercase()
    }
}
