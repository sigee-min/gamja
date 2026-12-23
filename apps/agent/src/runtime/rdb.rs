//! Agent-side `:7000` `/v1/rdb/*` [`RdbRpcExtension`] constructor with deterministic
//! multi-disk [`MicroStoreRouter`] shard routing (zero primary fallback).
#![forbid(unsafe_code)]

use contracts::{
    rdb::RdbPort,
    slab::SlabPort,
    sqs::SqsPort,
    storage::KvDurabilityPort,
    table::{PlatformTableClient, PlatformTableEnsurePort, TablePort},
};
use model::Result;
use pool::MicroStoreRouter;
use rdb::{RdbConfig, RdbEngine, RdbStoreRouter};
use std::{env::VarError, sync::Arc};
use transport::RdbRpcExtension;
use volume::Store;

/// Deterministic multi-disk shard router delegating every `(root_db_id, table_oid)` shard key
/// directly to [`MicroStoreRouter::shard_for_key_healthy`] with zero primary fallback.
pub(crate) struct MicroStoreRdbRouter {
    pub(crate) router: Arc<MicroStoreRouter>,
}

pub(crate) fn branch_inventory(
    router: &Arc<MicroStoreRouter>,
    store: &Store,
    id: &contracts::branch::BranchId,
) -> Result<()> {
    rdb::storage::branch_io::RdbBranchAdapter::check_local_creation(
        &MicroStoreRdbRouter {
            router: router.clone(),
        },
        store,
        id,
    )
}

impl RdbStoreRouter for MicroStoreRdbRouter {
    fn store_for_shard(&self, shard_key: &[u8]) -> Result<Arc<Store>> {
        let shard = self.router.shard_for_key_healthy(shard_key)?;
        Ok(shard.engine_composition_store().0)
    }

    fn pin_store_for_shard(&self, shard_key: &[u8]) -> Result<Arc<Store>> {
        let shard = self.router.pin_key_healthy(shard_key)?;
        Ok(shard.engine_composition_store().0)
    }

    fn unpin_shard(&self, shard_key: &[u8]) -> Result<()> {
        self.router.unpin_key(shard_key)
    }

    fn durability_for_store(&self, store: &Store) -> Result<Arc<dyn KvDurabilityPort>> {
        let id = store.id();
        let shards = self.router.shards();
        let shard = shards
            .iter()
            .find(|s| s.store_id() == id)
            .ok_or_else(|| model::Error::Conflict("RDB shard store not found in router".into()))?;
        Ok(shard.kv_durability())
    }

    fn branch_stores(&self) -> Result<Vec<Arc<Store>>> {
        self.router
            .shards()
            .iter()
            .map(|shard| {
                shard.check_healthy()?;
                Ok(shard.engine_composition_store().0)
            })
            .collect()
    }

    fn all_stores(&self) -> Vec<Arc<Store>> {
        self.router
            .shards()
            .iter()
            .map(|shard| shard.engine_composition_store().0)
            .collect()
    }
}

/// Dependencies required to mount `:7000` `/v1/rdb/*` on `gamja-agent`.
pub struct RdbExtensionDeps {
    pub branch_writer: Arc<dyn contracts::table::decision::BranchWriterPort>,
    pub microstore_router: Arc<MicroStoreRouter>,
    pub slab: Arc<dyn SlabPort>,
    pub table: Arc<dyn TablePort>,
    pub ensure: Arc<dyn PlatformTableEnsurePort>,
    pub sqs: Arc<dyn SqsPort>,
}

/// Resolve the RDB engine configuration. Blank region or cluster keeps the default, the password
/// keeps its exact bytes, and a supplied timeout must be unsigned milliseconds (`0` disables).
pub fn rdb_config(
    lookup: impl Fn(&'static str) -> std::result::Result<String, VarError>,
) -> Result<RdbConfig> {
    let value = |name| super::sqs::override_value(&lookup, name);
    let text = |name| value(name).map(|v| v.filter(|v| !v.trim().is_empty()));
    let mut config = RdbConfig::default();
    if let Some(region) = text(model::env::RDB_REGION)? {
        config.region = region;
    }
    if let Some(cluster) = text(model::env::RDB_CLUSTER)? {
        config.default_cluster = cluster;
    }
    let name = model::env::RDB_BOOTSTRAP_PASSWORD;
    if let Some(password) = value(name)?.filter(|v| !v.is_empty()) {
        let verifier = rdb::catalog::scram::hash_scram_sha256(&password)
            .map_err(|_| model::Error::backend_message(format!("{name}: no SCRAM verifier")))?;
        config.bootstrap_scram_verifier = Some(verifier);
    }
    let name = model::env::RDB_IDLE_TX_TIMEOUT_MS;
    if let Some(raw) = value(name)? {
        config.idle_in_transaction_timeout_ms = raw
            .trim()
            .parse()
            .map_err(|_| model::Error::invalid_input(name, "expected unsigned milliseconds"))?;
    }
    Ok(config)
}

/// Build the `:7000` `/v1/rdb/*` RPC extension backed by unconditional [`MicroStoreRouter`],
/// `SlabFabric`, `_gamja.rdb.*` platform tables, and `SqsEngine` transactional outbox delivery.
pub fn build_rdb_extension(deps: RdbExtensionDeps) -> Result<(RdbRpcExtension, Arc<RdbEngine>)> {
    let config = rdb_config(std::env::var)?;

    let store_router: Arc<dyn RdbStoreRouter> = Arc::new(MicroStoreRdbRouter {
        router: deps.microstore_router,
    });
    let platform_tables = PlatformTableClient::new(deps.table, deps.ensure);
    let engine = RdbEngine::open(
        store_router,
        deps.slab,
        platform_tables,
        Some(deps.sqs),
        config,
    )
    .map_err(model::Error::backend)?
    .with_branch_writer(deps.branch_writer);
    let ext = RdbRpcExtension::new(Arc::clone(&engine) as Arc<dyn RdbPort>);
    Ok((ext, engine))
}
