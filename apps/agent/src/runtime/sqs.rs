//! Agent-side `:7000` `/v1/sqs/*` [`SqsRpcExtension`] constructor with deterministic
//! multi-disk [`MicroStoreRouter`] shard routing (zero Disk-0 pinning).
#![forbid(unsafe_code)]

use contracts::{
    slab::SlabPort,
    storage::KvDurabilityPort,
    table::{PlatformTableEnsurePort, TablePort},
};
use model::Result;
use pool::MicroStoreRouter;
use sqs::{SqsConfig, SqsEngine, SqsRpcExtension, SqsStoreRouter};
use std::{env::VarError, sync::Arc};
use volume::Store;

/// Deterministic multi-disk shard router delegating every queue's `OverlayWal` cells to
/// [`MicroStoreRouter::shard_for_key_healthy`] across all healthy shards.
pub struct MicroStoreSqsRouter {
    router: Arc<MicroStoreRouter>,
}

impl MicroStoreSqsRouter {
    pub fn new(router: Arc<MicroStoreRouter>) -> Self {
        Self { router }
    }
}

impl SqsStoreRouter for MicroStoreSqsRouter {
    fn open_queue_handles(
        &self,
        shard_key: &[u8],
    ) -> Result<(Arc<Store>, Arc<dyn KvDurabilityPort>)> {
        let route_key = pool::microstore::sqs_queue_route_key(shard_key);
        let shard = self.router.pin_key_healthy(&route_key)?;
        Ok((shard.engine_composition_store().0, shard.kv_durability()))
    }

    fn unpin_queue(&self, shard_key: &[u8]) -> Result<()> {
        let route_key = pool::microstore::sqs_queue_route_key(shard_key);
        self.router.unpin_key(&route_key)
    }
}

/// The one override rule of the RDB and SQS extensions: absent is `None`, and a supplied value
/// that cannot be read is an error naming only the setting.
pub(super) fn override_value(
    lookup: impl Fn(&'static str) -> std::result::Result<String, VarError>,
    name: &'static str,
) -> Result<Option<String>> {
    match lookup(name) {
        Ok(value) => Ok(Some(value)),
        Err(VarError::NotPresent) => Ok(None),
        Err(VarError::NotUnicode(_)) => Err(model::Error::invalid_input(name, "not valid Unicode")),
    }
}

/// Resolve the SQS engine configuration; blank text keeps the engine default.
pub fn sqs_config(
    lookup: impl Fn(&'static str) -> std::result::Result<String, VarError>,
) -> Result<SqsConfig> {
    let text =
        |name| override_value(&lookup, name).map(|value| value.filter(|v| !v.trim().is_empty()));
    let mut config = SqsConfig::default();
    if let Some(region) = text(model::env::SQS_REGION)? {
        config.region = region;
    }
    if let Some(base) = text(model::env::SQS_ENDPOINT_BASE)? {
        config.endpoint_base = base;
    }
    Ok(config)
}

/// Build the `:7000` `/v1/sqs/*` RPC extension backed by unconditional [`MicroStoreRouter`],
/// `storage.slab_plane.fabric`, and the node's `TablePort` + `PlatformTableEnsurePort`.
pub fn build_sqs_extension(
    router: Arc<MicroStoreRouter>,
    slab: Arc<dyn SlabPort>,
    table: Arc<dyn TablePort>,
    ensure: Arc<dyn PlatformTableEnsurePort>,
) -> Result<SqsRpcExtension> {
    let config = sqs_config(std::env::var)?;
    let store_router: Arc<dyn SqsStoreRouter> = Arc::new(MicroStoreSqsRouter::new(router));
    let engine = SqsEngine::open_with_router(store_router, slab, table, ensure, config);
    Ok(SqsRpcExtension::new(engine))
}
