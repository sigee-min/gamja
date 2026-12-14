//! Partition-aware GSI outbox routing (`RoutedGsiRecordSink`) resolving each `gsi_pk`
//! deterministically via `PartitionDirectorySnapshot::locate_gsi` (`gsi_partition_index`),
//! delivering locally when co-located and via pooled keep-alive peer RPC when remote.

mod read;
pub use read::GsiPeer;

use super::workers::GsiRecordSink;
use arc_swap::{ArcSwap, ArcSwapOption};
use contracts::{
    replication::ReplicaGroupId,
    table::{
        ApplyGsiBatchReq, GsiMutation, PartitionDirectorySnapshot, PartitionId, PartitionRange,
        StreamConsumerPort, TableId, TableSchema, TableStreamRecord,
    },
};
use model::{Error, Result, cache::ShardedTtlClockCache};
use std::{
    collections::{BTreeMap, HashMap},
    net::SocketAddr,
    sync::Arc,
    time::Duration,
};
use table::{
    engine::{
        TableEngine,
        projection::{extract_gsi_keys, project_gsi_item},
    },
    workers::{GsiApplier, GsiApplyStep},
};
use transport::{ControllerClient, DirectPeerPool, SharedClusterMap, TableDirectoryRequest};

const DIR_CACHE_CAP: usize = 1024;
const DIR_CACHE_TTL: Duration = Duration::from_secs(5);
const REMOTE_GSI_RPC_TIMEOUT: Duration = Duration::from_secs(10);

/// Delivery destination for one routed GSI mutation batch.
pub enum GsiPartitionTarget {
    /// Target partition is co-located on this local [`TableEngine`].
    Local(PartitionId),
    /// A remote peer supports both CDC delivery and fenced owner reads.
    Remote {
        partition_id: PartitionId,
        client: Arc<dyn GsiPeer>,
    },
}

/// Resolves a table's [`PartitionDirectorySnapshot`] and partition delivery targets for GSI writes.
pub trait GsiPartitionRouter: Send + Sync {
    fn directory(&self, table_id: TableId) -> Result<PartitionDirectorySnapshot>;
    /// Bypass any write-routing cache when validating a query page.
    fn current_directory(&self, table_id: TableId) -> Result<PartitionDirectorySnapshot> {
        self.directory(table_id)
    }
    /// Resolve promoted primaries once per distributed branch operation.
    fn refresh_leaders(&self) -> Result<()> {
        Ok(())
    }
    fn target_for_range(&self, range: &PartitionRange) -> Result<GsiPartitionTarget>;
}

/// Single-partition local router for standalone / controller-less agent topologies.
#[derive(Clone, Copy, Debug)]
pub struct LocalPartitionRouter {
    local_partition_id: PartitionId,
    local_group_id: ReplicaGroupId,
}

impl LocalPartitionRouter {
    pub fn new(local_partition_id: PartitionId, local_group_id: ReplicaGroupId) -> Self {
        Self {
            local_partition_id,
            local_group_id,
        }
    }
}

impl GsiPartitionRouter for LocalPartitionRouter {
    fn directory(&self, table_id: TableId) -> Result<PartitionDirectorySnapshot> {
        Ok(PartitionDirectorySnapshot {
            table_id,
            epoch: 1,
            partitions: vec![PartitionRange {
                id: self.local_partition_id,
                table_id,
                start_key: Vec::new(),
                end_key: None,
                group_id: self.local_group_id,
                epoch: 1,
            }],
        })
    }

    fn target_for_range(&self, range: &PartitionRange) -> Result<GsiPartitionTarget> {
        Ok(GsiPartitionTarget::Local(range.id))
    }
}

/// Hot-swappable [`GsiPartitionRouter`] allowing [`crate::runtime::microstore_routing::MicroStoreTableRouter`]
/// to attach a cluster-backed router once controller bootstrap completes.
pub struct DynamicGsiPartitionRouter {
    slot: Arc<ArcSwapOption<Arc<dyn GsiPartitionRouter>>>,
    fallback: LocalPartitionRouter,
}

impl DynamicGsiPartitionRouter {
    pub fn new(
        slot: Arc<ArcSwapOption<Arc<dyn GsiPartitionRouter>>>,
        local_partition_id: PartitionId,
        local_group_id: ReplicaGroupId,
    ) -> Self {
        Self {
            slot,
            fallback: LocalPartitionRouter::new(local_partition_id, local_group_id),
        }
    }
}

impl GsiPartitionRouter for DynamicGsiPartitionRouter {
    fn refresh_leaders(&self) -> Result<()> {
        if let Some(router) = self.slot.load_full() {
            router.refresh_leaders()?
        }
        Ok(())
    }
    fn current_directory(&self, table_id: TableId) -> Result<PartitionDirectorySnapshot> {
        if let Some(router) = self.slot.load_full() {
            return router.current_directory(table_id);
        }
        self.fallback.current_directory(table_id)
    }

    fn directory(&self, table_id: TableId) -> Result<PartitionDirectorySnapshot> {
        if let Some(router) = self.slot.load_full() {
            return router.directory(table_id);
        }
        self.fallback.directory(table_id)
    }

    fn target_for_range(&self, range: &PartitionRange) -> Result<GsiPartitionTarget> {
        if let Some(router) = self.slot.load_full() {
            return router.target_for_range(range);
        }
        self.fallback.target_for_range(range)
    }
}

/// Controller-backed [`GsiPartitionRouter`] resolving multi-partition directories and routing
/// remote GSI mutations over the node's pooled keep-alive [`DirectPeerPool`].
pub struct ClusterGsiPartitionRouter {
    local_partition_id: PartitionId,
    local_group_id: ReplicaGroupId,
    controller: ControllerClient,
    cluster_map: SharedClusterMap,
    peer_pool: Arc<DirectPeerPool>,
    dir_cache: ShardedTtlClockCache<TableId, Arc<PartitionDirectorySnapshot>>,
    group_addrs: ArcSwap<HashMap<ReplicaGroupId, SocketAddr>>,
}

impl ClusterGsiPartitionRouter {
    pub fn new(
        local_partition_id: PartitionId,
        local_group_id: ReplicaGroupId,
        controller: ControllerClient,
        cluster_map: SharedClusterMap,
        peer_pool: Arc<DirectPeerPool>,
    ) -> Self {
        Self {
            local_partition_id,
            local_group_id,
            controller,
            cluster_map,
            peer_pool,
            dir_cache: ShardedTtlClockCache::new(DIR_CACHE_CAP, DIR_CACHE_TTL),
            group_addrs: ArcSwap::from_pointee(HashMap::new()),
        }
    }

    fn refresh_group_addrs(&self) -> Result<Arc<HashMap<ReplicaGroupId, SocketAddr>>> {
        // Non-blocking incremental `/v1/ctrl/watch-delta` sync; the map lock is never held
        // across the RPC.
        self.cluster_map.sync(&self.controller, 0)?;
        let map = self.cluster_map.read(|state| {
            let addr_by_replica: HashMap<_, _> = state
                .endpoints()
                .into_iter()
                .filter_map(|ep| ep.replica_id.map(|rep| (rep, ep.address)))
                .collect();
            state
                .replica_groups()
                .filter_map(|grp| {
                    let addr = addr_by_replica.get(&grp.leader_replica)?;
                    Some((grp.group_id, *addr))
                })
                .collect::<HashMap<_, _>>()
        });
        let arc = Arc::new(map);
        self.group_addrs.store(Arc::clone(&arc));
        Ok(arc)
    }

    fn addr_for_group(&self, group_id: ReplicaGroupId) -> Result<SocketAddr> {
        if let Some(addr) = self.group_addrs.load().get(&group_id).copied() {
            return Ok(addr);
        }
        let refreshed = self.refresh_group_addrs()?;
        refreshed.get(&group_id).copied().ok_or_else(|| {
            Error::ResourceExhausted(format!("no live endpoint for GSI group {group_id:?}").into())
        })
    }
}

impl GsiPartitionRouter for ClusterGsiPartitionRouter {
    fn refresh_leaders(&self) -> Result<()> {
        self.refresh_group_addrs().map(|_| ())
    }
    fn current_directory(&self, table_id: TableId) -> Result<PartitionDirectorySnapshot> {
        let dir = self
            .controller
            .table_directory(&TableDirectoryRequest::by_id(table_id))?;
        dir.validate()?;
        self.dir_cache.insert(table_id, Arc::new(dir.clone()));
        Ok(dir)
    }

    fn directory(&self, table_id: TableId) -> Result<PartitionDirectorySnapshot> {
        if let Some(cached) = self.dir_cache.get(&table_id) {
            return Ok((*cached).clone());
        }
        match self.current_directory(table_id) {
            Err(Error::NotFound) => {
                LocalPartitionRouter::new(self.local_partition_id, self.local_group_id)
                    .directory(table_id)
            }
            result => result,
        }
    }

    fn target_for_range(&self, range: &PartitionRange) -> Result<GsiPartitionTarget> {
        if range.group_id == self.local_group_id {
            return Ok(GsiPartitionTarget::Local(range.id));
        }
        let addr = self.addr_for_group(range.group_id)?;
        let client = self.peer_pool.table_client(addr, REMOTE_GSI_RPC_TIMEOUT)?;
        Ok(GsiPartitionTarget::Remote {
            partition_id: range.id,
            client: Arc::new(client),
        })
    }
}

/// Partition-aware [`GsiRecordSink`] routing every GSI mutation deterministically to the single
/// partition owning `gsi_partition_index(index_name, gsi_pk_ord, P)`.
///
/// Delivers directly into local `TableEngine` when co-located (collapsing single-partition tables
/// into one atomic CDC-ack transaction) and via pooled peer RPC when remote.
pub struct RoutedGsiRecordSink {
    engine: TableEngine,
    router: Arc<dyn GsiPartitionRouter>,
}

impl RoutedGsiRecordSink {
    pub fn new(engine: TableEngine, router: Arc<dyn GsiPartitionRouter>) -> Self {
        Self { engine, router }
    }

    pub fn local(
        engine: TableEngine,
        local_partition_id: PartitionId,
        local_group_id: ReplicaGroupId,
    ) -> Self {
        Self::new(
            engine,
            Arc::new(LocalPartitionRouter::new(
                local_partition_id,
                local_group_id,
            )),
        )
    }
}

impl GsiRecordSink for RoutedGsiRecordSink {
    fn resolver(&self) -> Arc<dyn table::engine::projection::GsiResolver> {
        Arc::new(read::RoutedResolver(self.router.clone()))
    }

    fn apply_batch(&self, schema: &TableSchema, records: &[TableStreamRecord]) -> Result<()> {
        if schema.gsis.is_empty() || records.is_empty() {
            return Ok(());
        }
        let dir = self.router.directory(schema.id)?;
        GsiApplier::new(&self.engine).admit_routed_batch(
            schema.id,
            dir.epoch,
            records[0].sequence,
        )?;
        let mut by_partition: BTreeMap<PartitionId, (PartitionRange, Vec<GsiMutation>)> =
            BTreeMap::new();

        for record in records {
            for gsi in &schema.gsis {
                let old_keys = record
                    .old_image
                    .as_ref()
                    .and_then(|item| extract_gsi_keys(item, gsi).ok().flatten());
                let new_keys = record
                    .new_image
                    .as_ref()
                    .and_then(|item| extract_gsi_keys(item, gsi).ok().flatten());

                if let Some((old_pk, old_sk)) = &old_keys
                    && new_keys.as_ref() != Some(&(old_pk.clone(), old_sk.clone()))
                {
                    let pk_ord = old_pk.encode_order_key()?;
                    let range = dir.locate_gsi(&gsi.name, &pk_ord)?;
                    by_partition
                        .entry(range.id)
                        .or_insert_with(|| (range.clone(), Vec::new()))
                        .1
                        .push(GsiMutation::Delete {
                            index_name: gsi.name.clone(),
                            gsi_pk: old_pk.clone(),
                            gsi_sk: old_sk.clone(),
                            base_key: record.key.clone(),
                        });
                }

                if let (Some((new_pk, new_sk)), Some(item)) = (new_keys, record.new_image.as_ref())
                {
                    let pk_ord = new_pk.encode_order_key()?;
                    let range = dir.locate_gsi(&gsi.name, &pk_ord)?;
                    let projected_item = project_gsi_item(item, schema, gsi).into_owned();
                    by_partition
                        .entry(range.id)
                        .or_insert_with(|| (range.clone(), Vec::new()))
                        .1
                        .push(GsiMutation::Put {
                            index_name: gsi.name.clone(),
                            gsi_pk: new_pk,
                            gsi_sk: new_sk,
                            base_key: record.key.clone(),
                            projected_item,
                        });
                }
            }
        }

        let mut remote_jobs: Vec<(Arc<dyn StreamConsumerPort>, ApplyGsiBatchReq)> = Vec::new();
        for (partition_id, (range, mutations)) in by_partition {
            if mutations.is_empty() {
                continue;
            }
            let req = ApplyGsiBatchReq {
                directory_epoch: dir.epoch,
                table_id: schema.id,
                partition_id,
                mutations,
            };
            match self.router.target_for_range(&range)? {
                GsiPartitionTarget::Local(_) => {
                    self.engine.apply_gsi_batch(&req)?;
                }
                GsiPartitionTarget::Remote { client, .. } => {
                    remote_jobs.push((client, req));
                }
            }
        }

        if remote_jobs.len() == 1 {
            let (client, req) = &remote_jobs[0];
            client.apply_gsi_batch(req)?;
        } else if remote_jobs.len() > 1 {
            let outcomes = model::exec::global_fanout_pool()
                .map(remote_jobs, |(client, req)| client.apply_gsi_batch(&req))?;
            for res in outcomes {
                res?;
            }
        }
        Ok(())
    }

    fn try_apply_local_batch(
        &self,
        table_id: TableId,
        limit: usize,
    ) -> Option<Result<GsiApplyStep>> {
        let dir = self.router.directory(table_id).ok()?;
        if dir.partitions.len() == 1
            && matches!(
                self.router.target_for_range(&dir.partitions[0]),
                Ok(GsiPartitionTarget::Local(_))
            )
        {
            return Some(
                GsiApplier::new(&self.engine).apply_local_at_epoch(table_id, limit, dir.epoch),
            );
        }
        None
    }
}
