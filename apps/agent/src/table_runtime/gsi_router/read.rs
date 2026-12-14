//! Pin one directory for GSI batch resolution and branch owner streams.
use super::{GsiPartitionRouter, GsiPartitionTarget};
use contracts::{
    replication::ReplicaGroupId,
    table::{
        BatchGetReq, BatchGetResp, BatchGetTableKeys, BranchGsiReply, BranchGsiRequest,
        BranchTableRpcReqRef, BranchTableRpcResp, Item, PartitionDirectorySnapshot, PartitionRange,
        StreamConsumerPort, TableId, TableKey, TablePort, TableSchema,
        partition_out_of_split_range,
    },
};
use model::{Error, Result};
use std::{collections::BTreeMap, sync::Arc};
use table::engine::projection::{GsiCandidate, GsiOwner, GsiPage, GsiResolver};

pub trait GsiPeer: StreamConsumerPort {
    fn branch_call(&self, req: BranchTableRpcReqRef<'_>) -> Result<BranchTableRpcResp>;
    fn fenced_batch_get(
        &self,
        fence: (TableId, u64),
        request: &BatchGetReq,
    ) -> Result<BatchGetResp>;
}

impl GsiPeer for transport::TableClient {
    fn branch_call(&self, req: BranchTableRpcReqRef<'_>) -> Result<BranchTableRpcResp> {
        self.call_branch_table(req)
    }
    fn fenced_batch_get(
        &self,
        fence: (TableId, u64),
        request: &BatchGetReq,
    ) -> Result<BatchGetResp> {
        TablePort::with_schema_fences(self, &[fence])
            .ok_or_else(|| Error::conflict("GSI owner cannot enforce schema fence"))?
            .batch_get(request)
    }
}

pub(super) struct RoutedResolver(pub Arc<dyn GsiPartitionRouter>);

struct Page<'a> {
    router: &'a dyn GsiPartitionRouter,
    directory: PartitionDirectorySnapshot,
    owners: BTreeMap<ReplicaGroupId, usize>,
}

impl GsiResolver for RoutedResolver {
    fn begin(&self, table: TableId, owner: GsiOwner<'_>) -> Result<Box<dyn GsiPage + '_>> {
        let directory = self.0.current_directory(table)?;
        directory.validate()?;
        let coordinator = matches!(owner, GsiOwner::Index(..));
        let owner = owner.locate(&directory)?;
        if directory.table_id != table
            || !matches!(self.0.target_for_range(owner)?, GsiPartitionTarget::Local(id) if id == owner.id)
        {
            return Err(partition_out_of_split_range(table, directory.epoch));
        }
        let mut owners = BTreeMap::new();
        if coordinator {
            for (i, range) in directory.partitions.iter().enumerate() {
                owners.entry(range.group_id).or_insert(i);
            }
        }
        Ok(Box::new(Page {
            router: self.0.as_ref(),
            owners,
            directory,
        }))
    }
}

impl GsiPage for Page<'_> {
    fn epoch(&self) -> u64 {
        self.directory.epoch
    }
    fn branch_directory(
        &self,
        _: &table::engine::TableEngine,
        _: TableId,
    ) -> Result<PartitionDirectorySnapshot> {
        if self.owners.len() > 1 {
            self.router.refresh_leaders()?
        }
        Ok(self.directory.clone())
    }
    fn branch_call(
        &self,
        request: &BranchGsiRequest,
        local: &dyn Fn() -> Result<BranchGsiReply>,
    ) -> Result<BranchGsiReply> {
        let index = self
            .owners
            .get(&request.group)
            .ok_or_else(|| Error::conflict("unknown branch owner"))?;
        let owner = &self.directory.partitions[*index];
        match self.router.target_for_range(owner)? {
            GsiPartitionTarget::Local(id) if id == owner.id => local(),
            GsiPartitionTarget::Remote {
                partition_id,
                client,
            } if partition_id == owner.id => {
                match client.branch_call(BranchTableRpcReqRef::Gsi(request))? {
                    BranchTableRpcResp::Gsi(reply) => Ok(reply),
                    BranchTableRpcResp::Err(error) => Err(error.into_model()),
                    _ => Err(Error::corruption("unexpected branch GSI reply")),
                }
            }
            _ => Err(partition_out_of_split_range(request.table, request.epoch)),
        }
    }
    fn resolve(
        &self,
        schema: &TableSchema,
        candidates: &[GsiCandidate],
        local: &dyn Fn(&TableKey) -> Result<Option<Item>>,
    ) -> Result<Vec<Option<Item>>> {
        let mut groups: BTreeMap<ReplicaGroupId, (&PartitionRange, Vec<usize>)> = BTreeMap::new();
        for (ordinal, candidate) in candidates.iter().enumerate() {
            let range = GsiOwner::Base(&candidate.base).locate(&self.directory)?;
            groups
                .entry(range.group_id)
                .or_insert_with(|| (range, Vec::new()))
                .1
                .push(ordinal);
        }
        let mut rows = vec![None; candidates.len()];
        for (range, ordinals) in groups.into_values() {
            match self.router.target_for_range(range)? {
                GsiPartitionTarget::Local(_) => {
                    for ordinal in ordinals {
                        rows[ordinal] = local(&candidates[ordinal].base)?;
                    }
                }
                GsiPartitionTarget::Remote { client, .. } => {
                    fetch_owner(client.as_ref(), schema, candidates, ordinals, &mut rows)?;
                }
            }
        }
        Ok(rows)
    }

    fn revalidate(&self) -> Result<()> {
        let current = self.router.current_directory(self.directory.table_id)?;
        if current != self.directory {
            return Err(partition_out_of_split_range(
                self.directory.table_id,
                current.epoch,
            ));
        }
        Ok(())
    }
}

fn fetch_owner(
    peer: &dyn GsiPeer,
    schema: &TableSchema,
    candidates: &[GsiCandidate],
    ordinals: Vec<usize>,
    rows: &mut [Option<Item>],
) -> Result<()> {
    // During a key move multiple stale index entries can refer to one base key.
    let mut positions = BTreeMap::<_, Vec<usize>>::new();
    let mut keys = Vec::new();
    for ordinal in ordinals {
        let base = &candidates[ordinal].base;
        let slots = positions.entry(base.encode_composite_key()?).or_default();
        if slots.is_empty() {
            keys.push(base.clone());
        }
        slots.push(ordinal);
    }
    let request = BatchGetReq {
        page_bytes: None,
        tables: vec![BatchGetTableKeys {
            table_id: schema.id,
            keys,
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        }],
    };
    let mut reply =
        peer.fenced_batch_get((schema.id, schema.incarnation_fingerprint()), &request)?;
    let Some(table) = reply
        .tables
        .pop()
        .filter(|t| t.table_id == schema.id && reply.tables.is_empty())
    else {
        return Err(Error::corruption("unexpected GSI BatchGet response table"));
    };
    if !table.unprocessed_keys.is_empty() {
        return Err(Error::resource_exhausted(
            "GSI owner deferred keys, retry the page",
        ));
    }
    for item in table.items {
        let key = TableKey::from_item(&item, &schema.key_schema)?.encode_composite_key()?;
        let slots = positions
            .remove(&key)
            .ok_or_else(|| Error::corruption("unexpected GSI BatchGet response key"))?;
        let (&last, others) = slots
            .split_last()
            .ok_or_else(|| Error::corruption("empty GSI candidate group"))?;
        for &ordinal in others {
            rows[ordinal] = Some(item.clone());
        }
        rows[last] = Some(item);
    }
    Ok(())
}
