//! Multi-partition fan-out dispatch, cursor-resumable scan/query traversal, and
//! directory-refresh retry coordination for [`PooledTableClient`].

mod batch;
mod search;

use super::{PooledTableClient, TableClient};
use contracts::table::{
    Item, PartitionDirectorySnapshot, PartitionId, PartitionRange, QueryReq, QueryResp, ScanReq,
    ScanResp, TableId, TableKey, TablePort, TableScanPort, TableSchema, gsi_partition_index,
    is_partition_moved_error,
};
use model::Result;
use std::sync::Arc;

/// Dispatches `jobs` inline when `jobs.len() <= 1` and via `global_fanout_pool()` otherwise,
/// preserving exact input order.
pub(super) fn dispatch_fanout<J, R, F>(jobs: Vec<J>, run: F) -> Result<Vec<R>>
where
    J: Send + 'static,
    R: Send + 'static,
    F: Fn(J) -> R + Send + Sync + 'static,
{
    if jobs.len() <= 1 {
        return Ok(jobs.into_iter().map(run).collect());
    }
    model::exec::global_fanout_pool().map(jobs, run)
}

/// Collects parallel partition results in partition order, surfacing any stale-partition
/// routing error immediately so [`PooledTableClient::execute_with_dir_retry`] refreshes.
pub(super) fn collect_fanout_results<T>(results: Vec<Result<T>>) -> Result<Vec<T>> {
    let mut out = Vec::with_capacity(results.len());
    let mut first_err: Option<model::Error> = None;
    for res in results {
        match res {
            Ok(val) if first_err.is_none() => out.push(val),
            Ok(_) => {}
            Err(err) if is_partition_moved_error(&err) => return Err(err),
            Err(err) => {
                first_err.get_or_insert(err);
            }
        }
    }
    first_err.map_or(Ok(out), Err)
}

fn find_start_partition(partitions: &[PartitionRange], pk: &[u8]) -> usize {
    let idx = partitions.partition_point(|p| p.start_key.as_slice() <= pk);
    if idx > 0 && partitions[idx - 1].contains(pk) {
        idx - 1
    } else {
        0
    }
}

fn ordered_query_partitions(
    req: &QueryReq,
    partitions: &[PartitionRange],
    schema: Option<&TableSchema>,
) -> Result<Vec<usize>> {
    if let Some((index_name, gsi_pk_bytes)) =
        schema.and_then(|s| req.extract_gsi_partition_key_bytes(s))
    {
        let idx = gsi_partition_index(index_name, &gsi_pk_bytes, partitions.len())?;
        return Ok(vec![idx]);
    }
    Ok(match (&req.exclusive_start_key, req.scan_index_forward) {
        (Some(k), true) => {
            let start = find_start_partition(partitions, &k.encode_partition_key()?);
            (start..partitions.len()).collect()
        }
        (Some(k), false) => {
            let start = find_start_partition(partitions, &k.encode_partition_key()?);
            (0..=start).rev().collect()
        }
        (None, true) => (0..partitions.len()).collect(),
        (None, false) => (0..partitions.len()).rev().collect(),
    })
}

impl PooledTableClient {
    pub(super) fn single_partition_client(
        &self,
        dir: &PartitionDirectorySnapshot,
    ) -> Result<Arc<TableClient>> {
        match dir.partitions.first() {
            Some(part) => self.client_for_range(part),
            None if self.is_platform() => Err(model::Error::resource_exhausted(
                "platform partition unavailable",
            )),
            None => self.primary_client(),
        }
    }

    pub(super) fn client_for_partition_id(
        &self,
        dir: &PartitionDirectorySnapshot,
        pid: PartitionId,
    ) -> Result<Arc<TableClient>> {
        match dir.partitions.iter().find(|p| p.id == pid) {
            Some(part) => self.client_for_range(part),
            None if self.is_platform() => Err(model::Error::resource_exhausted(
                "platform partition unavailable",
            )),
            None => self.primary_client(),
        }
    }

    pub(super) fn execute_with_dir_retry<T>(
        &self,
        table_id: TableId,
        op: impl Fn(&PartitionDirectorySnapshot) -> Result<T>,
    ) -> Result<T> {
        let dir = self.directory_for(table_id)?;
        let res = Self::with_partition_moved_retry(
            Self::MAX_MOVED_RETRIES,
            dir,
            || self.refresh_directory(table_id),
            |dir, _| op(dir),
        );
        if let Err(ref err) = res
            && Self::is_schema_stale_error(err)
        {
            self.invalidate_table(table_id);
        }
        res
    }

    fn key_from_last_item(&self, table_id: TableId, item: &Item) -> Option<TableKey> {
        let schema = self.schema_for(table_id).ok()?;
        TableKey::from_item(item, &schema.key_schema).ok()
    }

    pub(super) fn execute_scan(&self, req: &ScanReq) -> Result<ScanResp> {
        self.execute_with_dir_retry(req.table_id, |dir| self.scan_with_dir(req, dir))
    }

    fn scan_with_dir(&self, req: &ScanReq, dir: &PartitionDirectorySnapshot) -> Result<ScanResp> {
        if dir.partitions.len() <= 1 {
            return self.single_partition_client(dir)?.scan(req);
        }
        let start_idx = match &req.exclusive_start_key {
            Some(k) => find_start_partition(&dir.partitions, &k.encode_partition_key()?),
            None => 0,
        };
        let (mut items, mut scanned_count, mut last_key) = (Vec::new(), 0usize, None);
        let mut sub_req = req.clone();
        for (offset, part) in dir.partitions[start_idx..].iter().enumerate() {
            let remaining = req.limit.saturating_sub(items.len());
            if remaining == 0 {
                break;
            }
            sub_req.limit = remaining;
            if offset > 0 {
                sub_req.exclusive_start_key = None;
            }
            let sub = self.client_for_range(part)?.scan(&sub_req)?;
            scanned_count = scanned_count.saturating_add(sub.scanned_count);
            items.extend(sub.items);
            if sub.last_evaluated_key.is_some() {
                last_key = sub.last_evaluated_key;
                break;
            }
            if items.len() >= req.limit && start_idx + offset + 1 < dir.partitions.len() {
                last_key = items
                    .last()
                    .and_then(|item| self.key_from_last_item(req.table_id, item));
                break;
            }
        }
        Ok(ScanResp {
            items,
            last_evaluated_key: last_key,
            scanned_count,
        })
    }

    pub(super) fn execute_query(&self, req: &QueryReq) -> Result<QueryResp> {
        let schema = self.schema_for(req.table_id).ok();
        if let Some(ref s) = schema
            && let Some(pk_bytes) = req.extract_base_partition_key_bytes(s)
        {
            return self.execute_for_key(req.table_id, &pk_bytes, |c| c.query(req));
        }
        self.execute_with_dir_retry(req.table_id, |dir| {
            self.query_fanout_with_dir(req, dir, schema.as_deref())
        })
    }

    fn query_fanout_with_dir(
        &self,
        req: &QueryReq,
        dir: &PartitionDirectorySnapshot,
        schema: Option<&TableSchema>,
    ) -> Result<QueryResp> {
        if dir.partitions.len() <= 1 {
            return self.single_partition_client(dir)?.query(req);
        }
        let ordered = ordered_query_partitions(req, &dir.partitions, schema)?;
        if ordered.len() == 1 {
            return self
                .client_for_range(&dir.partitions[ordered[0]])?
                .query(req);
        }
        let (mut items, mut scanned_count, mut last_key) = (Vec::new(), 0usize, None);
        let mut sub_req = req.clone();
        for (step, &part_idx) in ordered.iter().enumerate() {
            let remaining = req.limit.saturating_sub(items.len());
            if remaining == 0 {
                break;
            }
            sub_req.limit = remaining;
            if step > 0 {
                sub_req.exclusive_start_key = None;
            }
            let sub = self
                .client_for_range(&dir.partitions[part_idx])?
                .query(&sub_req)?;
            scanned_count = scanned_count.saturating_add(sub.scanned_count);
            items.extend(sub.items);
            if sub.last_evaluated_key.is_some() {
                last_key = sub.last_evaluated_key;
                break;
            }
            if items.len() >= req.limit && step + 1 < ordered.len() {
                last_key = items
                    .last()
                    .and_then(|item| self.key_from_last_item(req.table_id, item));
                break;
            }
        }
        Ok(QueryResp {
            items,
            last_evaluated_key: last_key,
            scanned_count,
        })
    }
}
