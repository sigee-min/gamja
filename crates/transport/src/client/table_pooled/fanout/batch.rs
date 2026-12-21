//! Key-grouped `BatchGet` and `BatchWrite` fan-out for [`PooledTableClient`]:
//! one attempt-local routing loop, original unprocessed order, and 1-hop refresh
//! for moved work only.

use super::dispatch_fanout;
use crate::client::table_pooled::PooledTableClient;
use contracts::table::{
    BatchGetReq, BatchGetResp, BatchWriteOp, BatchWriteReq, BatchWriteResp, BatchWriteTableOps,
    PartitionId, TableId, TableKey, TablePort, batch_read, is_partition_moved_error,
    is_schema_stale_error,
};
use model::{Error, Result};
use std::{collections::BTreeMap, sync::Arc};

impl batch_read::BatchRoute for PooledTableClient {
    type Target = (TableId, Option<PartitionId>);
    type Failure = Error;
    fn error(error: Error) -> Error {
        error
    }
    fn target(&self, table: TableId, key: &TableKey) -> Result<Self::Target> {
        let dir = self.directory_for(table)?;
        let pid = (dir.partitions.len() > 1)
            .then(|| dir.locate(&key.encode_partition_key()?).map(|r| r.id))
            .transpose()?;
        Ok((table, pid))
    }
    fn port(&self, (table, pid): Self::Target) -> Result<Arc<dyn TablePort>> {
        let dir = self.directory_for(table)?;
        Ok(match pid {
            Some(pid) => self.client_for_partition_id(&dir, pid)?,
            None => self.single_partition_client(&dir)?,
        })
    }
    fn refresh(&self, table: TableId) -> Result<()> {
        self.refresh_directory(table).map(drop)
    }
}

fn collect_unprocessed(
    tid: TableId,
    all_ops: &[BatchWriteOp],
    slots: &[usize],
    resp: BatchWriteResp,
    out: &mut Vec<(usize, BatchWriteOp)>,
) -> Result<()> {
    let mut cursor = 0usize;
    for t in resp.unprocessed {
        if t.table_id != tid {
            return Err(Error::corruption("batch write unprocessed table mismatch"));
        }
        for op in t.ops {
            let pos = (0..slots.len())
                .map(|o| (cursor + o) % slots.len())
                .find(|&i| all_ops[slots[i]] == op && !out.iter().any(|(s, _)| *s == slots[i]))
                .ok_or_else(|| Error::corruption("batch write unprocessed op mismatch"))?;
            out.push((slots[pos], op));
            cursor = (pos + 1) % slots.len();
        }
    }
    Ok(())
}

impl PooledTableClient {
    pub(in crate::client::table_pooled) fn execute_batch_get(
        &self,
        req: &BatchGetReq,
    ) -> Result<BatchGetResp> {
        batch_read::collect(req, self.max_item_bytes(), self).map(|(reply, _)| reply)
    }

    pub(in crate::client::table_pooled) fn execute_batch_write(
        &self,
        req: &BatchWriteReq,
    ) -> Result<BatchWriteResp> {
        let mut unprocessed = Vec::new();
        for entry in req.tables.iter().filter(|e| !e.ops.is_empty()) {
            let ops = self.batch_write_table(entry)?;
            if !ops.is_empty() {
                unprocessed.push(BatchWriteTableOps {
                    table_id: entry.table_id,
                    ops,
                });
            }
        }
        Ok(BatchWriteResp { unprocessed })
    }

    fn batch_write_table(&self, entry: &BatchWriteTableOps) -> Result<Vec<BatchWriteOp>> {
        let tid = entry.table_id;
        let mut dir = self.directory_for(tid)?;
        let mut pending: Option<Vec<usize>> = None;
        let mut unprocessed = Vec::new();
        let mut attempt = 0usize;
        loop {
            let count = pending.as_ref().map_or(entry.ops.len(), Vec::len);
            let slot_at = |i| pending.as_ref().map_or(i, |s| s[i]);
            let jobs = if dir.partitions.len() <= 1 {
                let (slots, ops) = match pending.take() {
                    None => ((0..entry.ops.len()).collect(), entry.ops.clone()),
                    Some(s) => {
                        let ops = s.iter().map(|&i| entry.ops[i].clone()).collect();
                        (s, ops)
                    }
                };
                vec![(self.single_partition_client(&dir)?, slots, ops)]
            } else {
                let has_put =
                    (0..count).any(|i| matches!(entry.ops[slot_at(i)], BatchWriteOp::Put(_)));
                let schema = has_put.then(|| self.schema_for(tid)).transpose()?;
                let mut grouped: BTreeMap<PartitionId, (Vec<usize>, Vec<BatchWriteOp>)> =
                    BTreeMap::new();
                for idx in 0..count {
                    let slot = slot_at(idx);
                    let op = &entry.ops[slot];
                    let pk = match op {
                        BatchWriteOp::Put(it) => TableKey::from_item(
                            it,
                            &schema.as_ref().ok_or(Error::NotFound)?.key_schema,
                        )?
                        .encode_partition_key()?,
                        BatchWriteOp::Delete(k) => k.encode_partition_key()?,
                    };
                    let b = grouped.entry(dir.locate(&pk)?.id).or_default();
                    b.0.push(slot);
                    b.1.push(op.clone());
                }
                grouped
                    .into_iter()
                    .map(|(pid, (s, ops))| Ok((self.client_for_partition_id(&dir, pid)?, s, ops)))
                    .collect::<Result<Vec<_>>>()?
            };
            let mut moved = Vec::new();
            for (slots, res) in dispatch_fanout(jobs, move |(c, slots, ops)| {
                let req = BatchWriteReq {
                    tables: vec![BatchWriteTableOps { table_id: tid, ops }],
                };
                (slots, c.batch_write(&req))
            })? {
                match res {
                    Ok(resp) => {
                        collect_unprocessed(tid, &entry.ops, &slots, resp, &mut unprocessed)?
                    }
                    Err(e) if attempt < Self::MAX_MOVED_RETRIES && is_partition_moved_error(&e) => {
                        moved.extend(slots);
                    }
                    Err(e) => {
                        if is_schema_stale_error(&e) {
                            self.invalidate_table(tid);
                        }
                        return Err(e);
                    }
                }
            }
            if moved.is_empty() {
                unprocessed.sort_unstable_by_key(|(s, _)| *s);
                return Ok(unprocessed.into_iter().map(|(_, op)| op).collect());
            }
            moved.sort_unstable();
            pending = Some(moved);
            dir = self.refresh_directory(tid)?;
            attempt += 1;
        }
    }
}
