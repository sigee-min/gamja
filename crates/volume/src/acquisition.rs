//! Embedded conditional projection of the same receipts used by Tier 1.
use crate::{DEFAULT_KV_COMMIT_TIMEOUT, KvGuard, KvOp, Store};
use contracts::{slab::publication::AcquisitionStore, storage::KvBatchOp as Op};
use model::{Error, Result};

impl AcquisitionStore for Store {
    fn read_receipt(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        Ok(self.get(key)?.map(|v| v.to_vec()))
    }
    fn project_local(&self, decision: &contracts::slab::publication::Decision<'_>) -> Result<u64> {
        let mut guards = Vec::new();
        let mut edits = Vec::new();
        for op in decision.local_ops()? {
            match *op {
                Op::AssertEq(k, v) => guards.push(KvGuard::Equal(k, v)),
                Op::AssertAbsent(k) => guards.push(KvGuard::Absent(k)),
                Op::Put(k, v) => edits.push(KvOp::Put(k, v)),
                Op::Delete(k) => edits.push(KvOp::Delete(k)),
            }
        }
        self.commit_kv_ops_checked_with_generation(&guards, &edits, DEFAULT_KV_COMMIT_TIMEOUT)?
            .ok_or_else(|| Error::Conflict("slab receipt condition failed".into()))
    }
}
