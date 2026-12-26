//! `TKV1` binary wire encoding, direct store application, and key/payload validation for [`TableWriteTx`].

use super::{StagedValue, TableWriteTx};
use branch::keys as br_keys;
use contracts::{
    slab::CommitGuards,
    table::{TABLE_KEY_PREFIX, TableKvOp, encode_tkv1_ops, is_auto_rag_kv_key},
};
use model::{Error, Result};
use std::time::Duration;
use volume::{KvOp, KvWrite, Store, tree::MAX_KEY_BYTES};

pub(super) struct GuardedCommit {
    pub(super) deadline: Option<model::KvCommitDeadline>,
    predicates: Vec<(Vec<u8>, Option<volume::Value>)>,
}

impl TableWriteTx {
    /// Preserve the raw bytes behind each validated row condition through
    /// serialization, including the decision CAS or local token absence.
    pub(crate) fn guard_before(
        &mut self,
        deadline: model::KvCommitDeadline,
        key: &[u8],
    ) -> Result<()> {
        self.guard_key(key, Some(deadline))
    }

    pub(crate) fn guard_key(
        &mut self,
        key: &[u8],
        deadline: Option<model::KvCommitDeadline>,
    ) -> Result<()> {
        let expected = self
            .snapshot_ref()
            .ok_or(contracts::table::TableConflict::SnapshotReleased)?
            .get(key)?;
        let guard = self.guarded.get_or_insert_with(|| GuardedCommit {
            deadline,
            predicates: Vec::new(),
        });
        if guard.deadline != deadline {
            return Err(Error::Conflict("mixed transaction deadlines".into()));
        }
        guard.predicates.push((key.to_vec(), expected));
        Ok(())
    }

    pub(super) fn apply_before(
        &self,
        store: &Store,
        scope: u64,
        timeout: Duration,
        guard: &GuardedCommit,
        held: &mut CommitGuards,
    ) -> Result<bool> {
        let guards: Vec<_> = guard
            .predicates
            .iter()
            .map(|(key, value)| match value {
                None => volume::KvGuard::Absent(key),
                Some(v) => volume::KvGuard::Equal(key, v),
            })
            .collect();
        match guard.deadline {
            Some(deadline) => {
                let ops = self.kv_ops();
                let write = KvWrite {
                    ops: &ops,
                    held: std::mem::take(held),
                };
                store.commit_kv_ops_before(scope, deadline, &guards, write, timeout)
            }
            None if self.requires_cow_generation() => store.transaction_wait(timeout, |tx| {
                for (key, expected) in &guard.predicates {
                    if tx.get(key)?.as_deref() != expected.as_deref() {
                        return Ok(false);
                    }
                }
                tx.attach_commit_guards(held);
                self.stage_cow(tx)?;
                Ok(true)
            }),
            None => {
                let ops = self.kv_ops();
                let write = KvWrite {
                    ops: &ops,
                    held: std::mem::take(held),
                };
                store
                    .commit_kv_ops_checked_with_generation(&guards, write, timeout)
                    .map(|generation| generation.is_some())
            }
        }
    }

    fn kv_ops(&self) -> Vec<KvOp<'_>> {
        self.staged
            .iter()
            .map(|(key, val)| match val {
                StagedValue::Put { bytes, .. } => KvOp::Put(key, bytes),
                StagedValue::Delete => KvOp::Delete(key),
            })
            .collect()
    }

    /// Encodes all staged puts and deletes into a `TKV1` batch payload.
    pub fn encode_tkv1(&self) -> Result<Vec<u8>> {
        let ops = self.staged.iter().map(|(key, val)| match val {
            StagedValue::Put { bytes, .. } => TableKvOp::Put(key.as_slice(), bytes.as_slice()),
            StagedValue::Delete => TableKvOp::Delete(key.as_slice()),
        });
        if let Some(guard) = &self.guarded {
            if guard.deadline.is_some() && self.requires_cow_generation() {
                return Err(Error::FeatureNotActive);
            }
            let predicates = guard.predicates.iter().map(|(key, value)| match value {
                None => TableKvOp::AssertAbsent(key),
                Some(v) => TableKvOp::AssertEq(key, v),
            });
            let mut guarded = predicates.chain(ops).collect::<Vec<_>>();
            self.append_row_releases(&mut guarded)?;
            return encode_tkv1_ops(guarded, self.estimated_bytes);
        }
        if self.row_releases.is_empty() {
            return encode_tkv1_ops(ops, self.estimated_bytes);
        }
        let mut batch = ops.collect::<Vec<_>>();
        self.append_row_releases(&mut batch)?;
        encode_tkv1_ops(batch, self.estimated_bytes)
    }

    pub(super) fn requires_cow_generation(&self) -> bool {
        self.staged.keys().any(|key| is_cow_gen_key(key))
    }

    /// Applies all staged mutations atomically to `store` within `timeout`.
    ///
    /// Pure KV batches commit via [`Store::commit_kv_ops`] (RPO=0 delta overlay WAL);
    /// batches containing CoW generation branch keys delegate to [`Self::apply_to_store_cow`].
    /// `held` owns what the staged rows name; the commit takes it over.
    pub fn apply_to_store(
        &self,
        store: &Store,
        timeout: Duration,
        held: &mut CommitGuards,
    ) -> Result<u64> {
        if self.staged.is_empty() {
            return store.generation();
        }
        if !self.requires_cow_generation() {
            let ops = self.kv_ops();
            let write = KvWrite {
                ops: &ops,
                held: std::mem::take(held),
            };
            return store.commit_kv_ops_with_generation(write, timeout);
        }
        store
            .local_cow_transaction_wait_with_generation(timeout, |tx| {
                tx.attach_commit_guards(held);
                self.stage_cow(tx)
            })
            .map(|(_, generation)| generation)
    }

    /// Applies all staged mutations via [`Store::transaction_wait`] (CoW B+Tree commit).
    ///
    /// Reserved for DDL mutations (`CreateTable`, `DeleteTable`) and branch CoW gen keys
    /// that must advance `store.generation()`.
    pub fn apply_to_store_cow(
        &self,
        store: &Store,
        timeout: Duration,
        held: &mut CommitGuards,
    ) -> Result<()> {
        if self.staged.is_empty() {
            return Ok(());
        }
        store.transaction_wait(timeout, |tx| {
            tx.attach_commit_guards(held);
            self.stage_cow(tx)
        })
    }

    fn stage_cow(&self, tx: &mut volume::Transaction<'_>) -> Result<()> {
        for (key, val) in &self.staged {
            match val {
                StagedValue::Put { bytes, .. } => tx.put(key, bytes)?,
                StagedValue::Delete => tx.delete(key)?,
            }
        }
        Ok(())
    }
}

pub(super) fn is_cow_gen_key(key: &[u8]) -> bool {
    key.starts_with(br_keys::HIST)
        || key.starts_with(br_keys::HIST_GEN)
        || key.starts_with(contracts::branch_cow::pins::PREFIX)
        || key == br_keys::MAIN_LAST_GEN
}

fn check_key_len(key: &[u8], label: &str) -> Result<()> {
    if key.len() > MAX_KEY_BYTES {
        return Err(Error::InvalidArgument(
            format!("{label} exceeds volume max key bytes").into(),
        ));
    }
    Ok(())
}

pub(super) fn validate_table_key(key: &[u8]) -> Result<()> {
    if !key.starts_with(TABLE_KEY_PREFIX) {
        return Err(Error::InvalidArgument(
            "table write key must start with \\x82tbl/ prefix".into(),
        ));
    }
    check_key_len(key, "table write key")
}

pub(super) fn validate_branch_key(key: &[u8]) -> Result<()> {
    if !br_keys::is_internal_branch_key(key) {
        return Err(Error::InvalidArgument(
            "branch write key must belong to internal branch keyspace".into(),
        ));
    }
    check_key_len(key, "branch write key")
}

pub(super) fn validate_auto_rag_key(key: &[u8]) -> Result<()> {
    if !is_auto_rag_kv_key(key) {
        return Err(Error::InvalidArgument(
            "Auto-RAG write key must belong to \\x82rag_* namespace".into(),
        ));
    }
    check_key_len(key, "Auto-RAG write key")
}

pub(super) fn entry_wire_len_parts(key_len: usize, value: &StagedValue) -> usize {
    match value {
        StagedValue::Put { bytes, .. } => 1 + 4 + key_len + 4 + bytes.len(),
        StagedValue::Delete => 1 + 4 + key_len,
    }
}
