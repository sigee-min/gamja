use contracts::{storage::KvDurabilityPort, table::TableId};
use model::Result;
use std::sync::Arc;

/// Classification of write operations passed to [`BridgeSlot`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteOpKind {
    CreateTable,
    UpdateTableSchema,
    DeleteTable,
    UpdateTableBinding,
    PutItem,
    UpdateItem,
    DeleteItem,
    BatchWrite,
    TransactWrite,
    PrepareTransact,
    CommitTransact,
    AbortTransact,
    TtlReap,
    VectorCompact,
    VectorDirectoryMigration,
    CdcAck,
    GsiApply,
    SplitImport,
    SplitSeal,
    BranchTimestamp,
    BranchHistoryIndex,
    AutoRagMeta,
}

/// Contextual metadata for a durable table mutation.
#[derive(Clone, Debug)]
pub struct WriteContext {
    pub table_id: TableId,
    pub kind: WriteOpKind,
}

/// Optional [`KvDurabilityPort`] wrapper defaulting to standalone local execution (`None`).
#[derive(Clone)]
pub(crate) struct BridgeSlot(Option<Arc<dyn KvDurabilityPort>>);

impl BridgeSlot {
    pub(crate) fn configured(&self) -> bool {
        self.0.is_some()
    }
    pub(crate) fn table_acquisitions(
        &self,
    ) -> Result<Option<Box<dyn contracts::slab::acquisition::TableAcquisitions>>> {
        match &self.0 {
            Some(port) => Arc::clone(port).table_acquisitions(),
            None => Ok(None),
        }
    }

    pub(super) fn durability(&self) -> Arc<dyn KvDurabilityPort> {
        self.0
            .clone()
            .unwrap_or_else(|| Arc::new(contracts::storage::NoopKvDurabilityPort))
    }
    pub(crate) const fn none() -> Self {
        Self(None)
    }

    pub(crate) fn some(bridge: Arc<dyn KvDurabilityPort>) -> Self {
        Self(Some(bridge))
    }

    pub(super) fn is_standalone(&self) -> bool {
        self.0.is_none()
    }

    #[inline]
    pub(crate) fn read_fence(&self, table_id: TableId, pk_bytes: Option<&[u8]>) -> Result<()> {
        match &self.0 {
            Some(bridge) => bridge.read_fence(table_id.0, pk_bytes),
            None => Ok(()),
        }
    }

    #[inline]
    pub(crate) fn before_write(&self, ctx: &WriteContext) -> Result<()> {
        match &self.0 {
            Some(bridge) => bridge.before_write(ctx.table_id.0),
            None => Ok(()),
        }
    }

    #[inline]
    pub(crate) fn commit_kv_ops(&self, table_id: TableId, encoded_ops: &[u8]) -> Result<bool> {
        match &self.0 {
            Some(bridge) => bridge.commit_kv_ops(table_id.0, encoded_ops),
            None => Ok(false),
        }
    }

    pub(crate) fn commit_conditional(
        &self,
        table_id: TableId,
        encoded: &[u8],
        deadline: Option<model::KvCommitDeadline>,
    ) -> Result<contracts::storage::KvCommitStatus> {
        if let Some(bound) = deadline {
            return self.commit_conditional_before(table_id, encoded, bound);
        }
        match &self.0 {
            // A configured table bridge must project conditional writes too.
            // Local-only intents would disappear on follower promotion.
            Some(port) => match port.commit_conditional_kv_ops(table_id.0, encoded)? {
                contracts::storage::KvCommitStatus::Unbridged => {
                    Err(model::Error::FeatureNotActive)
                }
                status => Ok(status),
            },
            None => Ok(contracts::storage::KvCommitStatus::Unbridged),
        }
    }

    fn commit_conditional_before(
        &self,
        table_id: TableId,
        encoded: &[u8],
        deadline: model::KvCommitDeadline,
    ) -> Result<contracts::storage::KvCommitStatus> {
        match &self.0 {
            Some(port) => port.commit_conditional_before(table_id.0, encoded, deadline),
            None => Ok(contracts::storage::KvCommitStatus::Unbridged),
        }
    }

    pub(crate) fn commit_kv_ops_with_generation(
        &self,
        table_id: TableId,
        encoded_ops: &[u8],
    ) -> Result<Option<u64>> {
        match &self.0 {
            Some(bridge) => bridge.commit_kv_ops_with_generation(table_id.0, encoded_ops),
            None => Ok(None),
        }
    }

    #[inline]
    pub(crate) fn after_commit(&self, ctx: &WriteContext, generation: u64) -> Result<()> {
        match &self.0 {
            Some(bridge) => bridge.after_commit(ctx.table_id.0, generation),
            None => Ok(()),
        }
    }
}
