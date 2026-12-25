use contracts::{slab::CommitGuards, storage::KvDurabilityPort, table::TableId};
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

/// Per-view read authority and successful write observations for a hosted table.
pub trait TableHost: Send + Sync {
    fn durability(&self) -> Arc<dyn KvDurabilityPort>;
    fn read_fence(&self) -> Result<()>;
    fn write_admitted(&self);
    fn write_committed(&self, generation: u64);
}

impl super::TableEngine {
    /// Bind the read authority and write port of the same shard view.
    pub fn with_host(
        store: Arc<volume::Store>,
        host: Arc<dyn TableHost>,
        slab_port: Arc<dyn contracts::slab::SlabPort>,
    ) -> Self {
        let slot = BridgeSlot {
            port: Some(host.durability()),
            host: Some(host),
        };
        Self::with_bridge_slot(store, slot, slab_port)
    }
}

/// Optional [`KvDurabilityPort`] wrapper defaulting to standalone local execution (`None`).
#[derive(Clone, Default)]
pub(crate) struct BridgeSlot {
    pub(super) port: Option<Arc<dyn KvDurabilityPort>>,
    pub(super) host: Option<Arc<dyn TableHost>>,
}

impl BridgeSlot {
    pub(crate) fn configured(&self) -> bool {
        self.port.is_some()
    }
    pub(crate) fn table_acquisitions(
        &self,
    ) -> Result<Option<Box<dyn contracts::slab::acquisition::TableAcquisitions>>> {
        self.port
            .clone()
            .map_or(Ok(None), KvDurabilityPort::table_acquisitions)
    }

    pub(super) fn durability(&self) -> Arc<dyn KvDurabilityPort> {
        self.port
            .clone()
            .unwrap_or_else(|| Arc::new(contracts::storage::NoopKvDurabilityPort))
    }
    pub(super) fn is_standalone(&self) -> bool {
        self.port.is_none()
    }

    #[inline]
    pub(crate) fn read_fence(&self, table_id: TableId, pk_bytes: Option<&[u8]>) -> Result<()> {
        if let Some(host) = &self.host {
            return host.read_fence();
        }
        self.port
            .as_ref()
            .map_or(Ok(()), |port| port.read_fence(table_id.0, pk_bytes))
    }

    #[inline]
    pub(crate) fn before_write(&self, ctx: &WriteContext) -> Result<()> {
        if let Some(bridge) = &self.port {
            bridge.before_write(ctx.table_id.0)?;
            if let Some(host) = &self.host {
                host.write_admitted();
            }
        }
        Ok(())
    }

    #[inline]
    pub(crate) fn commit_kv_ops(
        &self,
        table_id: TableId,
        encoded_ops: &[u8],
        held: &mut CommitGuards,
    ) -> Result<bool> {
        self.port.as_ref().map_or(Ok(false), |port| {
            port.commit_kv_ops(table_id.0, encoded_ops, held)
        })
    }

    pub(crate) fn commit_conditional(
        &self,
        table_id: TableId,
        encoded: &[u8],
        deadline: Option<model::KvCommitDeadline>,
        held: &mut CommitGuards,
    ) -> Result<contracts::storage::KvCommitStatus> {
        use contracts::storage::KvCommitStatus;
        let Some(port) = &self.port else {
            return Ok(KvCommitStatus::Unbridged);
        };
        if let Some(bound) = deadline {
            return port.commit_conditional_before(table_id.0, encoded, bound, held);
        }
        // Local-only intents would disappear on follower promotion.
        match port.commit_conditional_kv_ops(table_id.0, encoded, held)? {
            KvCommitStatus::Unbridged => Err(model::Error::FeatureNotActive),
            status => Ok(status),
        }
    }

    #[inline]
    pub(crate) fn after_commit(&self, ctx: &WriteContext, generation: u64) -> Result<()> {
        if let Some(bridge) = &self.port {
            bridge.after_commit(ctx.table_id.0, generation)?;
            if let Some(host) = &self.host {
                host.write_committed(generation);
            }
        }
        Ok(())
    }
}
