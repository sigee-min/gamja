//! The typed Files part of an already-approved Store checkpoint.
use super::*;
use crate::directory::common::{advance_live_epoch, put_node};
use ::model::PreparedReceipt;
use std::sync::Arc;

mod approval;
mod extent;
pub use extent::{ApprovedEdit, ApprovedWrite, WriteFragment, WriteSource};

/// The edits in one approval record, in approval order.
pub type ApprovedBatch = Arc<[ApprovedEdit]>;

/// References to the approval records newer than the captured root's cut, in approval order.
#[derive(Clone)]
pub struct ApprovedView(Arc<SharedBatches>);

struct SharedBatches {
    batches: Vec<ApprovedBatch>,
    _memory: volume::kv::MemoryLease,
}

impl ApprovedView {
    /// The shared projection charges the owned list to its Store budget.
    pub fn budgeted(batches: Vec<ApprovedBatch>, memory: volume::kv::MemoryLease) -> Option<Self> {
        batches.iter().any(|batch| !batch.is_empty()).then(|| {
            Self(Arc::new(SharedBatches {
                batches,
                _memory: memory,
            }))
        })
    }

    pub fn iter(&self) -> impl DoubleEndedIterator<Item = &ApprovedEdit> {
        self.0.batches.iter().flat_map(|batch| batch.iter())
    }
}

/// Read-only byte source backing an approved filesystem write extent during journal
/// replay or checkpoint materialization.
///
/// Copies `[offset, offset + length)` from an immutable approved payload against the
/// supplied [`volume::kv::Snapshot`] into `output` without re-running upload admission.
pub trait ApprovedPayload: Send + Sync {
    fn copy_range(
        &self,
        snapshot: &volume::kv::Snapshot,
        offset: u64,
        length: u64,
        output: &mut dyn std::io::Write,
    ) -> ::model::Result<()>;
}

impl<M: NamespacePort, B: BlobPort> FileSystem<M, B> {
    /// Bind an already-admitted Pool writer to this Files namespace.
    pub fn adopt_journal_checkpoint<'tx>(
        &self,
        tx: volume::kv::NativeTransaction<'tx>,
    ) -> Result<volume::kv::WriteTransaction<'tx>> {
        self.database.adopt_native_write(tx).map_err(backend)
    }

    /// Conservative operation and byte charges for staging one approved write in a shared writer.
    /// Blob preparation and the journal cursor have separate budgets.
    pub fn approved_write_checkpoint_cost(&self, edit: ApprovedWrite) -> Result<(usize, usize)> {
        let mut fragments = 0usize;
        let mut partial = 0usize;
        for fragment in edit.fragments()? {
            fragments += 1;
            if !fragment.is_full() {
                partial += 1;
            }
        }
        let ns_len = volume::kv::Database::native_namespace_prefix(b"filesystem")
            .map_err(backend)?
            .len();
        let inode_key = size_of::<u64>();
        let reg_val = 48usize;
        let checked_insert = |table_name: &str, key_bytes: usize, val_bytes: usize| {
            let reg_prefix = ns_len + 1 + table_name.len();
            let key_len = reg_prefix + key_bytes;
            let reg = (3usize, 3 * reg_prefix + 2 * reg_val);
            let row = (3usize, 3 * key_len + val_bytes);
            (reg, row)
        };
        let lookup = |table_name: &str, key_bytes: usize| {
            let reg_prefix = ns_len + 1 + table_name.len();
            let key_len = reg_prefix + key_bytes;
            let reg = (2usize, 2 * reg_prefix + reg_val);
            let row = (1usize, key_len);
            (reg, row)
        };
        let (nodes, node) = checked_insert(NODES.name(), inode_key, MAX_NODE_BYTES);
        let (system, epoch) = checked_insert(SYSTEM.name(), "live_epoch".len(), size_of::<u64>());
        let (blocks, block) = checked_insert(BLOCKS.name(), block_key(0, 0).len(), RECEIPT_BYTES);
        let (_, block_read) = lookup(BLOCKS.name(), block_key(0, 0).len());
        let (stages, stage) = lookup(STAGES.name(), inode_key);
        let (truncates, truncate) = lookup(TRUNCATES.name(), inode_key);
        let (owners, owner) = lookup(TREE_OWNERS.name(), inode_key);
        let (tree_stages, tree_stage) = lookup(TREE_STAGES.name(), inode_key);
        let mut ops = nodes.0
            + system.0
            + blocks.0
            + stages.0
            + truncates.0
            + owners.0
            + tree_stages.0
            + epoch.0
            + node.0
            + stage.0
            + truncate.0
            + owner.0 * 2
            + tree_stage.0;
        let mut bytes = nodes.1
            + system.1
            + blocks.1
            + stages.1
            + truncates.1
            + owners.1
            + tree_stages.1
            + epoch.1
            + node.1
            + stage.1
            + truncate.1
            + owner.1 * 2
            + tree_stage.1;
        ops += fragments * block.0 + partial * block_read.0;
        bytes += fragments * block.1 + partial * block_read.1;
        Ok((ops, bytes))
    }
}

fn replay_node(tx: &volume::kv::WriteTransaction<'_>, inode: u64) -> Result<Node> {
    let node = node_in(tx, inode)?;
    if crate::trees::private_in(tx, &node)?
        || tx
            .open_table(STAGES)
            .map_err(backend)?
            .get(inode)
            .map_err(backend)?
            .is_some()
        || tx
            .open_table(TRUNCATES)
            .map_err(backend)?
            .get(inode)
            .map_err(backend)?
            .is_some()
    {
        return Err(Error::Stale);
    }
    Ok(node)
}
