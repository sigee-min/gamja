//! The revision is scoped to the physical partition, including across policy changes.
//! Keep a tombstone after delete to prevent absent -> written -> absent ABA.
use super::*;
use crate::{
    engine::{WriteContext, WriteOpKind},
    keys,
};
use contracts::table::MAX_BATCH_WRITE_ITEMS;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TargetRevision(pub(crate) [u8; 32]);

pub(crate) enum Binding {
    Serving(Option<contracts::table::TableGeneration>),
    Hidden(contracts::table::TableGeneration),
}

impl Binding {
    pub(super) fn generation(&self) -> u64 {
        match self {
            Self::Serving(None) => 0,
            Self::Serving(Some(g)) | Self::Hidden(g) => g.n,
        }
    }

    fn guard(&self, tx: &mut TableWriteTx, schema: &TableSchema) -> Result<()> {
        let generation = crate::engine::global_table_generation_key(schema.id)?;
        let expected = match self {
            Self::Serving(meta) => {
                let name = crate::engine::global_table_name_key(&schema.name)?;
                if !tx.value_equals(&name, &schema.id.get().to_be_bytes())? {
                    return Err(PolicyRevisionSuperseded.into_error());
                }
                tx.guard_key(&name, None)?;
                meta.as_ref()
            }
            Self::Hidden(g) => Some(g),
        };
        if tx.get(&generation)? != expected.map(|g| g.encode()).transpose()? {
            return Err(PolicyRevisionSuperseded.into_error());
        }
        tx.guard_key(&generation, None)
    }
}

pub struct TargetChange<'a> {
    pub(crate) table: TableId,
    pub(crate) object: [u8; 32],
    pub(crate) expected: TargetRevision,
    pub(crate) next: TargetRevision,
    pub(crate) ops: Vec<BatchWriteOp>,
    pub(crate) binding: Option<Binding>,
    pub(crate) schema: Option<&'a TableSchema>,
}

impl TargetChange<'_> {
    pub fn table_id(&self) -> TableId {
        self.table
    }
}

fn revision_key(table: TableId, object: &[u8; 32]) -> Result<Vec<u8>> {
    keys::meta_key(table, &[b"rag/revision/".as_slice(), object].concat())
}

fn revision(raw: Option<&[u8]>) -> Result<TargetRevision> {
    raw.map(|bytes| {
        let payload = bytes
            .strip_prefix(&[0])
            .ok_or_else(|| Error::corruption("invalid target revision tag"))?;
        model::binary::read_bytes(payload).map(TargetRevision)
    })
    .transpose()
    .map(Option::unwrap_or_default)
}

#[cfg(test)]
thread_local! {
    pub(crate) static INTERRUPT_AFTER_BATCHES: std::cell::Cell<Option<usize>> = const {std::cell::Cell::new(None)};
}

#[cfg(test)]
fn batch_boundary() {
    if let Some(left) = INTERRUPT_AFTER_BATCHES.get() {
        INTERRUPT_AFTER_BATCHES.set(left.checked_sub(1));
        if left == 0 {
            panic!("interrupted private Auto-RAG batch");
        }
    }
}

impl TableEngine {
    pub(crate) fn read_object_revision(
        &self,
        table: TableId,
        object: &[u8; 32],
    ) -> Result<TargetRevision> {
        let key = revision_key(table, object)?;
        self.bridge.read_fence(table, None)?;
        revision(self.store().snapshot()?.get(&key)?.as_deref())
    }

    pub(crate) fn apply_object_change(&self, change: TargetChange<'_>) -> Result<()> {
        let table = change.table;
        let ctx = WriteContext {
            table_id: table,
            kind: WriteOpKind::BatchWrite,
        };
        self.bridge.before_write(&ctx)?;
        let key = revision_key(table, &change.object)?;
        self.execute_write_tx(table, &ctx, |tx| {
            if revision(tx.get(&key)?.as_deref())? != change.expected {
                return Err(Error::conflict("Auto-RAG target revision changed"));
            }
            tx.guard_key(&key, None)?;
            if let Some(binding) = &change.binding {
                binding.guard(tx, change.schema.ok_or(Error::NotFound)?)?;
            }
            tx.journal_publication(pins::Journal::new(self, table, change.next, &key))?;
            let schema = self.get_table_schema_for_write(tx, table)?;
            self.limit_table_write_ops(tx, [schema.as_ref()])?;
            if change
                .schema
                .is_some_and(|expected| expected != schema.as_ref())
            {
                return Err(Error::conflict("Auto-RAG target schema changed"));
            }
            let now = (self.now_ms)();
            // All chunks and their secondary projections remain private in the same
            // transaction. A storage limit rejects the entire object before visibility.
            #[cfg(test)]
            batch_boundary();
            for batch in change.ops.chunks(MAX_BATCH_WRITE_ITEMS) {
                for op in batch {
                    self.apply_batch_write_op(tx, &schema, op, now)?;
                }
                #[cfg(test)]
                batch_boundary();
            }
            pins::retire(tx, table, change.next)?;
            // The inline tag prevents table drop from mistaking a random
            // revision beginning with a slab tag for an extent.
            let mut value = [0; 33];
            value[1..].copy_from_slice(&change.next.0);
            tx.put(&key, &value)?;
            self.validate_batch_write_bytes(tx, &mut Default::default(), false)
        })?;
        self.bridge.after_commit(&ctx, self.store().generation()?)
    }
}
