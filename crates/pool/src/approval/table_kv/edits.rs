//! Decode approved edits without exposing internal commands to public KV writers.
use super::*;
use model::DatasetId;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum Checkpoint {
    #[default]
    None,
    Dataset(DatasetId),
    All,
}

impl Checkpoint {
    // File namespace rows project immediately. A guarded manifest, stage,
    // retirement or usage row also observes earlier objects of that dataset.
    // History pins and predicates across datasets need the entire earlier cut.
    pub(super) fn observe(&mut self, op: TableKvOp<'_>) {
        use crate::blob::{gc, keys};
        use contracts::storage::*;
        let next = match op {
            TableKvOp::AssertEq(key, _) | TableKvOp::AssertAbsent(key) => {
                let body = key.strip_prefix(gc::RETIRED).or_else(|| {
                    let (kind, rest) = key.strip_prefix(keys::PREFIX)?.split_first()?;
                    matches!(*kind, keys::MANIFEST | keys::STAGE | keys::SHARED_MANIFEST)
                        .then_some(rest)
                });
                if let Some(dataset) = decode_quota_dataset_bytes_key(key) {
                    Self::Dataset(dataset)
                } else if let Some(id) = body.and_then(|bytes| bytes.first_chunk()) {
                    Self::Dataset(DatasetId(u64::from_be_bytes(*id)))
                } else if crate::filesystem::publication_key(key)
                    || [
                        TABLE_KEY_PREFIX,
                        AUTO_RAG_KEY_PREFIX,
                        RDB_KEY_PREFIX,
                        RDB_DATA_PREFIX,
                        RDB_INTERNAL_PREFIX,
                        SQS_KEY_PREFIX,
                        SQS_CELL_PREFIX,
                        CAT_KEY_PREFIX,
                        CATALOG_PROTOCOL_KV_PREFIX,
                    ]
                    .iter()
                    .any(|prefix| key.starts_with(prefix))
                {
                    return;
                } else {
                    Self::All
                }
            }
            TableKvOp::Put(key, _) | TableKvOp::Delete(key) => {
                if !(branch::keys::is_internal_branch_key(key)
                    || key.starts_with(BRANCH_META_PREFIX)
                    || key.starts_with(BLOCK_KEY_PREFIX)
                    || key.starts_with(S3_EVENT_KEY_PREFIX))
                {
                    return;
                }
                Self::All
            }
        };
        *self = if *self == Self::None || *self == next {
            next
        } else {
            Self::All
        };
    }

    pub(super) fn materialize(self, runtime: &super::super::Runtime) -> Result<()> {
        let window = &runtime.bound.shared.projection;
        match self {
            Self::None => Ok(()),
            Self::All => runtime.settle_pending(|| window.any(|_| true)),
            Self::Dataset(id) => runtime.settle_pending(|| window.has_dataset(id)),
        }
    }
}

pub(super) struct Edits<'a> {
    pub(super) guards: Vec<KvGuard<'a>>,
    pub(super) ops: Vec<KvOp<'a>>,
    pub(super) needs_cow: bool,
    pub(super) checkpoint: Checkpoint,
    pub(super) first_receipt: Option<usize>,
}
pub(super) fn decode_edits(
    decoder: Tkv1Decoder<'_>,
    extra: usize,
    allowed: fn(&[u8]) -> bool,
) -> Result<Edits<'_>> {
    let mut first_receipt = None;
    let count = decoder.operation_count();
    let mut needs_cow = false;
    let mut guards = Vec::with_capacity(count);
    let mut kv_ops = Vec::with_capacity(count + extra);
    let mut checkpoint = Checkpoint::None;
    decoder.visit(allowed, |op| {
        checkpoint.observe(op);
        match op {
            TableKvOp::Put(k, v) => {
                if k == acquisition::FLOOR || acquisition::ledger_key(k) || acquisition::move_key(k)
                {
                    first_receipt.get_or_insert(kv_ops.len());
                }
                needs_cow |= is_cow_gen_key(k);
                kv_ops.push(KvOp::Put(k, v));
            }
            TableKvOp::Delete(k) => {
                if acquisition::move_key(k) {
                    first_receipt.get_or_insert(kv_ops.len());
                }
                needs_cow |= is_cow_gen_key(k);
                kv_ops.push(KvOp::Delete(k));
            }
            TableKvOp::AssertAbsent(k) => guards.push(KvGuard::Absent(k)),
            TableKvOp::AssertEq(k, v) => guards.push(KvGuard::Equal(k, v)),
        }
    })?;
    Ok(Edits {
        checkpoint,
        guards,
        ops: kv_ops,
        needs_cow,
        first_receipt,
    })
}

pub(super) fn approved_key(key: &[u8]) -> bool {
    acquisition::projection_key(key)
        || dataset::is_command(key)
        || crate::filesystem::publication_key(key)
}

// A persisted origin can precede the MetaWal side effect. Validate the whole
// approved payload before projecting the winning ledger rows.
pub(super) fn replay(
    store: &Store,
    pool: Option<&crate::Pool>,
    decoder: Tkv1Decoder<'_>,
) -> Result<()> {
    let edits = decode_edits(decoder, 0, approved_key)?;
    project_receipts(store, pool, &edits.ops, edits.first_receipt, true)
}

pub(super) fn project_receipts(
    store: &Store,
    pool: Option<&crate::Pool>,
    ops: &[KvOp<'_>],
    first: Option<usize>,
    may_have_lost_guard: bool,
) -> Result<()> {
    let Some(start) = first else { return Ok(()) };
    let fabric = pool.and_then(|p| p.blob.fabric().map(Arc::as_ref));
    for op in &ops[start..] {
        if let KvOp::Put(k, _) = op
            && acquisition::ledger_key(k)
        {
            if may_have_lost_guard && store.read_projection_value(k, |_| Ok(()))?.is_none() {
                continue;
            }
            acquisition::project(store, fabric, k)?;
        } else if let KvOp::Delete(k) = op
            && acquisition::ledger_key(k)
            && (!may_have_lost_guard || store.read_projection_value(k, |_| Ok(()))?.is_none())
        {
            let token = k
                .last_chunk::<32>()
                .ok_or_else(|| Error::corruption("invalid receipt key"))?;
            fabric
                .ok_or_else(|| Error::corruption("missing issuance fabric"))?
                .removed_receipt(*token);
        }
    }
    if ops[start..]
        .iter()
        .any(|op| matches!(op,KvOp::Put(k,_) if *k==acquisition::FLOOR))
    {
        acquisition::reconcile(
            store,
            fabric.ok_or_else(|| Error::corruption("missing issuance fabric"))?,
        )?;
    }
    project_moves(store, fabric, &ops[start..])
}

/// Hand the member what is stored under each move key now: a refused or a later
/// decision may have left another value than the one in this record.
fn project_moves(
    store: &Store,
    fabric: Option<&replication::slab::SlabFabric>,
    ops: &[KvOp<'_>],
) -> Result<()> {
    let mut rows = Vec::new();
    for op in ops {
        if let KvOp::Put(k, _) | KvOp::Delete(k) = op
            && acquisition::move_key(k)
        {
            let held = store.read_projection_value(k, |held| Ok(held.to_vec()))?;
            rows.push((k.to_vec(), held));
        }
    }
    if rows.is_empty() {
        return Ok(());
    }
    fabric
        .ok_or_else(|| model::Error::corruption("missing approval slab fabric"))?
        .project_moves(&rows)
}
