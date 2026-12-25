//! Tier 1 Approval Journal projection, validation, and checkpointing for `b"TKV1"` table KV batches.

mod deadline;
mod retirement;
use super::dataset;
use super::{
    TableKvProjectObserver, acquisition,
    table_kv_cow::{apply_cow_kv_ops_to_store, is_cow_gen_key},
};
use bytes::Bytes;
use contracts::{
    storage::{Tkv1Decoder, is_authoritative_kv_key},
    table::{TKV1_MAGIC, TableKvOp, Tkv1Limits},
};
pub(super) use deadline::{commit_before, decide_batch, has_deadline};
use model::{Error, Result};
use std::{
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use volume::transaction::DeadlineReceipt;
use volume::{
    AppendedPageBudgetExceeded, CommitGuards, KvGuard, KvOp, KvWrite, PAGE_BYTES, Store,
    Transaction,
    budget::{MAX_WRITE_BYTES, MemoryLease, WriteCost},
    journal::{
        Record,
        approval::{Decision, Payload, ProjectionOrigin},
    },
    tree::{MAX_KEY_BYTES, MAX_VALUE_BYTES, max_appended_pages},
};

pub(super) type ProjectObserverSlot = parking_lot::RwLock<Option<TableKvProjectObserver>>;

pub(crate) const TABLE_KV_MUTATION_BYTES: usize = 4 + 8 + 4 + 4;
const REPLICATED_PAGE_LIMIT: usize = MAX_WRITE_BYTES / PAGE_BYTES;
static PROJECTION_PAGE_BUDGET_TRIPS: AtomicU64 = AtomicU64::new(0);

impl super::Runtime {
    /// OpenMetrics sample for appended-page budget violations in approved TKV1 projection.
    pub fn table_kv_projection_openmetrics() -> String {
        const METRIC: &str = "gamja_table_kv_projection_page_budget_trips_total";
        let retired = dataset::retired_dropped();
        let trips = PROJECTION_PAGE_BUDGET_TRIPS.load(Ordering::Relaxed);
        format!(
            "# HELP {METRIC} Total appended-page budget violations during approved table KV projection.\n\
             # TYPE {METRIC} counter\n\
             {METRIC} {trips}\n# TYPE gamja_approval_retired_dropped_total counter\ngamja_approval_retired_dropped_total {retired}\n"
        )
    }
}

#[derive(Clone, Copy)]
pub(super) enum ApplyMode {
    Local,
    Approved(Option<ProjectionOrigin>),
}

fn approved_projection_error(error: Error) -> Error {
    if let Some(budget) = AppendedPageBudgetExceeded::from_error(&error) {
        PROJECTION_PAGE_BUDGET_TRIPS.fetch_add(1, Ordering::Relaxed);
        return Error::outcome_unknown(format!(
            "approved TKV1 projection exceeded page budget: {budget}"
        ));
    }
    match error {
        Error::ResourceExhausted(_) | Error::InvalidArgument(_) => {
            Error::outcome_unknown(format!("approved TKV1 projection failed: {error}"))
        }
        error => error,
    }
}

pub(crate) fn is_allowed_tkv1_kv_key(key: &[u8]) -> bool {
    is_authoritative_kv_key(key) || branch::keys::is_internal_branch_key(key)
}

pub(crate) fn matches(decision: &Decision<'_>) -> bool {
    decision.mutation.starts_with(TKV1_MAGIC)
}

pub(super) fn projection_growth<'a>(
    store: &Store,
    decision: &Decision<'_>,
    payload: &'a [u8],
    growth: &mut volume::tree::Growth,
    edits: &mut Vec<(&'a [u8], Option<usize>)>,
) -> Result<()> {
    let (_, bytes, ops) = decode_mutation_header(decision.mutation)?;
    if bytes != payload.len() {
        return Err(Error::corruption("invalid TKV1 payload length"));
    }
    project_tkv1_decoder(store, payload, ops)?.visit(edits::approved_key, |op| match op {
        TableKvOp::Put(k, v) => {
            edits.push((k, Some(v.len())));
            if dataset::is_command(k) {
                dataset::command_growth(growth);
            }
        }
        TableKvOp::Delete(k) => edits.push((k, None)),
        TableKvOp::AssertAbsent(_) | TableKvOp::AssertEq(_, _) => {}
    })?;
    if decision.mutation.len() == deadline::GUARDED_BYTES {
        DeadlineReceipt::add_growth(growth);
    }
    Ok(())
}

pub(super) fn tkv1_limits_for_store(store: &Store) -> Tkv1Limits {
    let store_limits = store.limits();
    let write_limit = store_limits.write_limit();
    Tkv1Limits {
        max_transfer_bytes: store_limits.max_transfer_bytes,
        max_ops: write_limit.operations,
        max_write_bytes: write_limit.bytes,
        max_key_bytes: MAX_KEY_BYTES,
        max_value_bytes: MAX_VALUE_BYTES,
    }
}

pub(crate) struct ValidatedTableKvBatch {
    deadline: Option<deadline::DeadlinePhase>,
    term: Option<contracts::replication::AuthorityTerm>,
    pub(super) cut_guard: Option<contracts::branch_stack::StackCutProof>,
    payload: Bytes,
    op_count: usize,
    max_pages: usize,
    transaction_bytes: usize,
    /// What the batch names, owned by this submission until the journal's border.
    pub(super) held: CommitGuards,
}

impl ValidatedTableKvBatch {
    pub(crate) fn new(store: &Store, payload: Bytes) -> Result<Self> {
        Self::validate(store, payload, is_allowed_tkv1_kv_key)
    }

    pub(super) fn acquisition(
        store: &Store,
        payload: Bytes,
        term: contracts::replication::AuthorityTerm,
    ) -> Result<Self> {
        let mut batch = Self::validate(store, payload, acquisition::projection_key)?;
        batch.term = Some(term);
        Ok(batch)
    }

    pub(super) fn purge(
        store: &Store,
        payload: Bytes,
        term: contracts::replication::AuthorityTerm,
    ) -> Result<Self> {
        let mut batch = Self::validate(store, payload, dataset::is_command)?;
        batch.term = Some(term);
        Ok(batch)
    }

    fn validate(store: &Store, payload: Bytes, allowed: fn(&[u8]) -> bool) -> Result<Self> {
        let decoder = tkv1_decoder(store, &payload)?;
        let op_count = decoder.operation_count();
        let mut max_pages = 0usize;
        let mut transaction_bytes = 0usize;
        decoder.visit(allowed, |op| {
            let (key, value) = match op {
                TableKvOp::Put(key, value) => (key.len(), Some(value.len())),
                TableKvOp::Delete(key) => (key.len(), None),
                // A transaction guard charges a get, including only the key.
                TableKvOp::AssertAbsent(key) | TableKvOp::AssertEq(key, _) => {
                    transaction_bytes = transaction_bytes.saturating_add(key.len());
                    return;
                }
            };
            transaction_bytes = transaction_bytes.saturating_add(key + value.unwrap_or_default());
            max_pages = max_pages.saturating_add(max_appended_pages([(key, value)]));
        })?;
        Ok(Self {
            deadline: None,
            term: None,
            cut_guard: None,
            payload,
            op_count,
            max_pages,
            transaction_bytes,
            held: CommitGuards::new(),
        })
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.op_count == 0
    }

    pub(crate) fn payload_len(&self) -> usize {
        self.payload.len()
    }
}

fn tkv1_decoder<'a>(store: &Store, bytes: &'a [u8]) -> Result<Tkv1Decoder<'a>> {
    Tkv1Decoder::new(bytes, tkv1_limits_for_store(store))
}

pub(crate) fn apply_tkv1_bytes(store: &Store, bytes: &[u8]) -> Result<bool> {
    apply_tkv1_with_generation(store, bytes, &mut CommitGuards::new())
        .map(|generation| generation.is_some())
}

pub(super) fn apply_tkv1_with_generation(
    store: &Store,
    bytes: &[u8],
    held: &mut CommitGuards,
) -> Result<Option<u64>> {
    let decoder = tkv1_decoder(store, bytes)?;
    if decoder.operation_count() == 0 {
        decoder.visit(is_allowed_tkv1_kv_key, |_| {})?;
        return store.generation().map(Some);
    }
    let reservation = ApplyReservation::new(store, decoder.operation_count())?;
    apply_ops_to_store(
        store,
        decoder,
        &reservation,
        None,
        ApplyMode::Local,
        ProjectionSlabs::default(),
        held,
    )
}

fn project_tkv1_decoder<'a>(
    store: &Store,
    bytes: &'a [u8],
    op_count: usize,
) -> Result<Tkv1Decoder<'a>> {
    let decoder = tkv1_decoder(store, bytes)?;
    if decoder.operation_count() != op_count {
        return Err(Error::Corruption(
            "TKV1 payload operation count disagrees with decision header".into(),
        ));
    }
    Ok(decoder)
}

pub(crate) struct ApplyReservation {
    count: usize,
    _memory: MemoryLease,
}

impl ApplyReservation {
    fn new(store: &Store, count: usize) -> Result<Self> {
        // Either vector may receive every operation. The codec caps the declared count.
        let bytes =
            count * (size_of::<KvOp<'_>>() + size_of::<KvGuard<'_>>()) + size_of::<KvOp<'_>>();
        let memory = store.reserve_memory(bytes)?;
        Ok(Self {
            count,
            _memory: memory,
        })
    }
}

#[derive(Default)]
struct ProjectionSlabs<'a> {
    runtime: Option<&'a super::Runtime>,
    replay: Option<&'a dyn contracts::slab::SlabPort>,
    pool: Option<&'a crate::Pool>,
}

fn project_ops(
    store: &Store,
    decoder: Tkv1Decoder<'_>,
    reservation: &ApplyReservation,
    observer: Option<&TableKvProjectObserver>,
    origin: Option<ProjectionOrigin>,
    mutation: &[u8],
    slabs: ProjectionSlabs<'_>,
) -> Result<Option<u64>> {
    if mutation.len() == deadline::GUARDED_BYTES {
        return deadline::project(
            store,
            decoder,
            observer,
            origin.ok_or_else(|| Error::corruption("guarded record without quorum origin"))?,
            mutation,
        );
    }
    apply_ops_to_store(
        store,
        decoder,
        reservation,
        observer,
        ApplyMode::Approved(origin),
        slabs,
        &mut CommitGuards::new(),
    )
}

mod edits;
use edits::{Edits, approved_key, decode_edits};

fn apply_ops_to_store(
    store: &Store,
    decoder: Tkv1Decoder<'_>,
    reservation: &ApplyReservation,
    observer: Option<&TableKvProjectObserver>,
    mode: ApplyMode,
    slabs: ProjectionSlabs<'_>,
    held: &mut CommitGuards,
) -> Result<Option<u64>> {
    let count = decoder.operation_count();
    if count != reservation.count {
        return Err(Error::Corruption(
            "TKV1 apply reservation disagrees with payload operation count".into(),
        ));
    }
    let origin = match &mode {
        ApplyMode::Approved(origin) => origin.as_ref(),
        ApplyMode::Local => None,
    };
    let allowed = match mode {
        ApplyMode::Local => is_allowed_tkv1_kv_key,
        ApplyMode::Approved(_) => approved_key,
    };
    let Edits {
        guards,
        ops: mut kv_ops,
        needs_cow,
        first_receipt,
    } = decode_edits(decoder, usize::from(origin.is_some()), allowed)?;
    if let [KvOp::Put(k, v)] = kv_ops.as_slice()
        && guards.is_empty()
        && dataset::is_command(k)
    {
        let pool = slabs
            .pool
            .ok_or_else(|| Error::corruption("dataset purge lacks pool"))?;
        dataset::project(pool, k, v, origin.copied())?;
        return store.generation().map(Some);
    }
    let fabric = slabs.pool.and_then(|p| p.blob.fabric().map(Arc::as_ref));
    let key = origin.map(ProjectionOrigin::key);
    if let Some(slab) = slabs.replay {
        retirement::release_replayed_intents(store, slab, &kv_ops, &guards)?;
    }
    if kv_ops
        .iter()
        .any(|op| matches!(op,KvOp::Delete(k) if acquisition::release_key(k)))
    {
        if !guards.is_empty()
            || !kv_ops
                .iter()
                .all(|op| matches!(op,KvOp::Delete(k) if acquisition::release_key(k)))
        {
            return Err(Error::corruption("invalid table release acknowledgement"));
        }
        // Validate the entire acknowledgement shape before touching any pin.
        // A partial MetaWal drain retries with the same per-reference tokens.
        for op in &kv_ops {
            if let KvOp::Delete(k) = op {
                acquisition::release_on_ack(store, fabric, k)?;
            }
        }
    }
    let user_edits = kv_ops.len();
    if let Some((mark, key)) = origin.zip(key.as_ref()) {
        kv_ops.push(KvOp::Put(key, mark.value()));
    } else if count == 0 {
        return store.generation().map(Some);
    }
    #[cfg(test)]
    if matches!(mode, ApplyMode::Approved(_))
        && page_budget_tests::FORCE_PROJECTION_BUDGET_TRIP.replace(false)
    {
        return Err(Error::backend(AppendedPageBudgetExceeded {
            pages_needed: REPLICATED_PAGE_LIMIT + 1,
            limit: REPLICATED_PAGE_LIMIT,
        }));
    }
    let timeout = Duration::from_secs(10);
    let applied = if needs_cow {
        // Object HEAD is projected before its metadata. A later fork must not
        // make an older PUT capture a preimage under the newly visible pin.
        if let Some(runtime) = slabs.runtime
            && kv_ops
                .iter()
                .any(|op| matches!(op, KvOp::Put(key, _) if key.starts_with(branch::keys::FORK_TS)))
        {
            runtime.settle_pending(|| {
                crate::object_approval::has_pending(&runtime.bound.shared.projection)
            })?;
        }
        apply_cow_kv_ops_to_store(store, &guards, &kv_ops, mode, held)?
    } else {
        // A projection replays a journal entry and owns nothing.
        let write = KvWrite {
            ops: &kv_ops,
            held: std::mem::take(held),
        };
        match mode {
            ApplyMode::Local if guards.is_empty() => store
                .commit_kv_ops_with_generation(write, timeout)
                .map(Some),
            ApplyMode::Local => {
                store.commit_kv_ops_checked_with_generation(&guards, write, timeout)
            }
            ApplyMode::Approved(Some(_)) => {
                store.commit_approved_projection(&guards, &kv_ops, timeout)
            }
            ApplyMode::Approved(None) => {
                store.commit_approved_kv_ops_with_generation(&guards, &kv_ops, timeout)
            }
        }?
    };
    // A crash may have persisted the KV guard transition but not its
    // MetaWal side effect. Replay the winning row even on a CAS miss.
    let edits = &kv_ops[..user_edits];
    edits::project_receipts(store, slabs.pool, edits, first_receipt, applied.is_none())?;
    if applied.is_some()
        && let Some(observer) = observer
    {
        observer(edits);
    }
    Ok(applied)
}

pub(super) fn project_prepared(
    store: &Arc<Store>,
    payload_bytes: &Bytes,
    applied: &OnceLock<Option<u64>>,
    reservation: &ApplyReservation,
    payload: Payload<'_>,
    record: &Record,
    pool: Option<&crate::Pool>,
) -> Result<()> {
    if !payload.belongs_to(store) {
        return Err(Error::Corruption(
            "TKV1 projection received proof from another Store".into(),
        ));
    }
    let decision = Decision::decode(record)?;
    let (_table_id, payload_len, op_count) = decode_mutation_header(decision.mutation)?;
    if payload_len == 0
        || record.payload_bytes() != payload_len as u64
        || payload_bytes.len() != payload_len
        || payload_len > store.limits().max_transfer_bytes
    {
        return Err(Error::Corruption(
            "TKV1 approval payload length outside bound".into(),
        ));
    }
    let origin = ProjectionOrigin::from_decision(&decision)?;
    if let Some(mark) = origin
        && mark.persisted(store)?
    {
        edits::replay(
            store,
            pool,
            project_tkv1_decoder(store, payload_bytes, op_count)?,
        )?;
        applied
            .set(None)
            .map_err(|_| Error::corruption("duplicate KV projection receipt"))?;
        return Ok(());
    }
    let decoder =
        project_tkv1_decoder(store, payload_bytes, op_count).map_err(approved_projection_error)?;
    let applied_gen = project_ops(
        store,
        decoder,
        reservation,
        None,
        origin,
        decision.mutation,
        ProjectionSlabs {
            replay: None,
            pool,
            runtime: None,
        },
    )
    .map_err(approved_projection_error)?;
    applied
        .set(applied_gen)
        .map_err(|_| Error::corruption("duplicate KV projection receipt"))?;
    Ok(())
}

pub(crate) fn prepare_batch(
    store: &Store,
    table_id: u64,
    batch: ValidatedTableKvBatch,
    applied: Arc<OnceLock<Option<u64>>>,
) -> Result<super::runtime::PreparedWrite> {
    let ValidatedTableKvBatch {
        deadline,
        term,
        cut_guard,
        payload: encoded_ops,
        op_count,
        max_pages,
        transaction_bytes,
        held,
    } = batch;
    // Preparation runs before assigning a journal position to this survivor.
    let mut cost = WriteCost {
        operations: op_count,
        bytes: transaction_bytes,
    } + ProjectionOrigin::WRITE_COST;
    let mut max_pages = max_pages;
    if deadline.is_some() {
        cost = cost + DeadlineReceipt::WRITE_COST;
        max_pages = max_pages.saturating_add(DeadlineReceipt::max_pages());
    }
    if !cost.fits(store.limits().write_limit()) {
        return Err(Error::ResourceExhausted(
            "TKV1 batch and projection cursor exceed Store write limits".into(),
        ));
    }
    let max_pages = max_pages.saturating_add(ProjectionOrigin::max_pages());
    if max_pages > REPLICATED_PAGE_LIMIT {
        return Err(Error::backend(AppendedPageBudgetExceeded {
            pages_needed: max_pages,
            limit: REPLICATED_PAGE_LIMIT,
        }));
    }
    let reservation = ApplyReservation::new(store, op_count)?;
    let op_count = u32::try_from(op_count)
        .map_err(|_| Error::InvalidArgument("TKV1 operation count exceeds u32".into()))?;
    let payload_len = u32::try_from(encoded_ops.len())
        .map_err(|_| Error::InvalidArgument("TKV1 payload length exceeds u32".into()))?;

    let memory = store.reserve_memory(encoded_ops.len() + 256)?;
    let mut encoded = [0u8; Decision::HEADER_BYTES + deadline::GUARDED_BYTES];
    let mut encoded_len = Decision::HEADER_BYTES + TABLE_KV_MUTATION_BYTES;
    if let Some(phase) = deadline {
        phase.encode(&mut encoded[encoded_len..]);
        encoded_len = encoded.len();
    }
    let dst = &mut encoded[Decision::HEADER_BYTES..];
    dst[..4].copy_from_slice(TKV1_MAGIC);
    dst[4..12].copy_from_slice(&table_id.to_be_bytes());
    dst[12..16].copy_from_slice(&payload_len.to_be_bytes());
    dst[16..20].copy_from_slice(&op_count.to_be_bytes());

    Ok(super::runtime::PreparedWrite {
        epoch: 1,
        encoded: super::runtime::EncodedDecision::from_slice(&encoded[..encoded_len]),
        payload: super::runtime::PreparedPayload::TableKv {
            term,
            cut_guard,
            payload: encoded_ops,
            applied,
            reservation,
            held,
            _memory: memory,
        },
    })
}

fn decode_mutation_header(mutation: &[u8]) -> Result<(u64, usize, usize)> {
    if !matches!(
        mutation.len(),
        TABLE_KV_MUTATION_BYTES | deadline::GUARDED_BYTES
    ) || !mutation.starts_with(TKV1_MAGIC)
    {
        return Err(Error::Corruption(
            "invalid TKV1 approval mutation header".into(),
        ));
    }
    let table_id = model::binary::read_u64_be(&mutation[4..12])?;
    let payload_len = model::binary::read_u32_be(&mutation[12..16])? as usize;
    let op_count = model::binary::read_u32_be(&mutation[16..20])? as usize;
    Ok((table_id, payload_len, op_count))
}

pub(crate) fn project(
    store: &Store,
    payload: Payload<'_>,
    record: &Record,
    decision: Decision<'_>,
    runtime: Option<&super::Runtime>,
    pool: Option<&crate::Pool>,
) -> Result<()> {
    if !payload.belongs_to(store) {
        return Err(Error::Corruption(
            "TKV1 projection received proof from another Store".into(),
        ));
    }
    let (_table_id, payload_len, op_count) = decode_mutation_header(decision.mutation)?;
    if payload_len == 0
        || record.payload_bytes() != payload_len as u64
        || payload_len > store.limits().max_transfer_bytes
    {
        return Err(Error::Corruption(
            "TKV1 approval payload length outside bound".into(),
        ));
    }
    // The replication gate serializes this check with publication. A
    // replayed proof may already have reached the Store before the crash.
    let origin = ProjectionOrigin::from_decision(&decision)?;
    let _memory = store
        .reserve_memory(payload_len + 256)
        .map_err(approved_projection_error)?;
    let mut raw = vec![0u8; payload_len];
    payload.read(&mut raw)?;
    let decoder = project_tkv1_decoder(store, &raw, op_count).map_err(approved_projection_error)?;
    let reservation = ApplyReservation::new(store, decoder.operation_count())
        .map_err(approved_projection_error)?;
    if let Some(mark) = origin
        && mark.persisted(store)?
    {
        return edits::replay(store, pool, decoder);
    }
    let observer = runtime.map(|rt| rt.bound.shared.table_kv_observer.read());
    project_ops(
        store,
        decoder,
        &reservation,
        observer.as_deref().and_then(Option::as_ref),
        origin,
        decision.mutation,
        ProjectionSlabs {
            runtime,
            replay: pool.map(|p| p.blob.slab().as_ref()),
            pool,
        },
    )
    .map_err(approved_projection_error)
    .map(drop)
}

pub(crate) fn checkpoint<'store>(
    tx: Transaction<'store>,
    store: &Store,
    payload: Payload<'_>,
    record: &Record,
    decision: Decision<'_>,
) -> Result<(Transaction<'store>, bool)> {
    if !payload.belongs_to(store) {
        return Err(Error::Corruption(
            "TKV1 checkpoint belongs to another Store".into(),
        ));
    }
    let (_table_id, payload_len, _op_count) = decode_mutation_header(decision.mutation)?;
    if payload_len == 0 || record.payload_bytes() != payload_len as u64 {
        return Err(Error::Corruption(
            "TKV1 checkpoint payload length mismatch".into(),
        ));
    }
    // TKV1 batches were atomically projected onto `store` in `project` / `recover`.
    Ok((tx, true))
}

#[cfg(test)]
mod page_budget_tests;
