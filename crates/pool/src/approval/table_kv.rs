//! Tier 1 Approval Journal projection, validation, and checkpointing for `b"TKV1"` table KV batches.

mod deadline;
mod retirement;
use super::dataset;
use super::{Footprint, Resource};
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
    AppendedPageBudgetExceeded, KvGuard, KvOp, PAGE_BYTES, Store, Transaction,
    budget::{MAX_WRITE_BYTES, MemoryLease, WriteCost},
    journal::{
        Record,
        approval::{Access, Decision, Payload, ProjectionOrigin},
    },
    tree::{MAX_KEY_BYTES, MAX_VALUE_BYTES, max_appended_pages},
};

/// Comparing footprints costs their length, so a larger batch runs alone.
const MAX_ROWS: usize = 1024;

pub(super) type ProjectObserverSlot = parking_lot::RwLock<Option<TableKvProjectObserver>>;

pub(crate) const TABLE_KV_MUTATION_BYTES: usize = 4 + 8 + 4 + 4 + 1;
const GUARD: usize = TABLE_KV_MUTATION_BYTES - 1;

fn verdict(mutation: &[u8]) -> Result<bool> {
    match mutation[GUARD] {
        1 => Ok(true),
        2 => Ok(false),
        _ => Err(Error::corruption("missing KV guard decision")),
    }
}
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

#[derive(Clone)]
pub(super) enum ApplyMode {
    Local,
    Approved(ProjectionOrigin, bool),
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

/// The body an acquisition receipt row holds.
pub(super) fn receipt_body(key: &[u8], value: &[u8]) -> Result<Option<contracts::slab::ExtentPtr>> {
    use contracts::slab::acquisition::{AcquisitionState, Receipt};
    if !acquisition::ledger_key(key) {
        return Ok(None);
    }
    Ok(match Receipt::decode(key, value)?.1 {
        AcquisitionState::Acquired(ptr) | AcquisitionState::Committed(ptr, _) => Some(ptr),
        _ => None,
    })
}

/// The bodies the edits of one record name: acquisition receipts and manifest
/// rows. A record that installs nothing names none.
pub(super) fn record_bodies(
    store: &Store,
    mutation: &[u8],
    payload: &[u8],
) -> Result<Vec<contracts::slab::ExtentPtr>> {
    let mut bodies = Vec::new();
    if !deadline::installs(mutation)? {
        return Ok(bodies);
    }
    let manifest = crate::blob::keys::kind_prefix(crate::blob::keys::MANIFEST);
    let mut failed = None;
    tkv1_decoder(store, payload)?.visit(edits::approved_key, |op| {
        let TableKvOp::Put(key, value) = op else {
            return;
        };
        use crate::backup::worm::roots;
        let listed = if key.starts_with(roots::WORM_OBJ_PREFIX) {
            roots::inline_extents(value).map(|ptrs| bodies.extend(ptrs))
        } else if key.starts_with(crate::block::approval::ROOT_PREFIX) {
            crate::block::tier::decode_cold_frame_ptr(key, value).map(|ptr| bodies.extend(ptr))
        } else if key.starts_with(&manifest) {
            crate::gc::manifest_row_extents(value).map(|ptrs| bodies.extend(ptrs))
        } else {
            receipt_body(key, value).map(|ptr| bodies.extend(ptr))
        };
        failed = failed.take().or(listed.err());
    })?;
    failed.map_or(Ok(bodies), Err)
}

pub(super) fn projection_pages(
    store: &Store,
    decision: &Decision<'_>,
    payload: &[u8],
) -> Result<volume::journal::approval::RecordPages> {
    let descriptor = decision.descriptor()?;
    let (_, bytes, ops) = decode_mutation_header(descriptor)?;
    let mut growth = volume::tree::Growth::default();
    let mut edits = Vec::new();
    if bytes != payload.len() {
        return Err(Error::corruption("invalid TKV1 payload length"));
    }
    project_tkv1_decoder(store, payload, ops)?.visit(edits::approved_key, |op| match op {
        TableKvOp::Put(k, v) => {
            edits.push((k, Some(v.len())));
            if dataset::is_command(k) {
                dataset::command_growth(&mut growth);
            }
        }
        TableKvOp::Delete(k) => edits.push((k, None)),
        TableKvOp::AssertAbsent(_) | TableKvOp::AssertEq(_, _) => {}
    })?;
    let receipt;
    if descriptor.len() == deadline::GUARDED_BYTES {
        let (_, deadline) = deadline::binding(descriptor)?;
        receipt = DeadlineReceipt::layout(deadline.operation);
        edits.push((&receipt.0, Some(receipt.1)));
    }
    volume::journal::approval::RecordPages::local(store, decision, growth, true, edits)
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
    pub(super) class: model::io::Class,
    deadline: Option<deadline::DeadlinePhase>,
    term: Option<contracts::replication::AuthorityTerm>,
    pub(super) cut_guard: Option<contracts::branch_stack::StackCutProof>,
    payload: Bytes,
    op_count: usize,
    max_pages: usize,
    transaction_bytes: usize,
    conditional: bool,
    checkpoint: Checkpoint,
    /// The rows read (`false`) or written; `None` when the edits reach further
    /// than the keys they name, or name too many to compare.
    rows: Option<Vec<(Bytes, bool)>>,
}

impl ValidatedTableKvBatch {
    pub(crate) fn new(store: &Store, payload: Bytes) -> Result<Self> {
        Self::validate(store, payload, is_allowed_tkv1_kv_key)
    }

    pub(super) fn files(store: &Store, payload: Bytes) -> Result<Self> {
        let mut batch = Self::validate(store, payload, crate::filesystem::publication_key)?;
        batch.class = model::io::Class::Nfs;
        Ok(batch)
    }
    pub(super) fn branch(store: &Store, payload: Bytes) -> Result<Self> {
        Self::validate(store, payload, |key| {
            is_allowed_tkv1_kv_key(key) || crate::blob::journal::manifest_key(key)
        })
    }
    pub(super) fn manifest(store: &Store, payload: Bytes) -> Result<Self> {
        Self::validate(store, payload, crate::blob::journal::manifest_key)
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

    /// Whether one decision holds this receipt batch, by the limits that
    /// validation and `prepare_batch` refuse it with.
    pub(super) fn acquisition_fits(store: &Store, payload: Bytes) -> bool {
        Self::validate(store, payload, acquisition::projection_key).is_ok_and(|batch| {
            let (cost, pages) = batch.charges();
            cost.fits(store.limits().write_limit()) && pages <= REPLICATED_PAGE_LIMIT
        })
    }

    /// What admission charges this batch and its projection cursor.
    fn charges(&self) -> (WriteCost, usize) {
        let mut cost = WriteCost {
            operations: self.op_count,
            bytes: self.transaction_bytes,
        } + ProjectionOrigin::WRITE_COST;
        let mut pages = self.max_pages;
        if self.deadline.is_some() {
            cost = cost + DeadlineReceipt::WRITE_COST;
            pages = pages.saturating_add(DeadlineReceipt::max_pages());
        }
        (cost, pages.saturating_add(ProjectionOrigin::max_pages()))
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
        let mut conditional = false;
        let mut checkpoint = Checkpoint::None;
        let mut rows = Some(Vec::new());
        decoder.visit(allowed, |op| {
            checkpoint.observe(op);
            let (named, write) = match op {
                TableKvOp::Put(key, _) | TableKvOp::Delete(key) => (key, true),
                TableKvOp::AssertAbsent(key) | TableKvOp::AssertEq(key, _) => (key, false),
            };
            // Branch, copy-on-write, receipt and purge rows change others too.
            if is_cow_gen_key(named)
                || branch::keys::is_internal_branch_key(named)
                || dataset::is_command(named)
                || acquisition::ledger_key(named)
                || acquisition::move_key(named)
                || named == acquisition::FLOOR
                || rows.as_ref().is_some_and(|rows| rows.len() == MAX_ROWS)
            {
                rows = None;
            } else if let Some(rows) = &mut rows {
                rows.push((payload.slice_ref(named), write));
            }
            let (key, value) = match op {
                TableKvOp::Put(key, value) => (key.len(), Some(value.len())),
                TableKvOp::Delete(key) => (key.len(), None),
                // A transaction guard charges a get, including only the key.
                TableKvOp::AssertAbsent(key) | TableKvOp::AssertEq(key, _) => {
                    conditional = true;
                    transaction_bytes = transaction_bytes.saturating_add(key.len());
                    return;
                }
            };
            transaction_bytes = transaction_bytes.saturating_add(key + value.unwrap_or_default());
            max_pages = max_pages.saturating_add(max_appended_pages([(key, value)]));
        })?;
        if checkpoint == Checkpoint::All {
            rows = None;
        }
        Ok(Self {
            rows,
            class: model::io::Class::S3,
            deadline: None,
            term: None,
            cut_guard: None,
            payload,
            op_count,
            max_pages,
            transaction_bytes,
            conditional,
            checkpoint,
        })
    }

    /// Receipt and purge work must get in when data cannot.
    pub(super) fn is_control(&self) -> bool {
        self.term.is_some()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.op_count == 0
    }

    pub(crate) fn payload_len(&self) -> usize {
        self.payload.len()
    }

    /// Batches of independent rows are decided together; any other batch is
    /// ordered against every row.
    pub(super) fn footprint(&self) -> Footprint {
        let access = |resource, write| Access {
            resource,
            start: 0,
            end: 1,
            write,
        };
        let known = self
            .rows
            .as_ref()
            .filter(|_| self.deadline.is_none() && self.term.is_none() && self.cut_guard.is_none());
        let Some(rows) = known else {
            return Footprint::Single([access(Resource::Rows, true)]);
        };
        let mut accesses = Vec::with_capacity(rows.len() + 1);
        accesses.push(access(Resource::Rows, false));
        accesses.extend(
            rows.iter()
                .map(|(key, write)| access(Resource::Row(key.clone()), *write)),
        );
        // Writes sort first, so the entry kept for a key covers them.
        accesses.sort_by(|a, b| a.resource.cmp(&b.resource).then(b.write.cmp(&a.write)));
        accesses.dedup_by(|a, b| a.resource == b.resource);
        Footprint::Many(accesses)
    }
}

fn tkv1_decoder<'a>(store: &Store, bytes: &'a [u8]) -> Result<Tkv1Decoder<'a>> {
    Tkv1Decoder::new(bytes, tkv1_limits_for_store(store))
}

pub(crate) fn apply_tkv1_bytes(store: &Store, bytes: &[u8]) -> Result<bool> {
    apply_tkv1_with_generation(store, bytes).map(|generation| generation.is_some())
}

pub(super) fn apply_tkv1_with_generation(store: &Store, bytes: &[u8]) -> Result<Option<u64>> {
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
            slabs,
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
        ApplyMode::Approved(
            origin.ok_or_else(|| Error::corruption("missing KV origin"))?,
            verdict(mutation)?,
        ),
        slabs,
    )
}

mod edits;
pub(crate) use edits::Checkpoint;
use edits::{Edits, approved_key, decode_edits};

fn apply_ops_to_store(
    store: &Store,
    decoder: Tkv1Decoder<'_>,
    reservation: &ApplyReservation,
    observer: Option<&TableKvProjectObserver>,
    mode: ApplyMode,
    slabs: ProjectionSlabs<'_>,
) -> Result<Option<u64>> {
    let count = decoder.operation_count();
    if count != reservation.count {
        return Err(Error::Corruption(
            "TKV1 apply reservation disagrees with payload operation count".into(),
        ));
    }
    let origin = match &mode {
        ApplyMode::Approved(origin, _) => Some(origin),
        ApplyMode::Local => None,
    };
    let allowed = match mode {
        ApplyMode::Local => is_allowed_tkv1_kv_key,
        ApplyMode::Approved(..) => approved_key,
    };
    let Edits {
        guards,
        ops: mut kv_ops,
        needs_cow,
        first_receipt,
        checkpoint,
    } = decode_edits(decoder, usize::from(origin.is_some()), allowed)?;
    if let Some(runtime) = slabs.runtime {
        checkpoint.materialize(runtime)?;
    }
    if guards.is_empty() && matches!(mode, ApplyMode::Approved(_, false)) {
        return Err(Error::corruption("unconditional KV refusal"));
    }
    if let [KvOp::Put(k, v)] = kv_ops.as_slice()
        && guards.is_empty()
        && dataset::is_command(k)
    {
        let pool = slabs
            .pool
            .ok_or_else(|| Error::corruption("dataset purge lacks pool"))?;
        dataset::project(pool, k, v, origin.cloned())?;
        return store.generation().map(Some);
    }
    let key = origin.map(ProjectionOrigin::key);
    if let Some(slab) = slabs.replay {
        retirement::release_replayed_intents(store, slab, &kv_ops, &guards)?;
    }
    if kv_ops
        .iter()
        .any(|op| matches!(op,KvOp::Delete(k) if acquisition::release_key(k)))
    {
        // Beside the intents go only the receipts they retire.
        let receipt = acquisition::ledger_key;
        if !guards
            .iter()
            .all(|g| matches!(g, KvGuard::Equal(k, _) if receipt(k)))
            || !kv_ops.iter().all(|op| match op {
                KvOp::Delete(k) => acquisition::release_key(k),
                KvOp::Put(k, _) => receipt(k),
            })
        {
            return Err(Error::corruption("invalid table release acknowledgement"));
        }
    }
    let user_edits = kv_ops.len();
    if let Some((mark, key)) = origin.zip(key.as_ref()) {
        kv_ops.push(KvOp::Put(key, mark.value()));
    } else if count == 0 {
        return store.generation().map(Some);
    }
    #[cfg(test)]
    if matches!(mode, ApplyMode::Approved(..))
        && page_budget_tests::FORCE_PROJECTION_BUDGET_TRIP.replace(false)
    {
        return Err(Error::backend(AppendedPageBudgetExceeded {
            pages_needed: REPLICATED_PAGE_LIMIT + 1,
            limit: REPLICATED_PAGE_LIMIT,
        }));
    }
    let timeout = Duration::from_secs(10);
    let applied = if needs_cow {
        apply_cow_kv_ops_to_store(store, &guards, &kv_ops, &mode)?
    } else {
        match mode {
            ApplyMode::Local if guards.is_empty() => store
                .commit_kv_ops_with_generation(&kv_ops, timeout)
                .map(Some),
            ApplyMode::Local => {
                store.commit_kv_ops_checked_with_generation(&guards, &kv_ops, timeout)
            }
            ApplyMode::Approved(_, expected) => {
                store.commit_approved_projection(&guards, &kv_ops, timeout, Some(expected))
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
    let (_table_id, payload_len, op_count) = decode_mutation_header(decision.descriptor()?)?;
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
    if let Some(mark) = &origin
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
        decision.descriptor()?,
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
    // Preparation runs before assigning a journal position to this survivor.
    let (cost, max_pages) = batch.charges();
    let ValidatedTableKvBatch {
        class: _,
        deadline,
        term,
        cut_guard,
        payload: encoded_ops,
        op_count,
        conditional,
        checkpoint,
        ..
    } = batch;
    if !cost.fits(store.limits().write_limit()) {
        return Err(Error::ResourceExhausted(
            "TKV1 batch and projection cursor exceed Store write limits".into(),
        ));
    }
    let reservation = ApplyReservation::new(store, op_count)?;
    if max_pages > REPLICATED_PAGE_LIMIT {
        // Only a standalone acquisition can rely on this store's formatted WAL.
        // Replicas can have different layouts and must agree on the CoW bound.
        let local_overlay =
            if term == Some(contracts::replication::AuthorityTerm(0)) && deadline.is_none() {
                let edits = decode_edits(tkv1_decoder(store, &encoded_ops)?, 0, approved_key)?;
                !edits.needs_cow && store.projection_fits_overlay(&edits.ops)?
            } else {
                false
            };
        if !local_overlay {
            return Err(Error::backend(AppendedPageBudgetExceeded {
                pages_needed: max_pages,
                limit: REPLICATED_PAGE_LIMIT,
            }));
        }
    }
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
    dst[GUARD] = u8::from(!conditional && deadline.is_none());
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
            checkpoint,
            payload: encoded_ops,
            applied,
            reservation,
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
    let (_table_id, payload_len, op_count) = decode_mutation_header(decision.descriptor()?)?;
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
    if let Some(mark) = &origin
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
        decision.descriptor()?,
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
