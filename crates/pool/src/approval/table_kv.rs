//! Tier 1 Approval Journal projection, validation, and checkpointing for `b"TKV1"` table KV batches.

mod deadline;
mod retirement;
use super::{TableKvProjectObserver, acquisition};
use bytes::Bytes;
use contracts::{
    storage::{Tkv1Decoder, is_authoritative_kv_key},
    table::{TABLE_KEY_PREFIX, TKV1_MAGIC, TableKvOp, Tkv1Limits},
};
pub(super) use deadline::{commit_before, decide_batch, has_deadline};
use model::{Error, Result};
use replication::slab::SlabFabric;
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
        let trips = PROJECTION_PAGE_BUDGET_TRIPS.load(Ordering::Relaxed);
        format!(
            "# HELP {METRIC} Total appended-page budget violations during approved table KV projection.\n\
             # TYPE {METRIC} counter\n\
             {METRIC} {trips}\n"
        )
    }
}

#[derive(Clone, Copy)]
enum ApplyMode {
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

const GLOBAL_SCHEMA_TABLES_PREFIX: &[u8] = b"\x82tbl/\x00\x00\x00\x00\x00\x00\x00\x00/meta/tables/";
const LOCAL_SCHEMA_KEY_LEN: usize = TABLE_KEY_PREFIX.len() + 8 + b"/meta/schema".len();

fn is_ddl_schema_key(key: &[u8]) -> bool {
    key.starts_with(GLOBAL_SCHEMA_TABLES_PREFIX)
        || (key.starts_with(TABLE_KEY_PREFIX)
            && key.len() == LOCAL_SCHEMA_KEY_LEN
            && key.ends_with(b"/meta/schema"))
}

pub(crate) fn is_allowed_tkv1_kv_key(key: &[u8]) -> bool {
    is_authoritative_kv_key(key) || branch::keys::is_internal_branch_key(key)
}

fn is_cow_gen_key(key: &[u8]) -> bool {
    is_ddl_schema_key(key)
        || key.starts_with(branch::keys::HIST)
        || key.starts_with(branch::keys::HIST_GEN)
        || key.starts_with(branch::keys::PIN)
        || key == branch::keys::MAIN_LAST_GEN
}

pub(crate) fn matches(decision: &Decision<'_>) -> bool {
    decision.mutation.starts_with(TKV1_MAGIC)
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
    payload: Bytes,
    op_count: usize,
    max_pages: usize,
    transaction_bytes: usize,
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
            payload,
            op_count,
            max_pages,
            transaction_bytes,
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
    apply_tkv1_with_generation(store, bytes).map(|generation| generation.is_some())
}

pub(super) fn apply_tkv1_with_generation(store: &Store, bytes: &[u8]) -> Result<Option<u64>> {
    let decoder = tkv1_decoder(store, bytes)?;
    if decoder.operation_count() == 0 {
        decoder.visit(is_allowed_tkv1_kv_key, |_| {})?;
        return store.generation().map(Some);
    }
    let reservation = ApplyReservation::new(store, decoder.operation_count())?;
    apply_ops_to_store(store, decoder, &reservation, None, ApplyMode::Local, ProjectionSlabs::default())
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

fn apply_cow_kv_ops_to_store(
    store: &Store,
    guards: &[KvGuard<'_>],
    ops: &[KvOp<'_>],
    mode: ApplyMode,
) -> Result<Option<u64>> {
    let puts_pin = ops
        .iter()
        .any(|op| matches!(op, KvOp::Put(k, _) if k.starts_with(branch::keys::PIN)));
    let deletes_pin = ops
        .iter()
        .any(|op| matches!(op, KvOp::Delete(k) if k.starts_with(branch::keys::PIN)));
    if puts_pin {
        crate::branch::pin_cache_for_store(store.id()).note_pin_created();
    }
    let operation = |tx: &mut Transaction<'_>| {
        for &guard in guards {
            let ok = match guard {
                KvGuard::Absent(key) => tx.get(key)?.is_none(),
                KvGuard::Equal(key, expected) => tx.get(key)?.as_deref() == Some(expected),
            };
            if !ok {
                if let ApplyMode::Approved(Some(origin)) = mode {
                    tx.put(&origin.key(), origin.value())?;
                }
                return Ok(false);
            }
        }
        for op in ops {
            match op {
                KvOp::Put(k, v) => tx.put(k, v)?,
                KvOp::Delete(k) => tx.delete(k)?,
            }
        }
        Ok(true)
    };
    let timeout = Duration::from_secs(10);
    let res = match mode {
        ApplyMode::Local => store.transaction_wait_with_generation(timeout, operation),
        ApplyMode::Approved(_) => {
            store.approved_cow_transaction_wait_with_generation(timeout, operation)
        }
    };
    if ((res.is_err() || matches!(res, Ok((false, _)))) && puts_pin)
        || (matches!(res, Ok((true, _))) && deletes_pin)
    {
        crate::branch::pin_cache_for_store(store.id()).note_pin_deleted();
    }
    res.map(|(applied, generation)| applied.then_some(generation))
}

struct ApplyReservation {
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
    replay: Option<&'a dyn contracts::slab::SlabPort>,
    fabric: Option<&'a SlabFabric>,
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
    )
}

struct Edits<'a> {
    guards: Vec<KvGuard<'a>>,
    ops: Vec<KvOp<'a>>,
    needs_cow: bool,
    receipt: Option<&'a [u8]>,
}
fn decode_edits(
    decoder: Tkv1Decoder<'_>,
    extra: usize,
    allowed: fn(&[u8]) -> bool,
) -> Result<Edits<'_>> {
    let mut receipt = None;
    let count = decoder.operation_count();
    let mut needs_cow = false;
    let mut guards = Vec::with_capacity(count);
    let mut kv_ops = Vec::with_capacity(count + extra);
    decoder.visit(allowed, |op| match op {
        TableKvOp::Put(k, v) => {
            if acquisition::ledger_key(k) {
                receipt = Some(k);
            }
            needs_cow |= is_cow_gen_key(k);
            kv_ops.push(KvOp::Put(k, v));
        }
        TableKvOp::Delete(k) => {
            needs_cow |= is_cow_gen_key(k);
            kv_ops.push(KvOp::Delete(k));
        }
        TableKvOp::AssertAbsent(k) => guards.push(KvGuard::Absent(k)),
        TableKvOp::AssertEq(k, v) => guards.push(KvGuard::Equal(k, v)),
    })?;
    Ok(Edits {
        guards,
        ops: kv_ops,
        needs_cow,
        receipt,
    })
}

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
        ApplyMode::Approved(origin) => origin.as_ref(),
        ApplyMode::Local => None,
    };
    let allowed = match mode {
        ApplyMode::Local => is_allowed_tkv1_kv_key,
        ApplyMode::Approved(_) => acquisition::projection_key,
    };
    let Edits {
        guards,
        ops: mut kv_ops,
        needs_cow,
        receipt,
    } = decode_edits(decoder, usize::from(origin.is_some()), allowed)?;
    let key = origin.map(ProjectionOrigin::key);
    if let Some(slab) = slabs.replay {
        retirement::release_replayed_intents(store, slab, &kv_ops, &guards)?;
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
        apply_cow_kv_ops_to_store(store, &guards, &kv_ops, mode)?
    } else {
        match mode {
            ApplyMode::Local if guards.is_empty() => store
                .commit_kv_ops_with_generation(&kv_ops, timeout)
                .map(Some),
            ApplyMode::Local => {
                store.commit_kv_ops_checked_with_generation(&guards, &kv_ops, timeout)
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
    if let Some(key) = receipt {
        acquisition::project(store, slabs.fabric, key)?;
    }
    if applied.is_some()
        && let Some(observer) = observer
    {
        observer(&kv_ops[..user_edits]);
    }
    Ok(applied)
}

pub(crate) struct TableKvPreparedStage {
    pub(super) term: Option<contracts::replication::AuthorityTerm>,
    payload: Bytes,
    encoded: [u8; Decision::HEADER_BYTES + deadline::GUARDED_BYTES],
    encoded_len: usize,
    _memory: MemoryLease,
}

impl TableKvPreparedStage {
    pub(crate) fn batch_parts(&mut self) -> (u64, &mut [u8], &[u8]) {
        (
            1,
            &mut self.encoded[..self.encoded_len],
            self.payload.as_ref(),
        )
    }

    pub(crate) fn clone_payload(&self) -> Bytes {
        Bytes::clone(&self.payload)
    }
}

pub(crate) struct TableKvPreparedContext {
    payload: Bytes,
    applied: Arc<OnceLock<Option<u64>>>,
    reservation: ApplyReservation,
}

impl TableKvPreparedContext {
    pub(crate) fn project(
        &self,
        store: &Arc<Store>,
        payload: Payload<'_>,
        record: &Record,
        fabric: Option<&SlabFabric>,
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
            || self.payload.len() != payload_len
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
            self.applied
                .set(None)
                .map_err(|_| Error::corruption("duplicate KV projection receipt"))?;
            return Ok(());
        }
        let decoder = project_tkv1_decoder(store, &self.payload, op_count)
            .map_err(approved_projection_error)?;
        let applied = project_ops(
            store,
            decoder,
            &self.reservation,
            None,
            origin,
            decision.mutation,
            ProjectionSlabs { replay: None, fabric },
        )
        .map_err(approved_projection_error)?;
        self.applied
            .set(applied)
            .map_err(|_| Error::corruption("duplicate KV projection receipt"))?;
        Ok(())
    }
}

pub(crate) fn prepare_batch(
    store: &Store,
    table_id: u64,
    batch: ValidatedTableKvBatch,
    applied: Arc<OnceLock<Option<u64>>>,
) -> Result<(TableKvPreparedStage, TableKvPreparedContext)> {
    let ValidatedTableKvBatch {
        deadline,
        term,
        payload: encoded_ops,
        op_count,
        max_pages,
        transaction_bytes,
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

    let ctx_payload = Bytes::clone(&encoded_ops);
    Ok((
        TableKvPreparedStage {
            term,
            payload: encoded_ops,
            encoded,
            encoded_len,
            _memory: memory,
        },
        TableKvPreparedContext {
            payload: ctx_payload,
            applied,
            reservation,
        },
    ))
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
    observer: Option<&ProjectObserverSlot>,
    slab: Option<&dyn contracts::slab::SlabPort>,
    fabric: Option<&SlabFabric>,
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
    if let Some(mark) = origin
        && mark.persisted(store)?
    {
        return Ok(());
    }
    let _memory = store
        .reserve_memory(payload_len + 256)
        .map_err(approved_projection_error)?;
    let mut raw = vec![0u8; payload_len];
    payload.read(&mut raw)?;
    let decoder = project_tkv1_decoder(store, &raw, op_count).map_err(approved_projection_error)?;
    let reservation = ApplyReservation::new(store, decoder.operation_count())
        .map_err(approved_projection_error)?;
    let observer = observer.map(ProjectObserverSlot::read);
    project_ops(
        store,
        decoder,
        &reservation,
        observer.as_deref().and_then(Option::as_ref),
        origin,
        decision.mutation,
        ProjectionSlabs { replay: slab, fabric },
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::approval::Runtime;
    use bytes::Bytes;
    use contracts::replication::AuthorityTerm;
    use replication::{
        ApprovalApplyPort, CatchupLog, DEFAULT_MAX_CATCHUP_BYTES, QuorumConfig, QuorumCoordinator,
        QuorumPeer, ReplState, ReplicaApplier, ReplicatedLog,
    };
    use volume::Limits;

    /// Deliver the leader's commit to the follower, as its next replicated message would.
    fn learn_commit(applier: &ReplicaApplier, coord: &QuorumCoordinator) -> Result<()> {
        applier
            .replicated_log()
            .commit_through(coord.committed_order())
            .map(drop)
    }

    fn encode_batch(ops: &[TableKvOp<'_>]) -> Bytes {
        Bytes::from(contracts::table::encode_tkv1_ops(ops.iter().copied(), 64).unwrap())
    }

    #[test]
    fn tkv1_descriptor_backpressure_preserves_validation_and_store_state() -> Result<()> {
        use volume::device::Group;

        let dir = tempfile::tempdir()?;
        let limits = Limits {
            max_write_operations: 2,
            cache_bytes: 0,
            ..Limits::default()
        };
        let store = Store::new(
            Group::create_image(dir.path().join("budget.img"), 64 << 20)?,
            limits,
        )?;
        store.approve_backings(&store.stable_backing_ids()?.unwrap())?;
        let key = b"\x82tbl/budget";
        let batch = encode_batch(&[TableKvOp::AssertAbsent(key), TableKvOp::Put(key, b"value")]);
        let empty = encode_batch(&[]);
        let mut trailing = batch.to_vec();
        trailing.push(0);
        let wal_bytes = store.overlay_wal_used_bytes()?;

        // Pin the budget as concurrent decode/apply work would, including any escrow.
        let active = ApplyReservation::new(&store, 2)?;
        let mut pressure = Vec::new();
        let mut step = store.limits().memory_bytes;
        while step > 0 {
            match store.reserve_memory(step) {
                Ok(lease) => pressure.push(lease),
                Err(Error::ResourceExhausted(_)) => step /= 2,
                Err(err) => return Err(err),
            }
        }

        assert!(apply_tkv1_bytes(&store, &empty)?);
        assert!(matches!(
            ValidatedTableKvBatch::new(&store, Bytes::from(trailing.clone())),
            Err(Error::Corruption(_))
        ));
        let validated = ValidatedTableKvBatch::new(&store, batch.clone())?;
        assert!(matches!(
            prepare_batch(&store, 1, validated, Arc::new(OnceLock::new())),
            Err(Error::ResourceExhausted(_))
        ));
        assert!(matches!(
            apply_tkv1_bytes(&store, &batch),
            Err(Error::ResourceExhausted(_))
        ));
        drop((pressure, active));
        assert!(store.get(key)?.is_none());
        assert_eq!(store.overlay_wal_used_bytes()?, wal_bytes);
        assert!(matches!(
            apply_tkv1_bytes(&store, &trailing),
            Err(Error::Corruption(_))
        ));
        assert!(store.get(key)?.is_none());
        assert_eq!(store.overlay_wal_used_bytes()?, wal_bytes);
        assert!(apply_tkv1_bytes(&store, &batch)?);
        assert!(!apply_tkv1_bytes(&store, &batch)?);
        assert_eq!(store.get(key)?.as_deref(), Some(b"value".as_slice()));
        Ok(())
    }

    #[test]
    fn tkv1_declared_count_is_bounded_before_collecting_descriptors() -> Result<()> {
        let hard_cap = Tkv1Limits::default().max_ops;
        let limits = Tkv1Limits {
            max_ops: hard_cap + 1,
            ..Tkv1Limits::default()
        };
        let op = TableKvOp::Delete(b"\x82tbl/boundary");
        let at_cap = encode_batch(&vec![op; hard_cap]);
        let decoder = Tkv1Decoder::new(&at_cap, limits)?;
        assert_eq!(decoder.operation_count(), hard_cap);
        let mut visited = 0;
        decoder.visit(is_allowed_tkv1_kv_key, |_| visited += 1)?;
        assert_eq!(visited, hard_cap);

        let over_cap = encode_batch(&vec![op; hard_cap + 1]);
        assert!(matches!(
            Tkv1Decoder::new(&over_cap, limits),
            Err(Error::InvalidArgument(_))
        ));
        let tight_limits = Tkv1Limits {
            max_ops: hard_cap - 1,
            ..limits
        };
        assert!(matches!(
            Tkv1Decoder::new(&at_cap, tight_limits),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            Tkv1Decoder::new(&at_cap[..TKV1_MAGIC.len() + size_of::<u32>()], limits),
            Err(Error::Corruption(_))
        ));
        Ok(())
    }

    #[test]
    fn tkv1_mismatched_decision_count_leaves_kv_and_wal_unchanged() -> Result<()> {
        use crate::approval::{Footprint, Resource};
        use volume::{
            device::Group,
            journal::{
                Shard,
                approval::{Access, ApprovalJournal, BatchOutcomes, BatchRecord, Executor, Work},
            },
        };

        let dir = tempfile::tempdir()?;
        let image = dir.path().join("tkv-count.img");
        let limits = Limits::default();
        let key = b"\x82tbl/\x00\x00\x00\x00\x00\x00\x00\x01/r/rejected";
        let assert_count_error = |result: Result<()>| {
            assert!(matches!(result, Err(Error::Corruption(message))
                if message == "TKV1 payload operation count disagrees with decision header"));
        };
        let assert_unchanged = |store: &Store, wal_bytes| -> Result<()> {
            assert!(store.get(key)?.is_none());
            assert_eq!(store.overlay_pending_ops(), 0);
            assert_eq!(store.overlay_wal_used_bytes()?, wal_bytes);
            Ok(())
        };

        {
            let store = Arc::new(Store::new(
                Group::create_image(&image, 64 << 20)?,
                limits.clone(),
            )?);
            store.approve_backings(&store.stable_backing_ids()?.unwrap())?;
            let container = store.block_container();
            let journal = ApprovalJournal::recover(
                [
                    Shard::create_embedded(container, Arc::clone(&store), 0)?,
                    Shard::create_embedded(container, Arc::clone(&store), 1)?,
                ],
                |_, _, _| unreachable!("fresh journal"),
            )?;
            let executor = Executor::<Footprint, (), 4>::new(journal)?;
            let receipt = executor.register(Footprint::Single([Access {
                resource: Resource::TableKv(1),
                start: 0,
                end: 1,
                write: true,
            }]))?;
            executor.prepared(receipt, ())?;

            let applied = Arc::new(OnceLock::new());
            let (mut stage, context) = prepare_batch(
                &store,
                1,
                ValidatedTableKvBatch::new(&store, encode_batch(&[TableKvOp::Put(key, b"value")]))?,
                Arc::clone(&applied),
            )?;
            let (_, encoded, body) = stage.batch_parts();
            encoded[Decision::HEADER_BYTES + 16..].copy_from_slice(&2u32.to_be_bytes());
            let mut records = [BatchRecord {
                batch_index: 0,
                epoch: 1,
                encoded,
                descriptor: &[],
                frames: &[body],
            }];
            let results = executor
                .dispatch_batch(Duration::ZERO, |work| match work {
                    Work::Mutations(items, publication) => {
                        let (receipt, ()) = items.into_iter().next().unwrap();
                        let result = publication
                            .commit_batch(&mut records, |_, payload, record| {
                                let wal_bytes = store.overlay_wal_used_bytes()?;
                                assert_count_error(context.project(&store, payload, record, None));
                                assert!(applied.get().is_none());
                                // Keep the inconsistent approval record for the recovery attempt.
                                assert_unchanged(&store, wal_bytes)
                            })
                            .map(drop);
                        BatchOutcomes::single((receipt, result))
                    }
                    Work::Barrier(..) => unreachable!(),
                })?
                .expect("one prepared mutation");
            results.into_iter().next().unwrap().1?;
        }

        {
            let store = Arc::new(Store::new(
                Group::open(std::slice::from_ref(&image))?,
                limits.clone(),
            )?);
            store.approve_backings(&store.stable_backing_ids()?.unwrap())?;
            let wal_bytes = store.overlay_wal_used_bytes()?;
            assert_unchanged(&store, wal_bytes)?;
            let container = store.block_container();
            assert_count_error(
                ApprovalJournal::recover(
                    [
                        Shard::open_embedded(container, Arc::clone(&store), 0, true)?,
                        Shard::open_embedded(container, Arc::clone(&store), 1, true)?,
                    ],
                    |payload, record, decision| {
                        project(&store, payload, record, decision, None, None, None)
                    },
                )
                .map(drop),
            );
            assert_unchanged(&store, wal_bytes)?;
        }

        let store = Store::new(Group::open(&[image])?, limits)?;
        assert_unchanged(&store, 0)
    }

    #[test]
    fn tkv1_pure_kv_uses_commit_kv_ops_wal_replay_and_linearizes_with_cow_ddl() -> Result<()> {
        use crate::test_support::{DispatchWorkers, create_image, grp_id, rep_id};
        let dir = tempfile::tempdir()?;
        let limits = Limits::default();
        let (img_sa, img_p, img_f) = (
            create_image(dir.path(), "kv-sa.img", 384 << 20, limits.clone())?,
            create_image(dir.path(), "kv-p.img", 384 << 20, limits.clone())?,
            create_image(dir.path(), "kv-f.img", 384 << 20, limits.clone())?,
        );

        let k1 = b"\x82tbl/\x00\x00\x00\x00\x00\x00\x00\x01/r/k1";
        let k2 = b"\x82tbl/\x00\x00\x00\x00\x00\x00\x00\x01/r/k2";
        let k3 = b"\x82tbl/\x00\x00\x00\x00\x00\x00\x00\x01/r/k3";

        // 1. Standalone: empty no-op + pure KV commit_kv_ops + drop without flush + WAL replay.
        {
            let rt_sa = Runtime::open(std::slice::from_ref(&img_sa), limits.clone())?;
            assert!(rt_sa.commit_table_kv_batch_conditional(1, encode_batch(&[]))?);
            rt_sa.commit_table_kv_batch(
                1,
                encode_batch(&[TableKvOp::Put(k1, b"v1"), TableKvOp::Put(k2, b"v2")]),
            )?;
            rt_sa.commit_table_kv_batch(
                1,
                encode_batch(&[
                    TableKvOp::Put(k1, b"v1-next"),
                    TableKvOp::Delete(k2),
                    TableKvOp::Put(k3, b"v3"),
                ]),
            )?;
            assert!(rt_sa.pool().raw_store().overlay_pending_ops() > 0);
        }
        let reopened_sa = Runtime::open(std::slice::from_ref(&img_sa), limits.clone())?;
        let snap_sa = reopened_sa.pool().raw_store().snapshot()?;
        assert_eq!(
            snap_sa.get_with(k1, |v| Ok(v.to_vec()))?,
            Some(b"v1-next".to_vec())
        );
        assert!(snap_sa.get(k2)?.is_none());
        assert_eq!(
            snap_sa.get_with(k3, |v| Ok(v.to_vec()))?,
            Some(b"v3".to_vec())
        );
        drop((snap_sa, reopened_sa));

        // 2. Replicated quorum: pure KV -> overlay WAL on primary & follower, CoW DDL
        //    linearization, then another pure KV -> overlay WAL, drop without flush & reopen both.
        {
            let rt_p = Runtime::open(std::slice::from_ref(&img_p), limits.clone())?;
            let rt_f = Runtime::open(std::slice::from_ref(&img_f), limits.clone())?;
            rt_f.set_follower_mode();
            let (group, rep_p, rep_f) = (grp_id(22), rep_id(1), rep_id(2));
            let applier_f = Arc::new(ReplicaApplier::new(
                group,
                rep_f,
                rt_f.clone(),
                Arc::new(ReplState::new(rt_f.pool().raw_store())),
                Arc::new(CatchupLog::open(
                    dir.path().join("cl-kv-f"),
                    rt_f.pool().raw_store(),
                    DEFAULT_MAX_CATCHUP_BYTES,
                )?),
            )?);
            let coord = QuorumCoordinator::new(
                QuorumConfig::new(group, rep_p, AuthorityTerm(1)),
                vec![QuorumPeer {
                    replica: rep_f,
                    node: "follower".into(),
                    client: applier_f.clone(),
                }],
                Arc::new(ReplState::new(rt_p.pool().raw_store())),
                ReplicatedLog::new(
                    group,
                    rep_p,
                    &(rt_p.clone() as Arc<dyn ApprovalApplyPort>),
                    Arc::new(CatchupLog::open(
                        dir.path().join("cl-kv-p"),
                        rt_p.pool().raw_store(),
                        DEFAULT_MAX_CATCHUP_BYTES,
                    )?),
                )?,
            )?;
            rt_p.attach_quorum(coord.clone())?;
            let workers = DispatchWorkers::start(&rt_p, 1);

            rt_p.commit_table_kv_batch(
                7,
                encode_batch(&[TableKvOp::Put(k1, b"rep-v1"), TableKvOp::Put(k2, b"rep-v2")]),
            )?;
            learn_commit(&applier_f, &coord)?;
            assert!(rt_p.pool().raw_store().overlay_pending_ops() > 0);
            assert!(rt_f.pool().raw_store().overlay_pending_ops() > 0);

            // Replicated DDL schema mutation must advance generation on primary and follower.
            let schema_k = b"\x82tbl/\x00\x00\x00\x00\x00\x00\x00\x07/meta/schema";
            let gen_p_before = rt_p.pool().raw_store().generation()?;
            let gen_f_before = rt_f.pool().raw_store().generation()?;
            rt_p.commit_table_kv_batch(
                7,
                encode_batch(&[TableKvOp::Delete(schema_k), TableKvOp::Delete(k2)]),
            )?;
            learn_commit(&applier_f, &coord)?;
            assert_eq!(rt_p.pool().raw_store().overlay_pending_ops(), 0);
            assert_eq!(rt_f.pool().raw_store().overlay_pending_ops(), 0);
            assert!(rt_p.pool().raw_store().generation()? > gen_p_before);
            assert!(rt_f.pool().raw_store().generation()? > gen_f_before);

            rt_p.commit_table_kv_batch(7, encode_batch(&[TableKvOp::Put(k3, b"post-ddl")]))?;
            learn_commit(&applier_f, &coord)?;
            assert!(rt_p.pool().raw_store().overlay_pending_ops() > 0);
            assert!(rt_f.pool().raw_store().overlay_pending_ops() > 0);

            workers.shutdown()?;
            coord.shutdown();
        }

        for img in [&img_p, &img_f] {
            let reopened = Runtime::open(std::slice::from_ref(img), limits.clone())?;
            let snap = reopened.pool().raw_store().snapshot()?;
            assert_eq!(
                snap.get_with(k1, |v| Ok(v.to_vec()))?,
                Some(b"rep-v1".to_vec())
            );
            assert!(snap.get(k2)?.is_none());
            assert_eq!(
                snap.get_with(k3, |v| Ok(v.to_vec()))?,
                Some(b"post-ddl".to_vec())
            );
        }
        Ok(())
    }

    #[test]
    fn tkv1_conditional_guards_enforce_commit_order_across_primary_follower_and_failover()
    -> Result<()> {
        use crate::test_support::{DispatchWorkers, create_image, grp_id, rep_id};
        use contracts::storage::{KvCommitStatus, KvDurabilityPort};

        let dir = tempfile::tempdir()?;
        let limits = Limits::default();
        let img_p = create_image(dir.path(), "kv-cond-p.img", 384 << 20, limits.clone())?;
        let img_f = create_image(dir.path(), "kv-cond-f.img", 384 << 20, limits.clone())?;

        let rt_p = Runtime::open(std::slice::from_ref(&img_p), limits.clone())?;
        let rt_f = Runtime::open(std::slice::from_ref(&img_f), limits.clone())?;
        rt_f.set_follower_mode();
        let (group, rep_p, rep_f) = (grp_id(23), rep_id(1), rep_id(2));
        let applier_f = Arc::new(ReplicaApplier::new(
            group,
            rep_f,
            rt_f.clone(),
            Arc::new(ReplState::new(rt_f.pool().raw_store())),
            Arc::new(CatchupLog::open(
                dir.path().join("cl-cond-f"),
                rt_f.pool().raw_store(),
                DEFAULT_MAX_CATCHUP_BYTES,
            )?),
        )?);
        let coord = QuorumCoordinator::new(
            QuorumConfig::new(group, rep_p, AuthorityTerm(1)),
            vec![QuorumPeer {
                replica: rep_f,
                node: "follower".into(),
                client: applier_f.clone(),
            }],
            Arc::new(ReplState::new(rt_p.pool().raw_store())),
            ReplicatedLog::new(
                group,
                rep_p,
                &(rt_p.clone() as Arc<dyn ApprovalApplyPort>),
                Arc::new(CatchupLog::open(
                    dir.path().join("cl-cond-p"),
                    rt_p.pool().raw_store(),
                    DEFAULT_MAX_CATCHUP_BYTES,
                )?),
            )?,
        )?;
        rt_p.attach_quorum(coord.clone())?;
        let workers = DispatchWorkers::start(&rt_p, 1);

        let dkey = b"SQS1\0d\0queue001dedup-key-0001";
        let barrier = Arc::new(std::sync::Barrier::new(4));
        let mut handles = Vec::new();
        for idx in 0..4usize {
            let rt = rt_p.clone();
            let b = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                let mkey = format!("SQS1\0m\0queue001msg-{idx}").into_bytes();
                let mval = format!("msg-body-{idx}").into_bytes();
                let dval = format!("dedup-winner-{idx}").into_bytes();
                let encoded = encode_batch(&[
                    TableKvOp::AssertAbsent(&mkey),
                    TableKvOp::AssertAbsent(dkey),
                    TableKvOp::Put(&mkey, &mval),
                    TableKvOp::Put(dkey, &dval),
                ]);
                b.wait();
                let status = rt.commit_conditional_kv_ops(77, &encoded).unwrap();
                (idx, status)
            }));
        }

        let results: Vec<(usize, KvCommitStatus)> =
            handles.into_iter().map(|h| h.join().unwrap()).collect();
        let winners: Vec<usize> = results
            .iter()
            .filter_map(|&(idx, st)| (st == KvCommitStatus::Committed).then_some(idx))
            .collect();
        let rejected = results
            .iter()
            .filter(|&&(_, st)| st == KvCommitStatus::ConditionFailed)
            .count();
        assert_eq!(winners.len(), 1, "exactly one quorum batch may win");
        assert_eq!(
            rejected, 3,
            "losing quorum batches must report ConditionFailed"
        );
        let win = winners[0];
        let expected_dval = format!("dedup-winner-{win}").into_bytes();
        let expected_mval = format!("msg-body-{win}").into_bytes();

        learn_commit(&applier_f, &coord)?;

        // Both Primary and Follower must converge on the exact single winner with zero duplicates.
        for store in [rt_p.pool().raw_store(), rt_f.pool().raw_store()] {
            let snap = store.snapshot()?;
            assert_eq!(
                snap.get_with(dkey, |v| Ok(v.to_vec()))?,
                Some(expected_dval.clone())
            );
            for idx in 0..4usize {
                let mkey = format!("SQS1\0m\0queue001msg-{idx}").into_bytes();
                let got = snap.get_with(&mkey, |v| Ok(v.to_vec()))?;
                if idx == win {
                    assert_eq!(got, Some(expected_mval.clone()));
                } else {
                    assert!(got.is_none(), "losing msg {idx} must not exist on replica");
                }
            }
        }

        // Follower write fencing returns Err(Conflict), distinct from ConditionFailed.
        let stale_batch = encode_batch(&[
            TableKvOp::AssertAbsent(dkey),
            TableKvOp::Put(dkey, b"stale-follower-write"),
        ]);
        assert!(matches!(
            rt_f.commit_conditional_kv_ops(77, &stale_batch),
            Err(Error::Conflict(_))
        ));

        // Stale CAS against wrong value on Primary fails closed with ConditionFailed.
        let wrong_cas = encode_batch(&[
            TableKvOp::AssertEq(dkey, b"stale-preimage"),
            TableKvOp::Put(dkey, b"should-not-overwrite"),
        ]);
        assert_eq!(
            rt_p.commit_conditional_kv_ops(77, &wrong_cas)?,
            KvCommitStatus::ConditionFailed
        );

        // Exact CAS against current committed value succeeds on both Primary and Follower.
        let exact_cas = encode_batch(&[
            TableKvOp::AssertEq(dkey, &expected_dval),
            TableKvOp::Put(dkey, b"replaced-after-expiry"),
        ]);
        assert_eq!(
            rt_p.commit_conditional_kv_ops(77, &exact_cas)?,
            KvCommitStatus::Committed
        );
        learn_commit(&applier_f, &coord)?;
        for store in [rt_p.pool().raw_store(), rt_f.pool().raw_store()] {
            let snap = store.snapshot()?;
            assert_eq!(
                snap.get_with(dkey, |v| Ok(v.to_vec()))?,
                Some(b"replaced-after-expiry".to_vec())
            );
        }

        workers.shutdown()?;
        coord.shutdown();
        Ok(())
    }
}
