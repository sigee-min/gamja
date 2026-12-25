//! Logical conflict resources carried by the Pool's shared Store executor.
mod acquisition;
pub(crate) mod dataset;
mod files;
pub(crate) mod object_merge;
mod objects;
mod owner;
pub(crate) mod runtime;
pub(crate) mod slot_window;
pub(crate) mod table_kv;
mod table_kv_cow;
pub use bytes::Bytes;
pub use owner::Owner;
pub use runtime::{
    Block, BlockWrite, Completion, DrainedShared, FileWrite, Outcome, Put, RoutedShardEntry,
    Runtime, ShardProjectHook, TableKvProjectObserver,
};
pub(crate) use table_kv::is_allowed_tkv1_kv_key;
pub use volume::journal::approval::PendingStatus;

use crate::{Files, Pool, block, files_approval, object_approval};
use model::{DatasetId, Error, Result};
use std::{cmp::Ordering, sync::Arc};
use volume::{
    Store,
    budget::MemoryLease,
    journal::{
        Record, Shard,
        approval::{Access, ApprovalJournal, Checkpoint, Decision, Executor, Payload, RecordPages},
    },
    tree::Growth,
};

#[derive(Clone, Eq, Ord, PartialEq, PartialOrd)]
pub enum Resource {
    Block(u32, [u8; 16]),
    FilesInode(u64),
    FilesData(u64, u64),
    Object(u64, ObjectKey),
    TableKv(u64),
    Merge(DatasetId),
}

/// The ingress request and its footprint share one charged exact key.
#[derive(Clone)]
pub struct ObjectKey(Arc<Key>);

struct Key {
    value: String,
    _memory: MemoryLease,
}

impl ObjectKey {
    pub(crate) fn new(store: &Store, value: String) -> Result<Self> {
        let memory = store.reserve_memory(value.capacity() + size_of::<Key>() + 64)?;
        Ok(Self(Arc::new(Key {
            value,
            _memory: memory,
        })))
    }

    pub fn as_str(&self) -> &str {
        &self.0.value
    }
}

impl PartialEq for ObjectKey {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}
impl Eq for ObjectKey {}
impl PartialOrd for ObjectKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for ObjectKey {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.value.cmp(&other.0.value)
    }
}

pub enum Footprint {
    Single([Access<Resource>; 1]),
    InodeAndData([Access<Resource>; 2]),
    Two([Access<Resource>; 2]),
}

impl Footprint {
    /// Build a canonically ordered footprint for two resource accesses,
    /// collapsing identical or overlapping ranges on the same resource.
    pub fn two(a: Access<Resource>, b: Access<Resource>) -> Self {
        match a.resource.cmp(&b.resource) {
            Ordering::Less => Self::Two([a, b]),
            Ordering::Greater => Self::Two([b, a]),
            Ordering::Equal => {
                if a.end <= b.start {
                    Self::Two([a, b])
                } else if b.end <= a.start {
                    Self::Two([b, a])
                } else {
                    Self::Single([Access {
                        resource: a.resource,
                        start: a.start.min(b.start),
                        end: a.end.max(b.end),
                        write: a.write || b.write,
                    }])
                }
            }
        }
    }
}

impl AsRef<[Access<Resource>]> for Footprint {
    fn as_ref(&self) -> &[Access<Resource>] {
        match self {
            Self::Single(range) => range,
            Self::InodeAndData(ranges) | Self::Two(ranges) => ranges,
        }
    }
}

/// Bring a Store written before the reference-free marker up to it. This is the only place
/// that decides what its journal may do until then. Every referring row is checked first; a
/// Store that is only short of metadata space then takes records without reusing its lanes,
/// and any other failure keeps them read-only. Each open decides again from the start.
fn recover_reuse(store: &Store, journal: &ApprovalJournal) {
    use crate::block::recovery;
    let recovered = recovery::prove_journal_references(store).and_then(|pages| {
        let converted = store
            .reserve_pages(pages)
            .map(drop)
            .and_then(|()| recovery::materialize_journal_references(store))
            .and_then(|rows| journal.publish_reference_free().map(|()| rows));
        if matches!(&converted, Err(error) if error.is_reserve_exhausted()) {
            journal.serve_unconverted();
        }
        converted
    });
    match recovered {
        Ok(rows) => model::log::info(
            "gamja-pool",
            "approval journal recovery finished",
            &[model::log::Field::u64("rows", rows)],
        ),
        Err(error) if journal.writable() => model::log::warn(
            "gamja-pool",
            "approval journal is not reused: conversion waits for metadata space",
            &[model::log::Field::display("error", &error)],
        ),
        Err(error) => model::log::error(
            "gamja-pool",
            "approval journal is read-only: recovery did not finish",
            &[model::log::Field::display("error", &error)],
        ),
    }
}

fn record_pages(store: &Store, decision: &Decision<'_>, payload: &[u8]) -> Result<RecordPages> {
    let mut growth = Growth::default();
    let mut edits = Vec::new();
    let eager = table_kv::matches(decision);
    if eager {
        table_kv::projection_growth(store, decision, payload, &mut growth, &mut edits)?;
    } else if block::approval::matches(decision) {
        block::approval::checkpoint_growth(decision, !payload.is_empty(), &mut growth)?;
    } else if files_approval::matches(decision) {
        files_approval::checkpoint_growth(decision, payload.len(), &mut growth)?;
    } else if object_approval::matches(decision) {
        object_approval::checkpoint_growth(store, payload, &mut growth)?;
    } else if object_merge::matches(decision) {
        object_merge::checkpoint_growth(decision, payload, &mut growth)?;
    } else {
        return Ok(RecordPages::default());
    }
    RecordPages::local(store, growth, eager, edits)
}

/// One projection and checkpoint owner for the protocols sharing this Store.
pub struct Shared<D, const SLOTS: usize> {
    pub(crate) projection: slot_window::ProjectionWindow,
    _pin_cache: Arc<crate::branch::BranchPinPresenceCache>,
    shard_router: Arc<parking_lot::RwLock<Option<ShardProjectHook>>>,
    pub executor: Executor<Footprint, D, SLOTS>,
    table_kv_observer: table_kv::ProjectObserverSlot,
}

impl<D, const SLOTS: usize> Shared<D, SLOTS> {
    pub(crate) fn recover(pool: &Pool, lanes: [Shard; 2]) -> Result<Self> {
        let projection =
            slot_window::ProjectionWindow::new(pool.store.clone(), "Pool approval projection")?;
        let journal = ApprovalJournal::recover(lanes, |payload, record, decision| {
            project_decision(
                &projection,
                pool,
                payload,
                record,
                decision,
                ProjectionOptions {
                    router: None,
                    runtime: None,
                },
            )
        })?;
        if !journal.belongs_to(&pool.store) {
            return Err(Error::Conflict(
                "approval lanes belong to another Pool".into(),
            ));
        }
        let store = pool.store.clone();
        let shard_router: Arc<parking_lot::RwLock<Option<ShardProjectHook>>> = Arc::default();
        let router = shard_router.clone();
        journal.claim_pages_with(Box::new(move |decision, payload, recovered| {
            if let Some((shard, mutation)) =
                contracts::replication::decode_shard_route(decision.mutation)
            {
                let inner = Decision {
                    mutation,
                    ..*decision
                };
                // A leadership barrier has no destination rows.
                if inner.is_barrier() {
                    return Ok(RecordPages::default());
                }
                let Some(route) = router.read().clone() else {
                    if recovered {
                        return Ok(RecordPages::awaiting_router());
                    }
                    return Err(Error::Conflict("missing approval shard router".into()));
                };
                if contracts::replication::is_shard_route(mutation) {
                    return Err(Error::corruption("nested shard route"));
                }
                return route(shard)?
                    .bound
                    .shared
                    .executor
                    .routed_pages(&inner, payload, recovered);
            }
            // A crash can leave an eager cursor in the tree or recovered overlay
            // before its journal proof becomes visible. Replay skips these edits.
            if recovered
                && table_kv::matches(decision)
                && let Some(origin) =
                    volume::journal::approval::ProjectionOrigin::from_decision(decision)?
                && origin.persisted(&store)?
            {
                return Ok(RecordPages::default());
            }
            record_pages(&store, decision, payload)
        }))?;
        if !journal.reference_free() {
            recover_reuse(&pool.store, &journal);
        }
        // A failed later commit only delays reuse; `hold` reports it.
        let _ = journal.release_payload();
        Ok(Self {
            projection,
            _pin_cache: crate::branch::pin_cache_for_store(pool.store.id()),
            shard_router,
            executor: Executor::new(journal)?,
            table_kv_observer: parking_lot::RwLock::new(None),
        })
    }

    /// Project one committed decision, routing `GJS1` secondary-shard entries through `router`.
    pub(crate) fn project_with_router(
        &self,
        runtime: &Runtime,
        payload: Payload<'_>,
        record: &Record,
        decision: Decision<'_>,
        router: Option<&ShardProjectHook>,
    ) -> Result<()> {
        project_decision(
            &self.projection,
            runtime.pool(),
            payload,
            record,
            decision,
            ProjectionOptions {
                router,
                runtime: Some(runtime),
            },
        )
    }

    pub fn checkpoint(&self, pool: &Pool, mut maximum: usize) -> Result<Checkpoint> {
        loop {
            match self.checkpoint_batch(pool, maximum) {
                // Appended pages are bounded at commit, so a mixed batch can only be split
                // after the fact. One record always fits.
                Err(error @ Error::ResourceExhausted(_))
                    if maximum > 1
                        && self.executor.writable()
                        && !ApprovalJournal::is_checkpoint_contention(&error) =>
                {
                    maximum /= 2;
                }
                result => return result,
            }
        }
    }

    /// Resolve Files namespaces before COW. A blocked registry lookup must
    /// never hold the Store writer while a namespace creator waits for it.
    fn checkpoint_batch(&self, pool: &Pool, maximum: usize) -> Result<Checkpoint> {
        self.executor.checkpoint_prepared(
            maximum,
            |through| {
                let datasets = files_approval::checkpoint_datasets(&self.projection, through)?;
                let count = datasets.iter().flatten().count();
                let memory = pool
                    .store
                    .reserve_memory(count * size_of::<(DatasetId, Arc<Files>)>())?;
                let mut files = Vec::new();
                files.try_reserve_exact(count).map_err(|_| {
                    Error::ResourceExhausted(
                        "approval checkpoint namespace allocation failed".into(),
                    )
                })?;
                for dataset in datasets.into_iter().flatten() {
                    if files.last().is_none_or(|(prior, _)| *prior != dataset)
                        && !pool.metadata.is_retired(dataset)?
                    {
                        files.push((dataset, pool.filesystem_for_checkpoint(dataset)?));
                    }
                }
                Ok((files, memory, std::cell::RefCell::new(Vec::new())))
            },
            |(files, _memory, event_guards), mut tx, payload, record, decision| {
                if !payload.belongs_to(&pool.store) {
                    return Err(Error::Conflict(
                        "approval checkpoint belongs to another Pool".into(),
                    ));
                }
                if block::approval::matches(&decision) {
                    block::approval::checkpoint(tx, payload, record, decision)
                } else if files_approval::matches(&decision) {
                    let dataset = files_approval::dataset(&decision)?;
                    if dataset::drop_retired(&mut tx, dataset)? {
                        return Ok((tx, true));
                    }
                    let index = files
                        .binary_search_by_key(&dataset.0, |(dataset, _)| dataset.0)
                        .map_err(|_| {
                            Error::Corruption(
                                "Files decision is outside the prepared checkpoint".into(),
                            )
                        })?;
                    files_approval::checkpoint(tx, pool, &files[index].1, payload, record, decision)
                } else if object_approval::matches(&decision) {
                    object_approval::checkpoint(
                        tx,
                        pool,
                        payload,
                        record,
                        decision,
                        &mut event_guards.borrow_mut(),
                    )
                } else if object_merge::matches(&decision) {
                    object_merge::checkpoint(
                        &self.projection,
                        tx,
                        pool,
                        payload,
                        record,
                        decision,
                        &mut event_guards.borrow_mut(),
                    )
                } else if table_kv::matches(&decision) {
                    table_kv::checkpoint(tx, &pool.store, payload, record, decision)
                } else if contracts::replication::is_shard_route(decision.mutation) {
                    // Secondary-shard GJS1 entries are persisted and checkpointed in their own
                    // shard's BlockContainer; Shard 0 retires them from the Raft ring WAL cleanly.
                    Ok((tx, true))
                } else {
                    Err(unknown_decision())
                }
            },
            |cut| self.projection.retire(cut),
        )
    }
}

struct ProjectionOptions<'a> {
    router: Option<&'a ShardProjectHook>,
    runtime: Option<&'a Runtime>,
}

/// The single dispatch of a committed approval decision to the view that owns its kind.
fn project_decision(
    projection: &slot_window::ProjectionWindow,
    pool: &Pool,
    payload: Payload<'_>,
    record: &Record,
    decision: Decision<'_>,
    options: ProjectionOptions<'_>,
) -> Result<()> {
    let store = &pool.store;
    if let Some((shard_id, inner_mutation)) =
        contracts::replication::decode_shard_route(decision.mutation)
    {
        let Some(hook) = options.router else {
            return Err(Error::Conflict(
                format!(
                    "received routed Tier-1 entry for MicroStoreShard {shard_id} without an attached shard router"
                )
                .into(),
            ));
        };
        let (origin_incarnation, origin_sequence) = decision
            .origin
            .ok_or_else(|| Error::Corruption("routed shard decision missing origin".into()))?;
        let target = hook(shard_id)?;
        let origin = volume::journal::approval::ProjectionOrigin::new(
            origin_incarnation,
            origin_sequence,
            decision.term,
        )?;
        // Avoid loading a potentially large payload on the primary echo.
        // The target rechecks under its lock after any concurrent delivery.
        if target.bound.shared.executor.has_origin(origin)? {
            return Ok(());
        }
        let payload_len = usize::try_from(record.payload_bytes())
            .map_err(|_| Error::Corruption("routed shard payload exceeds usize".into()))?;
        if payload_len > store.limits().max_transfer_bytes {
            return Err(Error::Corruption(
                "routed shard payload length exceeds max_transfer_bytes".into(),
            ));
        }
        let _mem = store.reserve_memory(payload_len.saturating_add(256))?;
        let mut raw = vec![0u8; payload_len];
        if payload_len > 0 {
            payload.read(&mut raw)?;
        }
        return target.apply_routed_entry(RoutedShardEntry {
            epoch: decision.epoch,
            term: decision.term,
            origin_incarnation,
            origin_sequence,
            mutation: inner_mutation,
            payload: &raw,
        });
    }
    if block::approval::matches(&decision) {
        block::approval::project(projection, payload, record, decision)
    } else if files_approval::matches(&decision) {
        if pool
            .metadata
            .is_retired(files_approval::dataset(&decision)?)?
        {
            return Ok(());
        }
        files_approval::install(projection, payload, record, decision, None)
    } else if object_approval::matches(&decision) {
        object_approval::project(projection, payload, record, decision)
    } else if object_merge::matches(&decision) {
        object_merge::project(projection, pool, payload, record, decision)
    } else if table_kv::matches(&decision) {
        table_kv::project(
            store,
            payload,
            record,
            decision,
            options.runtime,
            Some(pool),
        )
    } else {
        Err(unknown_decision())
    }
}

fn unknown_decision() -> Error {
    Error::Corruption("unknown Pool approval decision".into())
}
