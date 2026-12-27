//! Single-owner local device group with immutable extents, quiescent reuse and witnessed COW roots.
//! Linux uses hard-cut `O_DIRECT` + `io_uring` via `direct_io`; non-Linux uses positional fallback.
#[forbid(unsafe_code)]
pub(crate) mod allocation;
pub(crate) use allocation::PageFloors;
#[forbid(unsafe_code)]
mod scratch;
pub(crate) use scratch::scratch_read;
#[forbid(unsafe_code)]
mod append;
#[forbid(unsafe_code)]
mod backing;
#[forbid(unsafe_code)]
mod commit;
pub(crate) mod direct_io;
#[cfg(all(debug_assertions, feature = "test-diagnostics"))]
pub use direct_io::{JournalDisk, with_journal_disk};
#[forbid(unsafe_code)]
pub(crate) mod frame_io;
#[forbid(unsafe_code)]
mod gc;
#[forbid(unsafe_code)]
mod header_cache;
#[forbid(unsafe_code)]
mod image;
#[forbid(unsafe_code)]
pub(crate) mod io;
#[forbid(unsafe_code)]
mod lifecycle;
#[forbid(unsafe_code)]
mod metadata_pair;
#[forbid(unsafe_code)]
mod probe;
#[forbid(unsafe_code)]
mod queue;
#[forbid(unsafe_code)]
mod read;
pub(crate) use read::{BATCH_VALIDATED_REQ_BYTES, batch_workspace_bytes};
#[forbid(unsafe_code)]
mod state;
#[forbid(unsafe_code)]
mod transition;
pub(crate) use direct_io::{AlignedBuf, AlignedPage, AlignedPair, AlignedPool, DirectOp};
pub use gc::{CollectionStats, OnlineReclaimStats};
pub use lifecycle::LockedMember;
pub use probe::{DeviceProbe, inspect_device};
pub use queue::{DeviceIoCounters, DeviceIoStats, DeviceQueueRegistry, IoDomain, IoOp};
pub(crate) use queue::{IoFile, JournalPhase, journal_phase_probe_enabled};
use read::{Access, check_header, validate_range};
pub use transition::{COPY_BUFFER_BYTES, ReplacementStats};

use crate::{
    Address, Error, PAGE_BYTES, Result, SEGMENT_BYTES,
    format::{self, Cursor, DeviceHeader, Member, Root, Witness},
    page::{PageRead, PageWrite},
};
use header_cache::SegmentHeaderCache;
pub(crate) use io::Physical;
pub(crate) struct BlankDevice(Physical);
#[cfg(test)]
use std::fs::File;
#[allow(clippy::disallowed_types)]
// Deliberate fail-closed panic fence for snapshot reader.
use std::{
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};

struct Device {
    physical: Physical,
    header: DeviceHeader,
    capacity: u64,
    tail: u64,
    needs_flush: bool,
    cache: SegmentHeaderCache,
    bank: u8,
    bank_digest: [u8; 32],
    free_cursor: u64,
    data: Option<Cursor>,
    metadata: Option<Cursor>,
    inventory: Arc<crate::space::BankCache>,
}
impl Device {
    fn restore_committed(&mut self, member: &Member) {
        let Member {
            id: _,
            uuid: _,
            capacity,
            tail,
            bank,
            bank_digest,
            free_cursor,
            data,
            metadata,
        } = member;
        self.capacity = *capacity;
        self.tail = *tail;
        self.bank = *bank;
        self.bank_digest = *bank_digest;
        self.free_cursor = *free_cursor;
        self.data = data.clone();
        self.metadata = metadata.clone();
        self.cache.clear();
    }
}
/// Deterministic I/O fault API for recovery tests. Event numbers are one-based after injection.
#[derive(Debug, Clone, Copy)]
pub enum FaultAction {
    FailBefore,
    FailAfter,
    Tear { bytes: usize },
}
#[derive(Debug, Clone, Copy)]
pub struct FaultInjection {
    pub event: usize,
    pub action: FaultAction,
}

struct CommitStaging {
    commit_metrics: Option<Arc<crate::telemetry::CommitMetrics>>,
    metadata_pair: Option<metadata_pair::MetadataPair>,
}

impl CommitStaging {
    fn new() -> Self {
        Self {
            commit_metrics: None,
            metadata_pair: None,
        }
    }
}

struct HealthState {
    poisoned: bool,
    fault: Option<FaultInjection>,
    events: usize,
}

impl HealthState {
    fn new() -> Self {
        Self {
            poisoned: false,
            fault: None,
            events: 0,
        }
    }
}

struct ReaderState {
    #[allow(clippy::disallowed_types)] // Deliberate fail-closed panic fence for snapshot reader.
    reader: Mutex<Option<SnapshotReader>>,
    pins: Arc<AtomicUsize>,
    scratch_serial: Arc<AtomicU64>,
}

impl ReaderState {
    fn new() -> Self {
        Self {
            #[allow(clippy::disallowed_types)] // Deliberate fail-closed panic fence for snapshot reader.
            reader: Mutex::new(None),
            pins: Arc::new(AtomicUsize::new(0)),
            scratch_serial: Arc::new(AtomicU64::new(1)),
        }
    }
}

struct GroupMode {
    maintenance: bool,
    writer_revocation: bool,
    metadata_headroom: Option<bool>,
    /// Openable empty extent pages for the committed geometry and current exclusion.
    empty_pages: std::cell::Cell<Option<(allocation::EmptyPageKey, u64)>>,
    excluded: Option<u32>,
}

impl GroupMode {
    fn new() -> Self {
        Self {
            maintenance: false,
            writer_revocation: false,
            metadata_headroom: None,
            empty_pages: Default::default(),
            excluded: None,
        }
    }
}

struct BankSwapHistory {
    prev_root_slot_gen: u64,
    prev_root_slot_bank_differs: bool,
    last_bank_swap_gen: u64,
}

pub struct Group {
    devices: Vec<Device>,
    committed: Root,
    root_slot: usize,
    staging: CommitStaging,
    health: HealthState,
    readers: ReaderState,
    mode: GroupMode,
    pub(crate) pages: allocation::PageMap,
    bank_history: BankSwapHistory,
    block_container: Arc<crate::block_container::BlockContainer>,
}

impl Group {
    pub fn block_container(&self) -> &Arc<crate::block_container::BlockContainer> {
        &self.block_container
    }

    pub(crate) fn set_commit_metrics(&mut self, metrics: Arc<crate::telemetry::CommitMetrics>) {
        self.staging.commit_metrics = Some(metrics);
    }
}

/// Identifies one immutable physical segment allocation on a member device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SegmentRef {
    pub device: u32,
    pub segment: u64,
    pub generation: u64,
}

impl SegmentRef {
    pub const fn from_address(address: Address) -> Self {
        Self {
            device: address.device,
            segment: address.segment,
            generation: address.generation,
        }
    }
}

/// Resume cursor for bounded closed-segment enumeration over a [`SnapshotReader`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ClosedSegmentCursor {
    pub(super) device_index: usize,
    pub(super) next_segment: u64,
}
struct ReadDevice {
    file: Arc<IoFile>,
    header: DeviceHeader,
    capacity: u64,
    tail: u64,
    cache: SegmentHeaderCache,
    bank: u8,
    free_cursor: u64,
    data: Option<Cursor>,
    metadata: Option<Cursor>,
    bank_digest: [u8; 32],
    inventory: Arc<crate::space::BankCache>,
}
struct Snapshot {
    root: Root,
    devices: Vec<ReadDevice>,
}
/// Committed immutable ranges only. Clones share at most 32 device handles and bounded headers.
pub struct SnapshotReader {
    inner: Arc<Snapshot>,
    pins: Arc<AtomicUsize>,
}
impl Clone for SnapshotReader {
    fn clone(&self) -> Self {
        self.pins.fetch_add(1, Ordering::AcqRel);
        Self {
            inner: self.inner.clone(),
            pins: self.pins.clone(),
        }
    }
}
impl Drop for SnapshotReader {
    fn drop(&mut self) {
        self.pins.fetch_sub(1, Ordering::AcqRel);
    }
}

#[derive(Debug, Clone)]
pub struct DeviceStats {
    pub path: PathBuf,
    pub probe_error: Option<String>,
    pub id: u32,
    pub uuid: [u8; 16],
    pub capacity: u64,
    pub observed_capacity: u64,
    pub committed_tail: u64,
    pub append_tail: u64,
    pub logical_sector: u32,
    pub physical_sector: u32,
    pub image: bool,
}
#[derive(Debug, Clone)]
pub struct Stats {
    pub id: [u8; 16],
    pub generation: u64,
    pub app_root: Option<Address>,
    pub devices: Vec<DeviceStats>,
    pub append_only: bool,
    pub buffered_io: bool,
    pub fenced: bool,
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SpaceStats {
    pub allocated_extent_bytes: u64,
    pub reusable_extent_bytes: u64,
    pub unallocated_extent_bytes: u64,
    pub reserved_bytes: u64,
}

fn uuid() -> Result<[u8; 16]> {
    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(Error::backend)?;
    if id == [0; 16] {
        return Err(Error::ResourceExhausted("zero random UUID".into()));
    }
    Ok(id)
}
fn align(offset: u64) -> Result<u64> {
    offset
        .checked_add(PAGE_BYTES as u64 - 1)
        .map(|n| n / PAGE_BYTES as u64 * PAGE_BYTES as u64)
        .ok_or(Error::InvalidArgument("page alignment overflow".into()))
}
fn injected() -> Error {
    std::io::Error::other("injected device I/O failure").into()
}
