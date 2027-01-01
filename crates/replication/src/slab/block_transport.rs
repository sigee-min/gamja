//! Zero-sidecar [`ShardTransport`] backed by Region 4 [`BlockSlabRegion`] across local raw-block disks.
#![forbid(unsafe_code)]

use super::{
    format::{SegmentHeader, SlabDescribePayload, SlabShardStripeFrame, SlabShardStripeLocation},
    store::{SlabConfig, SlabFabric},
    transport::{Answer, LocalSlabShard, ShardTransport, Survey},
};
use arc_swap::ArcSwap;
use contracts::{
    replication::ReplicaId,
    slab::{MAX_SEGMENT_HEADER_BYTES, SLAB_LIST_PAGE, SlabAppendItem, SlabRef, SlabShardIo},
};
use model::{Error, ErrorKind, Result};
use parking_lot::Mutex;
use placement::{MediaClass, TierRole, replication::ReplicaTarget};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use volume::{
    Store,
    block_container::{
        BlockContainer, BlockContainerFormat, BlockSlabAppendItem, BlockSlabRegion,
        MIN_CONTAINER_CAPACITY, RingLane, RingWal,
    },
};

/// Callback invoked once when a registered local disk transitions into the fenced state.
pub type DiskFencedHook = Arc<dyn Fn(ReplicaId, &str) + Send + Sync>;

/// Per-disk handle managed by [`BlockTransport`].
pub struct BlockDiskEntry {
    pub replica: ReplicaId,
    pub slab_region: Arc<BlockSlabRegion>,
    pub disk_id: String,
    fenced: AtomicBool,
    fence_reason: Mutex<Option<String>>,
    inject_eio: AtomicBool,
}

impl BlockDiskEntry {
    pub fn is_fenced(&self) -> bool {
        self.fenced.load(Ordering::Acquire)
    }

    pub fn fence_reason(&self) -> Option<String> {
        self.fence_reason.lock().clone()
    }
}

/// Multi-disk local [`ShardTransport`] storing shard segments directly in Region 4 `BlockSlabRegion`s.
#[derive(Default)]
pub struct BlockTransport {
    allocations: arc_swap::ArcSwapOption<super::CasIndex>,
    disks: ArcSwap<HashMap<ReplicaId, Arc<BlockDiskEntry>>>,
    on_disk_fenced: Option<DiskFencedHook>,
}

impl BlockTransport {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_on_disk_fenced(on_disk_fenced: DiskFencedHook) -> Self {
        Self {
            allocations: Default::default(),
            disks: ArcSwap::from_pointee(HashMap::new()),
            on_disk_fenced: Some(on_disk_fenced),
        }
    }

    pub fn register_disk(
        &self,
        replica: ReplicaId,
        slab_region: Arc<BlockSlabRegion>,
        disk_id: impl Into<String>,
    ) {
        let entry = Arc::new(BlockDiskEntry {
            replica,
            slab_region,
            disk_id: disk_id.into(),
            fenced: AtomicBool::new(false),
            fence_reason: Mutex::new(None),
            inject_eio: AtomicBool::new(false),
        });
        let current = self.disks.load();
        let mut next = (**current).clone();
        next.insert(replica, entry);
        self.disks.store(Arc::new(next));
    }

    /// Register an already-opened [`BlockContainer`]'s Region 4 [`BlockSlabRegion`] under `replica`.
    pub fn register_container(&self, replica: ReplicaId, container: &BlockContainer) {
        self.register_disk(
            replica,
            Arc::clone(container.slab_region()),
            container.disk_id(),
        );
    }

    /// Open an existing self-contained [`BlockContainer`] image at `path` or format a new one
    /// with at least [`MIN_CONTAINER_CAPACITY`] bytes, register its Region 4 slab store under
    /// `replica`, and return its Region 2 [`RingLane::MetaWal`] handle.
    pub fn open_or_format_disk(
        &self,
        replica: ReplicaId,
        path: impl AsRef<Path>,
        capacity_bytes: u64,
        disk_id: impl Into<String>,
    ) -> Result<Arc<RingWal>> {
        let path = path.as_ref();
        let disk_id = disk_id.into();
        let container = open_or_format_container(path, capacity_bytes, replica, &disk_id)?;
        self.register_container(replica, &container);
        Ok(Arc::clone(container.ring_wal(RingLane::MetaWal)))
    }

    pub fn owns_replica(&self, replica: ReplicaId) -> bool {
        self.disks.load().contains_key(&replica)
    }

    pub fn fence_disk(&self, replica: ReplicaId, reason: &str) -> bool {
        let disks = self.disks.load();
        let Some(entry) = disks.get(&replica) else {
            return false;
        };
        if entry.fenced.swap(true, Ordering::AcqRel) {
            return false;
        }
        *entry.fence_reason.lock() = Some(reason.to_owned());
        if let Some(cb) = &self.on_disk_fenced {
            cb(replica, reason);
        }
        true
    }

    pub fn is_disk_fenced(&self, replica: ReplicaId) -> bool {
        self.disks
            .load()
            .get(&replica)
            .is_some_and(|e| e.is_fenced())
    }

    pub fn disk_fence_reason(&self, replica: ReplicaId) -> Option<String> {
        self.disks
            .load()
            .get(&replica)
            .and_then(|e| e.fence_reason())
    }

    /// Deterministic test hook: subsequent I/O to `replica` fails with `EIO` and fences only `replica`.
    pub fn inject_disk_eio(&self, replica: ReplicaId) {
        if let Some(entry) = self.disks.load().get(&replica) {
            entry.inject_eio.store(true, Ordering::Release);
        }
    }

    pub fn list_local_shards(&self) -> Result<Vec<LocalSlabShard>> {
        let disks = self.disks.load();
        let mut out = Vec::new();
        for (&replica, entry) in disks.iter() {
            if entry.is_fenced() {
                continue;
            }
            for (slab_id, shard_index, meta) in entry.slab_region.list_shards() {
                out.push(LocalSlabShard {
                    replica,
                    slab_id,
                    shard_index,
                    path: PathBuf::from(format!(
                        "block://{}/{slab_id}-{shard_index:02x}",
                        entry.disk_id
                    )),
                    size_bytes: meta.written_bytes,
                });
            }
        }
        out.sort_unstable_by_key(|s| (s.replica, s.slab_id, s.shard_index));
        Ok(out)
    }

    fn healthy_entry(&self, replica: ReplicaId) -> Result<Arc<BlockDiskEntry>> {
        let entry = self
            .disks
            .load()
            .get(&replica)
            .cloned()
            .ok_or(Error::NotFound)?;
        if entry.is_fenced() {
            return Err(Error::Conflict(
                format!("local disk {} is fenced", entry.disk_id).into(),
            ));
        }
        if entry.inject_eio.load(Ordering::Acquire) {
            let msg = format!("injected EIO on local disk {}", entry.disk_id);
            self.fence_disk(replica, &msg);
            return Err(Error::Io(std::io::Error::from_raw_os_error(5)));
        }
        Ok(entry)
    }

    /// Hold the projected order through the last write so retirement cannot
    /// delete a fragment between admission and the disk operation.
    fn while_open<T>(
        &self,
        copy: bool,
        slabs: impl IntoIterator<Item = SlabRef>,
        write: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        let state = self.allocations.load();
        let projected = state.as_ref().map(|cas| cas.forwards.read());
        if projected.as_ref().is_some_and(|order| {
            slabs.into_iter().any(|slab| match copy {
                true => order.retired(slab),
                false => order.sealed(slab),
            })
        }) {
            return Err(Error::conflict("the slab takes no new stripe"));
        }
        write()
    }

    fn run_disk_op<T>(&self, entry: &BlockDiskEntry, op: impl FnOnce() -> Result<T>) -> Result<T> {
        match op() {
            Ok(val) => Ok(val),
            Err(err) => {
                self.maybe_fence(entry.replica, &err);
                Err(err)
            }
        }
    }

    fn maybe_fence(&self, replica: ReplicaId, err: &Error) {
        if matches!(err.kind(), ErrorKind::Io | ErrorKind::Corruption) {
            self.fence_disk(replica, &err.to_string());
        }
    }
}

impl BlockTransport {
    fn write_one(&self, copy: bool, item: SlabAppendItem<'_>) -> Result<u64> {
        self.while_open(copy, [item.slab_id], || {
            let entry = self.healthy_entry(item.replica)?;
            self.run_disk_op(&entry, || {
                entry.slab_region.append_stripe(
                    item.slab_id,
                    item.shard_index,
                    item.segment_header,
                    item.stripe_header,
                    item.data,
                )
            })
        })
    }
}

impl SlabShardIo for BlockTransport {
    fn append_stripe(
        &self,
        replica: ReplicaId,
        slab_id: SlabRef,
        shard_index: u8,
        segment_header: &[u8],
        stripe_header: &[u8],
        data: &[u8],
    ) -> Result<u64> {
        let item = SlabAppendItem {
            replica,
            slab_id,
            shard_index,
            segment_header,
            stripe_header,
            data,
        };
        self.write_one(false, item)
    }

    fn copy_stripe(
        &self,
        replica: ReplicaId,
        slab_id: SlabRef,
        shard_index: u8,
        segment_header: &[u8],
        stripe_header: &[u8],
        data: &[u8],
    ) -> Result<u64> {
        let item = SlabAppendItem {
            replica,
            slab_id,
            shard_index,
            segment_header,
            stripe_header,
            data,
        };
        self.write_one(true, item)
    }

    fn append_batch(&self, items: &[SlabAppendItem<'_>]) -> Result<Vec<u64>> {
        self.while_open(false, items.iter().map(|item| item.slab_id), || {
            let mut grouped: BTreeMap<ReplicaId, Vec<(usize, &SlabAppendItem<'_>)>> =
                BTreeMap::new();
            for (idx, item) in items.iter().enumerate() {
                grouped.entry(item.replica).or_default().push((idx, item));
            }
            let mut offsets = vec![0u64; items.len()];
            for (replica, group) in grouped {
                let entry = self.healthy_entry(replica)?;
                let batch_items: Vec<BlockSlabAppendItem<'_>> = group
                    .iter()
                    .map(|(_, item)| BlockSlabAppendItem {
                        slab_id: item.slab_id,
                        shard_index: item.shard_index,
                        segment_header: item.segment_header,
                        stripe_header: item.stripe_header,
                        data: item.data,
                    })
                    .collect();
                let group_offsets =
                    self.run_disk_op(&entry, || entry.slab_region.append_batch(&batch_items))?;
                for ((orig_idx, _), off) in group.into_iter().zip(group_offsets) {
                    offsets[orig_idx] = off;
                }
            }
            Ok(offsets)
        })
    }

    fn read_range(
        &self,
        replica: ReplicaId,
        slab_id: SlabRef,
        shard_index: u8,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>> {
        let entry = self.healthy_entry(replica)?;
        self.run_disk_op(&entry, || {
            entry
                .slab_region
                .read_range(slab_id, shard_index, offset, len)
        })
    }

    fn repair_range(
        &self,
        replica: ReplicaId,
        slab_id: SlabRef,
        shard_index: u8,
        offset: u64,
        data: &[u8],
    ) -> Result<()> {
        self.while_open(true, [slab_id], || {
            let entry = self.healthy_entry(replica)?;
            self.run_disk_op(&entry, || {
                entry
                    .slab_region
                    .repair_range(slab_id, shard_index, offset, data)
            })
        })
    }
}

impl ShardTransport for BlockTransport {
    fn bind_allocations(&self, cas: Arc<super::CasIndex>) {
        self.allocations.store(Some(cas));
    }

    fn delete_shard(&self, replica: ReplicaId, slab_id: SlabRef, shard_index: u8) -> Result<u64> {
        let entry = self.healthy_entry(replica)?;
        self.run_disk_op(&entry, || {
            entry.slab_region.delete_shard(slab_id, shard_index)
        })
    }

    fn is_local_disk(&self, replica: ReplicaId) -> bool {
        self.owns_replica(replica)
    }

    fn survey_slab(&self, replica: ReplicaId, slab_id: SlabRef) -> Result<Answer> {
        // Read before the stripes: projecting a seal waits for every write that
        // was admitted without it, and later ones are refused.
        let state = self.allocations.load();
        let sealed = state
            .as_ref()
            .is_some_and(|cas| cas.forwards.read().sealed(slab_id));
        let found = self.describe_slab(replica, slab_id)?;
        Ok(Answer::Held(Survey { sealed, found }))
    }

    fn describe_slab(
        &self,
        replica: ReplicaId,
        slab_id: SlabRef,
    ) -> Result<Option<SlabDescribePayload>> {
        let entry = self.healthy_entry(replica)?;
        let mut shards: Vec<(u8, u64)> = entry
            .slab_region
            .list_shards()
            .into_iter()
            .filter_map(|(sid, idx, meta)| (sid == slab_id).then_some((idx, meta.written_bytes)))
            .collect();
        if shards.is_empty() {
            return Ok(None);
        }
        shards.sort_unstable_by_key(|(idx, _)| *idx);
        let mut opening = None;
        let mut stripes = Vec::new();
        for (shard_idx, written_bytes) in shards {
            let at = (slab_id, shard_idx, written_bytes);
            let Some(seg_buf) =
                self.read_len_prefixed_slot(&entry, at, 0, MAX_SEGMENT_HEADER_BYTES)?
            else {
                continue;
            };
            let Ok(seg_hdr) = SegmentHeader::decode(&seg_buf) else {
                continue;
            };
            if seg_hdr.slab_id != slab_id || seg_hdr.shard_index != shard_idx {
                continue;
            }
            if opening.is_none() {
                opening = Some((seg_hdr.location, seg_hdr.binding));
            }
            let mut pos = 4 + (seg_buf.len() as u64);
            while let Some(frame_buf) = self.read_len_prefixed_slot(&entry, at, pos, 4096)? {
                let Ok(frame) = SlabShardStripeFrame::decode(&frame_buf) else {
                    break;
                };
                let data_offset = pos + 4 + (frame_buf.len() as u64);
                let next_pos = data_offset.saturating_add(u64::from(frame.header.shard_bytes));
                if next_pos > written_bytes {
                    break;
                }
                stripes.push(SlabShardStripeLocation {
                    shard_index: shard_idx,
                    disk_offset: data_offset,
                    frame,
                });
                pos = next_pos;
            }
        }
        let Some((location, binding)) = opening else {
            return Ok(None);
        };
        Ok(Some(SlabDescribePayload {
            location,
            binding,
            stripes,
        }))
    }

    fn list_slabs(&self, replica: ReplicaId, after: SlabRef) -> Result<Vec<SlabRef>> {
        let shards = self.healthy_entry(replica)?.slab_region.list_shards();
        let above: BTreeSet<SlabRef> = shards
            .into_iter()
            .map(|(slab, _, _)| slab)
            .filter(|&slab| slab > after)
            .collect();
        Ok(above.into_iter().take(SLAB_LIST_PAGE).collect())
    }

    fn is_healthy(&self, replica: ReplicaId) -> bool {
        self.disks
            .load()
            .get(&replica)
            .is_some_and(|e| !e.is_fenced())
    }

    fn list_local_shards(&self) -> Result<Vec<LocalSlabShard>> {
        Self::list_local_shards(self)
    }
}

impl BlockTransport {
    fn read_len_prefixed_slot(
        &self,
        entry: &BlockDiskEntry,
        (slab_id, shard_idx, written_bytes): (SlabRef, u8, u64),
        pos: u64,
        max: usize,
    ) -> Result<Option<Vec<u8>>> {
        if pos + 4 > written_bytes {
            return Ok(None);
        }
        let len_buf = match self.run_disk_op(entry, || {
            entry
                .slab_region
                .read_slot_bytes(slab_id, shard_idx, pos, 4)
        }) {
            Ok(b) => b,
            Err(Error::NotFound) => return Ok(None),
            Err(err) => return Err(err),
        };
        let len = u32::from_be_bytes([len_buf[0], len_buf[1], len_buf[2], len_buf[3]]) as usize;
        if len == 0 || len > max || pos + 4 + (len as u64) > written_bytes {
            return Ok(None);
        }
        match self.run_disk_op(entry, || {
            entry
                .slab_region
                .read_slot_bytes(slab_id, shard_idx, pos + 4, len)
        }) {
            Ok(b) => Ok(Some(b)),
            Err(Error::NotFound) => Ok(None),
            Err(err) => Err(err),
        }
    }
}

fn open_or_format_container(
    path: &Path,
    capacity_bytes: u64,
    replica: ReplicaId,
    disk_id: &str,
) -> Result<BlockContainer> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        model::fs::private_dir(parent)?;
    }
    if path.exists() && std::fs::metadata(path).is_ok_and(|m| m.len() > 0) {
        BlockContainer::open(path)
    } else {
        BlockContainer::format_file(
            path,
            capacity_bytes.max(MIN_CONTAINER_CAPACITY),
            BlockContainerFormat {
                pool_id: replica.0,
                replica_id: replica.0,
                disk_id: disk_id.to_owned(),
                slab_slot_bytes: None,
            },
        )
    }
}

impl SlabFabric {
    /// Open a single-node embedded [`SlabFabric`] directly bound to an existing [`BlockContainer`]'s
    /// Region 4 [`BlockSlabRegion`] and Region 2 [`RingLane::MetaWal`].
    pub fn open_embedded_container(
        container: &BlockContainer,
        volume_store: Option<Arc<Store>>,
    ) -> Result<Self> {
        let sb = container.superblock();
        let replica = if sb.replica_id == [0u8; 16] {
            ReplicaId([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
        } else {
            ReplicaId(sb.replica_id)
        };
        let transport = Arc::new(BlockTransport::new());
        transport.register_container(replica, container);
        let target = ReplicaTarget {
            replica,
            pool: model::hex::encode(&sb.pool_id),
            node: "local-node".into(),
            zone: None,
            rack: None,
            backing_devices: vec![container.disk_id().to_owned()],
            capacity_bytes: sb.capacity.max(1),
            unavailable_bytes: 0,
            weight: 1,
            media_class: MediaClass::Nvme,
            tier_role: TierRole::Hot,
            labels: Default::default(),
            primary_affinity: 1,
            draining: false,
            unhealthy: false,
            disk_id: Some(container.disk_id().to_owned()),
            disk_class: None,
            inventory_generation: 0,
        };
        let mut cfg = SlabConfig::new(vec![target]);
        cfg.primary_hint = Some(replica);
        cfg.fault_tolerance = 0;
        cfg.meta_ring = Some((
            Arc::clone(container.ring_wal(RingLane::MetaWal)),
            container.store_id(),
        ));
        cfg.volume_store = volume_store;
        Self::new(cfg, transport)
    }

    /// Open or format a standalone self-contained [`BlockContainer`] image file at `path`
    /// (with zero external `.slab` or WAL files) and bind a [`SlabFabric`] to it.
    pub fn open_embedded_image(
        path: impl AsRef<Path>,
        capacity_bytes: u64,
        volume_store: Option<Arc<Store>>,
    ) -> Result<Self> {
        let replica = ReplicaId([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let container = open_or_format_container(path.as_ref(), capacity_bytes, replica, "slab-0")?;
        Self::open_embedded_container(&container, volume_store)
    }
}
