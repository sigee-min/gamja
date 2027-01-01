//! Clean-slate universal KV-separated content-addressed `SlabFabric` engine:
//!
//! - Stage A (`slicer`): Single-pass `FastCDC` (`16/64/256 KiB`) + `[u64; 3]` `Sketch`
//!   and aligned `4 KiB / 64 KiB` frame slicing.
//! - Stage B (`cas`): Epoch-pinned pre-compression `BLAKE3-256` CAS dedup index (`Live -> Draining`).
//! - Stage C (`codec`): `ZERO_EXTENT` gate, `< 50 ns` entropy gate, sharded [`CodecPool`],
//!   and `Depth-1` Super-Feature `Zstd` dictionary delta compression.
//! - Stage D (`packer`, `topology`, `writer`): Byte-exact log-structured `64 KiB` stripe
//!   packer and adaptive `1x / RS / LRC` `q = k + f` writer with Primary `Shard-0` affinity.
//! - Read Path (`cache`, `reader`): Bounded `S3-FIFO` (`volume::Store` budget) + `1-hop` direct
//!   systematic read + hedged `crates/erasure` reconstruction.
#![forbid(unsafe_code)]

mod batch;
pub mod block_transport;
pub mod cache;
pub mod cas;
mod cas_pins;
mod cas_restore;
pub mod codec;
mod compaction;
mod degrade;
mod delta;
mod dir;
pub mod format;
mod forward;
mod healer_ops;
mod member;
pub mod packer;
pub mod profile_write;
pub mod reader;
mod reader_repair;
mod sizing;
pub mod slicer;
pub mod store;
mod store_port;
mod stripe_commit;
pub mod topology;
pub mod transport;
mod wal;
mod wal_codec;
mod wal_replay;
pub mod writer;

pub use block_transport::{BlockDiskEntry, BlockTransport, DiskFencedHook};
pub use cache::{CacheStats, ReadCache};
pub use cas::{CasIndex, CasState};
pub use codec::{
    CodecPool, DeltaBase, DeltaDict, DeltaIndex, decode_chunk_bytes, encode_chunk,
    global_codec_pool, is_all_zero, should_try_compress,
};
pub use format::{
    ErasureProfile, SLAB_SHARD_ALIGN_BYTES, SLAB_STRIPE_ALIGN_BYTES, SegmentHeader, SlabBinding,
    SlabDescribePayload, SlabShardStripeFrame, SlabShardStripeLocation, StripeHeader,
};
pub use healer_ops::{ProbedStripe, ReconstructedStripe, ShardProbeState};
pub use member::MemberProof;
pub use packer::{PackedStripe, StagedChunk, StripePacker};
pub use profile_write::{
    ProfileWriteReceipt, ProfileWriteScope, active_profile_write_scope, with_profile_write_scope,
};
pub use reader::{ReadOpts, ReadStats, Reader};
pub use slicer::{ALIGNED_FRAME_4K, ALIGNED_FRAME_16K, ALIGNED_FRAME_64K, slice_aligned_frames};
pub use store::{SlabConfig, SlabFabric, SlabStats};
pub use topology::{
    PlacementPlan, parse_manual_erasure_profile, plan_placement,
    plan_placement_for_storage_profile, plan_placement_with_policy, select_profile,
};
pub use transport::{Answer, LocalSlabShard, ShardAppendItem, ShardTransport, Survey};
pub use writer::{StripeDir, StripeRecord, write_packed_stripe};
