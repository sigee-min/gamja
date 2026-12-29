//! Zero-copy unified projection exports (`/proj/<projection_id>`) over `ProjectionPort` + `FilesPort`.

mod fs;
pub(crate) mod state;

pub(crate) use fs::UnifiedExports;
pub use state::ProjectionMountContext;

const PROJ_ROOT_SHARD: u32 = 0x00F0_0000;
const PROJ_FIRST_SHARD: u32 = PROJ_ROOT_SHARD + 1;
const PROJ_MAX_SHARD: u32 = 0x00FF_FFFF;
const PROJ_ROOT_NAME: &str = "proj";
const PROJ_ROOT_COOKIE: u64 = u64::MAX - 1;
