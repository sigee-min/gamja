//! Deterministic hot-path smoke scenario registry for `gamja-ci-metrics`.

mod codec_and_volume;
mod sqs_and_rdb;
mod table_and_s3;

pub use sqs_and_rdb::open_sqs_fixture;

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

pub struct ScenarioDef {
    pub name: &'static str,
    pub run: fn(&contracts::branch::BranchFrameFormatSource) -> Result<u64>,
}

const ALL_SCENARIOS: &[ScenarioDef] = &[
    ScenarioDef {
        name: "codec",
        run: codec_and_volume::run_codec,
    },
    ScenarioDef {
        name: "volume",
        run: codec_and_volume::run_volume,
    },
    ScenarioDef {
        name: "table",
        run: table_and_s3::run_table,
    },
    ScenarioDef {
        name: "s3",
        run: table_and_s3::run_s3,
    },
    ScenarioDef {
        name: "sqs",
        run: sqs_and_rdb::run_sqs,
    },
    ScenarioDef {
        name: "rdb",
        run: sqs_and_rdb::run_rdb,
    },
];

use std::sync::Arc;
use volume::{Limits, Store, device::Group};

pub fn select_scenarios(filter: Option<&[String]>) -> Result<Vec<&'static ScenarioDef>> {
    let Some(names) = filter else {
        return Ok(ALL_SCENARIOS.iter().collect());
    };
    let mut selected = Vec::with_capacity(names.len());
    for wanted in names {
        let Some(found) = ALL_SCENARIOS.iter().find(|s| s.name == wanted) else {
            let valid: Vec<&str> = ALL_SCENARIOS.iter().map(|s| s.name).collect();
            return Err(format!(
                "unknown scenario '{wanted}'; expected one of: {}",
                valid.join(", ")
            )
            .into());
        };
        if !selected.iter().any(|s: &&ScenarioDef| s.name == found.name) {
            selected.push(found);
        }
    }
    Ok(selected)
}

/// Deterministic xorshift64* PRNG for fixed-seed payload generation.
pub(crate) struct DeterministicRng(u64);

impl DeterministicRng {
    pub(crate) const fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        })
    }

    pub(crate) fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    pub(crate) fn fill_bytes(&mut self, len: usize) -> Vec<u8> {
        let mut buf = vec![0u8; len];
        for chunk in buf.chunks_mut(8) {
            let bytes = self.next_u64().to_le_bytes();
            let n = chunk.len();
            chunk.copy_from_slice(&bytes[..n]);
        }
        buf
    }
}

/// Single-threaded deterministic Tokio runtime (eliminates worker-thread scheduling noise).
pub fn build_current_thread_rt() -> Result<tokio::runtime::Runtime> {
    Ok(tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .enable_all()
        .build()?)
}

/// The process-wide branch pin registry allocates a B-tree root on first
/// use of each shard. Random pool IDs made RDB and SQS sometimes reuse an
/// earlier scenario's root. Keep IDs distinct and stable across filter orders.
#[derive(Clone, Copy)]
pub enum StoreFixture {
    Volume = 1,
    Table = 2,
    Sqs = 3,
    Rdb = 4,
}

impl StoreFixture {
    /// Open one isolated image per scenario in a fresh temporary directory.
    pub fn open(self, dir: &std::path::Path) -> Result<Arc<Store>> {
        let pool_id = (self as u128).to_be_bytes();
        let group = Group::create_bench_image(&dir.join("metrics.img"), 16 << 20, pool_id)?;
        let mut limits = Limits::for_memory_budget(8 << 20)?;
        limits.max_read_views = limits.max_read_views.max(32);
        Ok(Arc::new(Store::new(group, limits)?))
    }
}
