use super::{
    NativeBlob,
    format::{self, Block, SharedManifest, Stage, StageKind},
    keys,
};
use model::{DatasetId, Error, OperationCursor, OperationId, PreparedReceipt, Result};
use std::{mem::size_of, ops::Deref};
use volume::{Export, Snapshot, budget::MemoryLease};

mod chunks;
mod scratch;
use chunks::ChunkRuns;

#[cfg(feature = "test-raw-store")]
mod fixture;

const CHECK_ROWS: u64 = 256;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NativeBlobStats {
    pub space: volume::device::SpaceStats,
    pub generation: u64,
    pub referenced_logical_bytes: u64,
    pub metadata_record_bytes: u64,
    /// Unique CAS content hashes observed in Manifest metadata scans.
    pub unique_chunks: u64,
    pub logical_chunk_bytes: u64,
    pub stored_chunk_bytes: u64,
    pub manifest_blocks: u64,
    pub manifest_references: u64,
    pub pending_operations: u64,
    pub prepared_operations: u64,
    pub committed_operations: u64,
    pub aborted_operations: u64,
}
#[derive(Clone, Debug)]
pub struct StageInfo {
    pub dataset_id: DatasetId,
    pub operation_id: OperationId,
    pub kind: StageKind,
    pub logical_bytes: u64,
    pub chunks: u64,
    pub receipt: Option<PreparedReceipt>,
}
pub struct StagePage {
    data: StagePageData,
    _memory: MemoryLease,
}
pub struct StagePageData {
    pub stages: Vec<StageInfo>,
    pub next_cursor: Option<OperationCursor>,
}
impl Deref for StagePage {
    type Target = StagePageData;
    fn deref(&self) -> &Self::Target {
        &self.data
    }
}

impl NativeBlob {
    /// Point-in-time metadata counts, not physical device allocation or a reclamation claim.
    pub fn stats(&self) -> Result<NativeBlobStats> {
        self.stats_with_check(|| Ok(()))
    }
    /// Manual bounded-memory analysis; the caller controls cancellation and I/O pacing.
    /// Large scans use anonymous temporary files for the exact merge.
    pub fn stats_with_check(
        &self,
        mut check: impl FnMut() -> Result<()>,
    ) -> Result<NativeBlobStats> {
        let _active = self.enter()?;
        // Block decoding retains at most one Manifest block at a time.
        let _memory = self.inner.store.reserve_memory(4096)?;
        let (mut stats, chunks) = {
            let snapshot = self.inner.store.snapshot()?;
            let mut chunks = ChunkRuns::new(&snapshot)?;
            let mut stats = scan_records(&snapshot, &mut chunks, &mut check)?;
            stats.space = snapshot.space_stats()?;
            (stats, chunks)
        };
        chunks.finish(&mut stats, &mut check)?;
        Ok(stats)
    }
    pub fn scan_stages(&self, after: Option<OperationCursor>, limit: usize) -> Result<StagePage> {
        if limit == 0 || limit > 128 {
            return Err(Error::InvalidArgument(
                "native stage scan limit must contain 1..=128 entries".into(),
            ));
        }
        let _active = self.enter()?;
        let mut memory = self
            .inner
            .store
            .reserve_memory(limit * size_of::<StageInfo>() + 1024)?;
        let prefix = keys::kind_prefix(keys::STAGE);
        let after = after.map(|(dataset, operation)| keys::stage(dataset, operation));
        let bound = after
            .as_ref()
            .map_or(prefix.as_slice(), |key| key.as_slice());
        let mut export = self.inner.store.export(Some(bound))?;
        let mut stages = Vec::with_capacity(limit);
        while stages.len() < limit {
            let Some(row) = export
                .next_row()?
                .filter(|row| row.key().starts_with(&prefix))
            else {
                break;
            };
            let (dataset_id, operation_id) = keys::decode_stage(row.key())?;
            let stage = Stage::decode(row.value())?;
            let receipt = if matches!(stage.kind, StageKind::Prepared | StageKind::Committed) {
                Some(stage.receipt(dataset_id, operation_id)?)
            } else {
                None
            };
            stages.push(StageInfo {
                dataset_id,
                operation_id,
                kind: stage.kind,
                logical_bytes: stage.logical,
                chunks: stage.chunks,
                receipt,
            });
        }
        let more = stages.len() == limit
            && export
                .next_row()?
                .is_some_and(|row| row.key().starts_with(&prefix));
        let next_cursor = if more {
            stages
                .last()
                .map(|stage| (stage.dataset_id, stage.operation_id))
        } else {
            None
        };
        memory.resize(stages.capacity() * size_of::<StageInfo>() + 1024)?;
        Ok(StagePage {
            data: StagePageData {
                stages,
                next_cursor,
            },
            _memory: memory,
        })
    }
}

fn scan_records(
    snapshot: &Snapshot,
    chunks: &mut ChunkRuns,
    check: &mut impl FnMut() -> Result<()>,
) -> Result<NativeBlobStats> {
    let mut export = Export::from_snapshot(snapshot, Some(keys::PREFIX))?;
    let mut stats = NativeBlobStats {
        generation: export.generation(),
        ..NativeBlobStats::default()
    };
    let mut rows = 0u64;
    while let Some(row) = export.next_row()? {
        let Some(rest) = row.key().strip_prefix(keys::PREFIX) else {
            break;
        };
        let Some(kind) = rest.first() else {
            return Err(Error::corruption("empty native Blob key"));
        };
        if rows.is_multiple_of(CHECK_ROWS) {
            check()?;
        }
        rows += 1;
        stats.metadata_record_bytes = stats
            .metadata_record_bytes
            .checked_add((row.key().len() + row.value().len()) as u64)
            .ok_or_else(|| Error::corruption("metadata size overflow"))?;
        match *kind {
            keys::STAGE => {
                keys::decode_stage(row.key())?;
                match Stage::decode(row.value())?.kind {
                    StageKind::Pending => stats.pending_operations += 1,
                    StageKind::Prepared => stats.prepared_operations += 1,
                    StageKind::Committed => stats.committed_operations += 1,
                    StageKind::Aborted => stats.aborted_operations += 1,
                }
            }
            keys::MANIFEST => {
                stats.manifest_blocks += 1;
                let block = Block::decode(row.value())?;
                stats.manifest_references += block.ptrs.len() as u64;
                chunks.extend(&block.ptrs)?;
                for ptr in &block.ptrs {
                    stats.referenced_logical_bytes = stats
                        .referenced_logical_bytes
                        .checked_add(u64::from(ptr.raw_len))
                        .ok_or_else(|| Error::corruption("reference size overflow"))?;
                }
            }
            keys::SHARED_MANIFEST => {
                keys::decode_shared_manifest_key(row.key())?;
                SharedManifest::decode(row.value())?;
            }
            b'o' => {
                if row.value().len() != 16 {
                    return Err(Error::corruption("invalid native operation counter"));
                }
            }
            b'v' => {
                if row.key() != keys::schema() || row.value() != format::SCHEMA {
                    return Err(Error::corruption("native Blob schema changed"));
                }
            }
            _ => return Err(Error::corruption("unknown native Blob record kind")),
        }
    }
    Ok(stats)
}
