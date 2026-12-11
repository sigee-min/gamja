#![forbid(unsafe_code)]
//! Per-service [`BranchMergeApplier`] implementations for Table and S3 write paths.

use contracts::{
    ObjectService,
    branch::{
        ApplyReport, BranchMergeApplier, MemberService, MergeCtx, TableMergePort, TypedChange,
        TypedChangePayload,
    },
};
use model::{DatasetId, Error, ObjectCondition, ObjectInfo, PreparedReceipt, Result};
use objects::SyncBlobPort;
use std::{
    io::{self, Read},
    sync::Arc,
};

const STREAM_CHUNK_BYTES: usize = 64 * 1024;

/// Applies merged table rows through the owning [`TableMergePort`], ensuring
/// GSI, LSI, CDC, and vector index maintenance execute identically to client writes.
pub struct TableMergeApplier {
    table: Arc<dyn TableMergePort>,
}

impl TableMergeApplier {
    pub fn new(table: Arc<dyn TableMergePort>) -> Self {
        Self { table }
    }
}

impl BranchMergeApplier for TableMergeApplier {
    fn service(&self) -> MemberService {
        MemberService::Table
    }

    fn apply(&self, batch: &[TypedChange], ctx: &MergeCtx) -> Result<ApplyReport> {
        let [change] = batch else {
            return Err(Error::InvalidArgument(
                "table merge requires one ordered mutation".into(),
            ));
        };
        let TypedChangePayload::TableItem {
            table_id,
            key,
            item,
        } = &change.payload
        else {
            return Err(Error::InvalidArgument(
                "TableMergeApplier received non-table payload".into(),
            ));
        };
        self.table.apply_merge_item(
            *table_id,
            key,
            item.as_ref(),
            change.entry.base_etag.as_deref(),
            ctx,
        )
    }
}

/// Resolves the shard-local [`SyncBlobPort`] for a [`DatasetId`].
pub type BlobPortResolver = Arc<dyn Fn(DatasetId) -> Result<Arc<dyn SyncBlobPort>> + Send + Sync>;

/// Applies merged bucket objects through [`ObjectService`] (`put_object` / `delete_object`),
/// creating new object versions on `main`. Object publication owns event production.
pub struct S3MergeApplier {
    objects: Arc<dyn ObjectService>,
    blob_resolver: BlobPortResolver,
}

impl S3MergeApplier {
    pub fn new(objects: Arc<dyn ObjectService>, blob_resolver: BlobPortResolver) -> Self {
        Self {
            objects,
            blob_resolver,
        }
    }

    pub fn with_single_blob(objects: Arc<dyn ObjectService>, blob: Arc<dyn SyncBlobPort>) -> Self {
        Self::new(objects, Arc::new(move |_| Ok(Arc::clone(&blob))))
    }
}

impl BranchMergeApplier for S3MergeApplier {
    fn service(&self) -> MemberService {
        MemberService::S3
    }

    fn apply(&self, batch: &[TypedChange], _ctx: &MergeCtx) -> Result<ApplyReport> {
        let mut applied = 0u64;
        for change in batch {
            let TypedChangePayload::S3Object {
                dataset_id,
                bucket: _,
                key,
                receipt,
                application_metadata,
            } = &change.payload
            else {
                return Err(Error::InvalidArgument(
                    "S3MergeApplier received non-S3 TypedChangePayload".into(),
                ));
            };
            match receipt {
                Some(rcpt) => {
                    let blob = (self.blob_resolver)(*dataset_id)?;
                    let mut reader = ReceiptChunkReader::new(blob, rcpt.clone());
                    self.objects.put_object(
                        *dataset_id,
                        key,
                        &mut reader,
                        ObjectCondition::Any,
                        application_metadata,
                    )?;
                }
                None => {
                    match self
                        .objects
                        .delete_object(*dataset_id, key, ObjectCondition::Any)
                    {
                        Ok(()) | Err(Error::NotFound) => {}
                        Err(err) => return Err(err),
                    }
                }
            }
            applied = applied.saturating_add(1);
        }
        Ok(ApplyReport {
            applied,
            skipped: 0,
        })
    }
}

/// Compute the canonical ETag string for an [`ObjectInfo`].
pub(crate) fn object_info_etag(info: &ObjectInfo) -> String {
    info.content_hash
        .map(|h| model::hex::encode(&h.0))
        .unwrap_or_else(|| model::hex::encode(&info.version.0))
}

/// Compute the canonical version identifier string for an [`ObjectInfo`].
pub(crate) fn object_info_version_id(info: &ObjectInfo) -> String {
    model::hex::encode(&info.version.0)
}

/// Bounded-memory streaming [`Read`] adapter reading 64 KiB chunks from a [`PreparedReceipt`].
struct ReceiptChunkReader {
    blob: Arc<dyn SyncBlobPort>,
    receipt: PreparedReceipt,
    offset: u64,
    buf: Vec<u8>,
    pos: usize,
}

impl ReceiptChunkReader {
    fn new(blob: Arc<dyn SyncBlobPort>, receipt: PreparedReceipt) -> Self {
        Self {
            blob,
            receipt,
            offset: 0,
            buf: Vec::new(),
            pos: 0,
        }
    }
}

impl Read for ReceiptChunkReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        if self.pos >= self.buf.len() {
            let remaining = self.receipt.logical_bytes.saturating_sub(self.offset);
            if remaining == 0 {
                return Ok(0);
            }
            let to_read = remaining.min(STREAM_CHUNK_BYTES as u64);
            self.buf.clear();
            self.pos = 0;
            self.blob
                .read_range(&self.receipt, self.offset, to_read, &mut self.buf)
                .map_err(|e| io::Error::other(e.to_string()))?;
            self.offset = self.offset.saturating_add(self.buf.len() as u64);
            if self.buf.is_empty() {
                return Ok(0);
            }
        }
        let avail = &self.buf[self.pos..];
        let n = avail.len().min(out.len());
        out[..n].copy_from_slice(&avail[..n]);
        self.pos += n;
        Ok(n)
    }
}
