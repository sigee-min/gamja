//! Shared in-process handles implement the same service ports as remote adapters.
use crate::*;
use model::*;
use std::{
    io::{Read, Write},
    sync::Arc,
};

impl<T: MetadataPort + ?Sized> MetadataPort for Arc<T> {
    fn begin_upload(&self, r: &UploadRequest) -> Result<()> {
        (**self).begin_upload(r)
    }
    fn commit_upload(&self, r: &UploadRequest, p: &PreparedReceipt) -> Result<ObjectCommit> {
        (**self).commit_upload(r, p)
    }
    fn abort_upload(&self, d: DatasetId, o: OperationId) -> Result<OperationDecision> {
        (**self).abort_upload(d, o)
    }
    fn decision(&self, d: DatasetId, o: OperationId) -> Result<OperationDecision> {
        (**self).decision(d, o)
    }
    fn head(&self, d: DatasetId, k: &str) -> Result<CommittedObject> {
        (**self).head(d, k)
    }
}
impl<T: NamespacePort + ?Sized> NamespacePort for Arc<T> {
    fn describe_object(&self, d: DatasetId, k: &str) -> Result<(CommittedObject, Vec<u8>)> {
        (**self).describe_object(d, k)
    }
    fn publication_metadata(&self) -> &dyn NamespacePublication {
        (**self).publication_metadata()
    }

    fn commit_object(
        &self,
        r: &UploadRequest,
        p: &PreparedReceipt,
        c: ObjectCondition,
        m: &[u8],
    ) -> Result<ObjectCommit> {
        (**self).commit_object(r, p, c, m)
    }
    fn object_metadata(&self, d: DatasetId, o: OperationId) -> Result<Vec<u8>> {
        (**self).object_metadata(d, o)
    }
    fn allocate_operation(&self, d: DatasetId) -> Result<OperationId> {
        (**self).allocate_operation(d)
    }
    fn delete_object(&self, d: DatasetId, k: &str, g: ObjectCondition) -> Result<()> {
        (**self).delete_object(d, k, g)
    }
    fn list_objects(&self, d: DatasetId, p: &str, a: Option<&str>, n: usize) -> Result<ObjectPage> {
        (**self).list_objects(d, p, a, n)
    }
    fn rename_object(&self, d: DatasetId, s: &str, t: &str) -> Result<()> {
        (**self).rename_object(d, s, t)
    }
}
impl<T: crate::storage::ImmutableReferences + ?Sized> crate::storage::ImmutableReferences
    for Arc<T>
{
    fn publish(
        &self,
        tx: &dyn crate::storage::Transaction,
        receipt: &PreparedReceipt,
    ) -> Result<()> {
        (**self).publish(tx, receipt)
    }
    fn cancel(
        &self,
        tx: &dyn crate::storage::Transaction,
        d: DatasetId,
        o: OperationId,
    ) -> Result<()> {
        (**self).cancel(tx, d, o)
    }
}
impl<T: BlobPort + ?Sized> BlobPort for Arc<T> {
    fn verified_frames(&self) -> Option<&dyn crate::frames::VerifiedBlobSource> {
        (**self).verified_frames()
    }
    fn supports_coalesced_reads(&self) -> bool {
        (**self).supports_coalesced_reads()
    }
    fn prepare_with_size(
        &self,
        d: DatasetId,
        o: OperationId,
        r: &mut dyn Read,
    ) -> Result<crate::PreparedBlob> {
        (**self).prepare_with_size(d, o, r)
    }
    fn read_range(&self, r: &PreparedReceipt, o: u64, n: u64, w: &mut dyn Write) -> Result<()> {
        (**self).read_range(r, o, n, w)
    }
    fn apply_decision(&self, d: &OperationDecision) -> Result<()> {
        (**self).apply_decision(d)
    }
    fn reclaim_receipt(&self, receipt: &PreparedReceipt) -> Result<()> {
        (**self).reclaim_receipt(receipt)
    }
}
