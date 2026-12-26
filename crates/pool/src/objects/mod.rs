//! Bounded embedded publication for ordinary small objects.
mod clone;
pub(crate) mod journal;
use crate::{
    Objects,
    blob::{EncodedBlob, NativeBlob},
};
use contracts::{ObjectPublication, ObjectService, OperationAllocator};
use filesystem::metadata::{MetadataStore, NativeCommit};
use model::*;
use std::{
    io::{Cursor, Read, Write},
    sync::Arc,
};
const RETRIES: usize = 8;
pub(crate) struct SmallObjects {
    inner: Arc<Objects>,
    metadata: Arc<MetadataStore>,
    blob: Arc<NativeBlob>,
    threshold: usize,
}
impl SmallObjects {
    pub(crate) fn new(
        inner: Arc<Objects>,
        metadata: Arc<MetadataStore>,
        blob: Arc<NativeBlob>,
        threshold: usize,
    ) -> Self {
        Self {
            inner,
            metadata,
            blob,
            threshold,
        }
    }
    fn conditional(&self, dataset: DatasetId, key: &str, condition: ObjectCondition) -> Result<()> {
        if condition == ObjectCondition::Any {
            return Ok(());
        }
        let current = match self.inner.head_object(dataset, key) {
            Ok(value) => Some(value),
            Err(Error::NotFound) => None,
            Err(error) => return Err(error),
        };
        crate::storage::check_condition(condition, current.as_ref())
    }

    fn check_put(
        &self,
        dataset: DatasetId,
        key: &str,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<()> {
        contracts::object_meta::validate_application_metadata(metadata)?;
        validate_object_key_len(key)?;
        self.conditional(dataset, key, condition)
    }
    fn small_put(
        &self,
        dataset: DatasetId,
        key: &str,
        condition: ObjectCondition,
        metadata: &[u8],
        encode: impl Fn() -> Result<EncodedBlob>,
    ) -> Result<model::PutOutcome> {
        for attempt in 0..RETRIES {
            let mut encoded = encode()?;
            let guard = match self.blob.materialize_encoded(&mut encoded) {
                Ok(guard) => guard,
                Err(Error::Conflict(_)) if attempt + 1 < RETRIES => continue,
                Err(error) => return Err(error),
            };
            let stored_bytes = crate::blob::stored_bytes(guard.extents());
            let mut prepared = false;
            let result = self.metadata.commit_native_object(
                self.blob.store().id(),
                dataset,
                key,
                condition,
                metadata,
                |tx| {
                    prepared = true;
                    let receipt = tx.with_raw_kv(|raw| {
                        let receipt = self.blob.prepare_encoded_kv(raw, &encoded)?;
                        // The commit owns the extents from here and hands them over itself.
                        raw.attach_commit_guard(Box::new(guard));
                        Ok(receipt)
                    })?;
                    verify_receipt(&encoded, &receipt)?;
                    Ok(receipt)
                },
            );
            match result {
                Ok(NativeCommit::Published(object)) => {
                    return Ok(PutOutcome::Committed {
                        info: ObjectInfo::committed(
                            ObjectCommit::applied(object),
                            metadata.to_vec(),
                        )?,
                        stored_bytes,
                    });
                }
                Ok(NativeCommit::OperationCollision(_)) => {
                    drop(encoded);
                    self.blob.allocate_operation(dataset)?;
                }
                Err(Error::Conflict(_)) if prepared => continue,
                Err(error) => return Err(error),
            }
        }
        Err(Error::ResourceExhausted(
            "atomic publication collision/dedup retry limit reached".into(),
        ))
    }
}

pub(crate) fn read_bounded_prefix(
    input: &mut dyn Read,
    threshold: usize,
    store: &volume::Store,
) -> Result<(Vec<u8>, volume::budget::MemoryLease)> {
    let bound = threshold + 1;
    let mut memory = store.reserve_memory(0)?;
    let mut prefix = Vec::new();
    let mut used = 0;
    'read: while used < bound {
        let next = (prefix.len() * 2).max(64 * 1024 + 1).min(bound);
        memory.resize(next)?;
        prefix
            .try_reserve_exact(next - prefix.len())
            .map_err(|_| Error::ResourceExhausted("object input allocation failed".into()))?;
        prefix.resize(next, 0);
        while used < prefix.len() {
            match input.read(&mut prefix[used..]) {
                Ok(0) => break 'read,
                Ok(count) => used += count,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error.into()),
            }
        }
    }
    prefix.truncate(used);
    Ok((prefix, memory))
}

fn verify_receipt(encoded: &crate::blob::EncodedBlob, receipt: &PreparedReceipt) -> Result<()> {
    if receipt.dataset_id != encoded.dataset()
        || receipt.content_hash != encoded.content_hash()
        || receipt.logical_bytes != encoded.logical_bytes()
    {
        return Err(Error::Corruption(
            "atomic Blob returned mismatched content".into(),
        ));
    }
    Ok(())
}

impl ObjectService for SmallObjects {
    fn durable_cloning(&self) -> Option<&dyn contracts::ObjectCloning> {
        self.cloning()
    }

    fn open_read(
        &self,
        dataset: DatasetId,
        key: &str,
    ) -> Option<Result<contracts::shard::ReadReply>> {
        Some((|| {
            // Reserve bounded namespace decoding/head ownership before its allocations.
            let mut memory = self
                .blob
                .store()
                .reserve_memory(MAX_META_BYTES + 4 * MAX_OBJECT_KEY_BYTES)?;
            let snapshot = self.blob.store().snapshot()?;
            let (object, metadata, snapshot) = self.metadata.describe_at(snapshot, dataset, key)?;
            let object = ObjectInfo::from_blob(object, metadata)?;
            let retained = object.key.capacity()
                + object.application_metadata.capacity()
                + std::mem::size_of::<ObjectInfo>()
                + 1024;
            memory.resize(retained)?;
            let ObjectReference::Blob(receipt) = &object.reference else {
                return Err(Error::Corruption(
                    "native namespace is not Blob data".into(),
                ));
            };
            let body = self
                .blob
                .pinned_body(snapshot, receipt.clone(), memory, true)?;
            Ok(contracts::shard::ReadReply { object, body })
        })())
    }
    fn verified_frames(
        &self,
        object: &ObjectInfo,
    ) -> Option<&dyn contracts::frames::VerifiedFrameSource> {
        self.inner.verified_frames(object)
    }
    fn cloning(&self) -> Option<&dyn contracts::ObjectCloning> {
        Some(self)
    }
    fn publication(&self) -> Option<&dyn ObjectPublication> {
        Some(self)
    }
    fn head_object(&self, d: DatasetId, k: &str) -> Result<ObjectInfo> {
        self.inner.head_object(d, k)
    }
    fn prepare_put(
        self: Arc<Self>,
        dataset: DatasetId,
        key: &str,
        bytes: usize,
    ) -> Result<Option<contracts::puts::PutPreparation>> {
        if bytes == 0 || bytes > self.threshold {
            return Ok(None);
        }
        let memory = match self.blob.store().reserve_memory(bytes) {
            Ok(memory) => memory,
            Err(Error::ResourceExhausted(_)) => return Ok(None),
            Err(error) => return Err(error),
        };
        Ok(Some(contracts::puts::PutPreparation::Buffered(
            contracts::puts::BufferedPut::new(
                self,
                dataset,
                key.to_owned(),
                bytes,
                Box::new(memory),
            ),
        )))
    }
    fn put_object(
        &self,
        d: DatasetId,
        k: &str,
        input: &mut dyn Read,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<model::PutOutcome> {
        self.check_put(d, k, condition, metadata)?;
        let (prefix, _memory) = read_bounded_prefix(input, self.threshold, self.blob.store())?;
        if prefix.len() <= self.threshold {
            self.small_put(d, k, condition, metadata, || {
                self.blob.encode_small(d, &prefix)
            })
        } else {
            self.inner.put_object(
                d,
                k,
                &mut Cursor::new(prefix).chain(input),
                condition,
                metadata,
            )
        }
    }
    fn put_object_bytes(
        &self,
        d: DatasetId,
        k: &str,
        mut bytes: &[u8],
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<model::PutOutcome> {
        self.check_put(d, k, condition, metadata)?;
        if bytes.len() > self.threshold {
            return self.inner.put_object(d, k, &mut bytes, condition, metadata);
        }
        self.small_put(d, k, condition, metadata, || {
            self.blob.encode_small(d, bytes)
        })
    }
    fn put_verified_buffered(
        &self,
        d: DatasetId,
        k: &str,
        input: contracts::puts::VerifiedBufferedPut,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<model::PutOutcome> {
        let source = input.as_slice();
        let owned = source.len() <= self.threshold
            && input
                .reservation::<volume::budget::MemoryLease>()
                .is_some_and(|lease| {
                    lease.bytes() >= source.len() && self.blob.store().owns_memory_lease(lease)
                });
        if !owned {
            return self.put_object_bytes(d, k, source, condition, metadata);
        }
        self.check_put(d, k, condition, metadata)?;
        let bytes = input.into_bytes();
        self.small_put(d, k, condition, metadata, || {
            self.blob.encode_frozen_small(d, &bytes)
        })
    }
    fn get_range(&self, o: &ObjectInfo, p: u64, n: u64, w: &mut dyn Write) -> Result<()> {
        self.inner.get_range(o, p, n, w)
    }
    fn delete_object(&self, d: DatasetId, k: &str, c: ObjectCondition) -> Result<()> {
        self.inner.delete_object(d, k, c)
    }
    fn list_objects(&self, d: DatasetId, p: &str, a: Option<&str>, n: usize) -> Result<ObjectPage> {
        self.inner.list_objects(d, p, a, n)
    }
    fn rename_object(&self, d: DatasetId, s: &str, t: &str) -> Result<()> {
        self.inner.rename_object(d, s, t)
    }
}
