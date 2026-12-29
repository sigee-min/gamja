//! Bounded request-body staging: streaming `PreparingPut`, reserved `PutBuffer`, and streaming part ingress.

use std::{io::Read, sync::Arc};

use crate::server::Config;

mod copy;
mod hashes;
mod preparation;
mod quota;
mod receive;

pub(crate) use quota::Quota;

pub(crate) enum StagedBacking {
    Empty,
    Buffered(PutBuffer),
    Prepared(Box<dyn contracts::puts::PreparingPut>),
    InMemory(Vec<u8>),
    UploadedPart {
        dataset: model::DatasetId,
        key: String,
    },
}

pub(crate) struct StagedBody {
    pub(super) backing: StagedBacking,
    pub bytes: u64,
    pub md5: [u8; 16],
    pub sha256: [u8; 32],
    pub crc32: u32,
    pub crc32c: Option<String>,
    pub crc64nvme: Option<String>,
    quota: Arc<Quota>,
}

pub(super) enum PutMemory {
    Generic(Box<dyn Send>),
    Owner(contracts::puts::BufferedPut),
}

pub(crate) struct PutBuffer {
    pub(crate) data: Vec<u8>,
    pub(super) expected: u64,
    memory: PutMemory,
}

impl PutBuffer {
    pub(super) fn with_capacity(length: usize, memory: PutMemory) -> Option<Self> {
        let mut data = Vec::new();
        data.try_reserve_exact(length).ok()?;
        if data.capacity() > length {
            return None;
        }
        Some(Self {
            data,
            expected: length as u64,
            memory,
        })
    }

    pub(crate) fn publish(
        self,
        storage: &dyn contracts::ObjectService,
        dataset: model::DatasetId,
        key: &str,
        condition: model::ObjectCondition,
        metadata: &[u8],
    ) -> model::Result<model::ObjectInfo> {
        match self.memory {
            PutMemory::Generic(_memory) => storage
                .put_object_bytes(dataset, key, &self.data, condition, metadata)
                .map(model::PutOutcome::into_info),
            PutMemory::Owner(plan) => plan.publish(self.data, condition, metadata),
        }
    }
}

pub(super) enum TargetPlan {
    Prepared {
        expected: u64,
        put: Box<dyn contracts::puts::PreparingPut>,
    },
    Buffered(PutBuffer),
    Stream,
}

fn reserve_buffered(config: &Config, length: usize) -> Option<PutBuffer> {
    if length == 0
        || length > contracts::MAX_BUFFERED_PUT_BYTES
        || length as u64 > config.limits.max_object_bytes
    {
        return None;
    }
    let memory = PutMemory::Generic(config.admission.memory_reserve.as_ref()?(length).ok()?);
    PutBuffer::with_capacity(length, memory)
}

pub(super) fn plan_target(
    config: &Config,
    service: &Arc<dyn contracts::ObjectService>,
    dataset: model::DatasetId,
    key: &str,
    length: u64,
) -> s3s::S3Result<TargetPlan> {
    let Some(len) = usize::try_from(length)
        .ok()
        .filter(|&n| n > 0 && n as u64 <= config.limits.max_object_bytes)
    else {
        return Ok(TargetPlan::Stream);
    };
    if let Some(prep) = service
        .clone()
        .prepare_put(dataset, key, len)
        .map_err(crate::object::storage_error)?
    {
        match prep {
            contracts::puts::PutPreparation::Ingest(put) => {
                return Ok(TargetPlan::Prepared {
                    expected: len as u64,
                    put,
                });
            }
            contracts::puts::PutPreparation::Buffered(plan)
                if len <= contracts::MAX_BUFFERED_PUT_BYTES =>
            {
                if !plan.matches(dataset, key, len) {
                    return Err(crate::object::storage_error(model::Error::Corruption(
                        "prepared PUT belongs to another request".into(),
                    )));
                }
                if let Some(buf) = PutBuffer::with_capacity(len, PutMemory::Owner(plan)) {
                    return Ok(TargetPlan::Buffered(buf));
                }
            }
            contracts::puts::PutPreparation::Buffered(_) => {}
        }
    }
    if let Some(buf) = reserve_buffered(config, len) {
        return Ok(TargetPlan::Buffered(buf));
    }
    Ok(TargetPlan::Stream)
}

pub(crate) enum StagedReader {
    Empty,
    InMemory(std::io::Cursor<Vec<u8>>),
}

impl Read for StagedReader {
    fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Empty => Ok(0),
            Self::InMemory(cursor) => cursor.read(output),
        }
    }
}

impl StagedBody {
    fn with_backing(quota: Arc<Quota>, backing: StagedBacking) -> Self {
        Self {
            backing,
            bytes: 0,
            md5: [0; 16],
            sha256: [0; 32],
            crc32: 0,
            crc32c: None,
            crc64nvme: None,
            quota,
        }
    }

    pub(crate) fn empty(quota: Arc<Quota>) -> Self {
        Self::with_backing(quota, StagedBacking::Empty)
    }

    pub(crate) fn reader(&self) -> s3s::S3Result<StagedReader> {
        match &self.backing {
            StagedBacking::InMemory(bytes) => {
                Ok(StagedReader::InMemory(std::io::Cursor::new(bytes.clone())))
            }
            StagedBacking::Empty if self.bytes == 0 => Ok(StagedReader::Empty),
            _ => Err(s3s::s3_error!(
                InternalError,
                "Missing nonempty staged body"
            )),
        }
    }

    pub(crate) fn set_buffered(&mut self, buffer: PutBuffer) {
        self.backing = StagedBacking::Buffered(buffer);
    }

    pub(crate) fn take_in_memory(&mut self) -> Option<Vec<u8>> {
        match std::mem::replace(&mut self.backing, StagedBacking::Empty) {
            StagedBacking::InMemory(bytes) => Some(bytes),
            other => {
                self.backing = other;
                None
            }
        }
    }

    pub(crate) fn is_uploaded_part(&self) -> bool {
        matches!(self.backing, StagedBacking::UploadedPart { .. })
    }

    pub(crate) async fn cleanup_uncommitted(&mut self, gateway: &crate::Gateway) {
        if let StagedBacking::UploadedPart { dataset, key } =
            std::mem::replace(&mut self.backing, StagedBacking::Empty)
        {
            let state = gateway.state.clone();
            let _ = gateway
                .blocking(move || {
                    let _ = state.config.multipart.persistent_state.parts.delete_object(
                        dataset,
                        &key,
                        model::ObjectCondition::Any,
                    );
                    Ok(())
                })
                .await;
        }
    }

    pub(crate) fn take_buffered(&mut self) -> Option<PutBuffer> {
        match std::mem::replace(&mut self.backing, StagedBacking::Empty) {
            StagedBacking::Buffered(buffer) => Some(buffer),
            other => {
                self.backing = other;
                None
            }
        }
    }

    pub(crate) fn take_prepared(&mut self) -> Option<Box<dyn contracts::puts::PreparingPut>> {
        match std::mem::replace(&mut self.backing, StagedBacking::Empty) {
            StagedBacking::Prepared(put) => Some(put),
            other => {
                self.backing = other;
                None
            }
        }
    }

    pub(crate) fn reserve_output(&mut self, length: u64) -> s3s::S3Result<()> {
        self.quota.reserve(length)?;
        self.bytes = length;
        Ok(())
    }

    pub(crate) fn quota(&self) -> Arc<Quota> {
        Arc::clone(&self.quota)
    }

    pub(crate) fn from_in_memory(quota: Arc<Quota>, bytes: Vec<u8>) -> s3s::S3Result<Self> {
        let len = bytes.len() as u64;
        let backing = if bytes.is_empty() {
            StagedBacking::Empty
        } else {
            StagedBacking::InMemory(bytes)
        };
        let mut staged = Self::with_backing(quota, backing);
        staged.reserve_output(len)?;
        Ok(staged)
    }

    /// Transfer the existing local charge to a durable multipart reservation; any transient backing still drops.
    pub(crate) fn handoff(&mut self) {
        self.bytes = 0;
    }
}

impl Drop for StagedBody {
    fn drop(&mut self) {
        self.backing = StagedBacking::Empty;
        self.quota.release(self.bytes);
    }
}
