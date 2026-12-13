//! `ObjectService` wrapper feeding committed FastCDC/Zstd sizes into [`pool::shield::ShieldDetector`].
//!
//! Destructive-activity classification uses the [`model::ObjectMutation`] stamped by the
//! publication owner on each returned object, never the request condition.

use super::super::shield::{AgentShieldRuntime, DEFAULT_AGENT_PRINCIPAL, current_principal};
use contracts::{
    ObjectCloning, ObjectPublication, ObjectService,
    frames::VerifiedFrameSource,
    puts::{PreparingPut, PutFuture, PutPreparation, PutWorker, VerifiedBufferedPut, VerifiedPut},
};
use model::{DatasetId, Error, ObjectCondition, ObjectInfo, PublicationRequest, Result};
use std::{io::Read, sync::Arc};

struct MagicCaptureReader<'a> {
    inner: &'a mut dyn Read,
    sample: [u8; 16],
    len: usize,
}

impl<'a> MagicCaptureReader<'a> {
    fn new(inner: &'a mut dyn Read) -> Self {
        Self {
            inner,
            sample: [0u8; 16],
            len: 0,
        }
    }

    fn sample(&self) -> &[u8] {
        &self.sample[..self.len]
    }
}

impl Read for MagicCaptureReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        if self.len < self.sample.len() && n > 0 {
            let take = (self.sample.len() - self.len).min(n);
            self.sample[self.len..self.len + take].copy_from_slice(&buf[..take]);
            self.len += take;
        }
        Ok(n)
    }
}

struct ShieldPreparingPut {
    inner: Box<dyn PreparingPut>,
    shield: Arc<AgentShieldRuntime>,
    dataset: DatasetId,
    key: String,
    principal: String,
    magic: [u8; 16],
    magic_len: usize,
}

impl PreparingPut for ShieldPreparingPut {
    fn ingest<'a>(
        &'a mut self,
        bytes: &'a [u8],
        control: &'a contracts::upload::UploadControl,
    ) -> PutFuture<'a, ()> {
        if self.magic_len < self.magic.len() && !bytes.is_empty() {
            let take = (self.magic.len() - self.magic_len).min(bytes.len());
            self.magic[self.magic_len..self.magic_len + take].copy_from_slice(&bytes[..take]);
            self.magic_len += take;
        }
        self.inner.ingest(bytes, control)
    }

    fn publish<'a>(
        self: Box<Self>,
        put: VerifiedPut,
        worker: &'a dyn PutWorker,
    ) -> PutFuture<'a, model::PutOutcome> {
        let Self {
            inner,
            shield,
            dataset,
            key,
            principal,
            magic,
            magic_len,
        } = *self;
        Box::pin(async move {
            let info = inner.publish(put, worker).await?;
            shield.observe_put(&principal, dataset, &key, &magic[..magic_len], &info);
            Ok(info)
        })
    }
}

/// [`ObjectService`] wrapper feeding committed FastCDC/Zstd sizes into [`pool::shield::ShieldDetector`].
pub struct ShieldObjectService {
    inner: Arc<dyn ObjectService>,
    shield: Arc<AgentShieldRuntime>,
}

impl ShieldObjectService {
    pub fn new(inner: Arc<dyn ObjectService>, shield: Arc<AgentShieldRuntime>) -> Self {
        Self { inner, shield }
    }

    fn active_principal(&self) -> Option<String> {
        current_principal()
    }

    fn check_write(&self) -> Result<String> {
        let principal = self
            .active_principal()
            .unwrap_or_else(|| DEFAULT_AGENT_PRINCIPAL.to_owned());
        self.shield.check_write_allowed(&principal)?;
        Ok(principal)
    }

    fn check_read(&self) -> Result<()> {
        if let Some(principal) = self.active_principal() {
            self.shield.check_read_allowed(&principal)?;
        }
        Ok(())
    }
}

impl ObjectService for ShieldObjectService {
    fn merge_object(&self, request: contracts::branch_merge::ObjectMerge<'_>) -> Result<()> {
        let principal = self.check_write()?;
        self.inner.merge_object(request)?;
        if request.receipt.is_none() {
            self.shield
                .observe_delete(&principal, request.dataset, request.key);
        }
        Ok(())
    }

    contracts::delegate_object_service!(self => self.inner;
        shard,
        cloning_as_self,
        verified_frames_as_self,
        publication_as_self,
    );
    contracts::delegate_object_service!(
        self => guard self.check_read() => self.inner;
        open_read,
        head_object,
        get_range,
        list_objects,
    );
    contracts::delegate_object_service!(
        self => guard self.check_write() => self.inner;
        rename_object,
    );

    fn put_object(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &mut dyn Read,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<model::PutOutcome> {
        let principal = self.check_write()?;
        let mut reader = MagicCaptureReader::new(input);
        let info = self
            .inner
            .put_object(dataset, key, &mut reader, condition, metadata)?;
        self.shield
            .observe_put(&principal, dataset, key, reader.sample(), &info);
        Ok(info)
    }

    fn prepare_put(
        self: Arc<Self>,
        dataset: DatasetId,
        key: &str,
        bytes: usize,
    ) -> Result<Option<PutPreparation>> {
        let principal = self.check_write()?;
        match self.inner.clone().prepare_put(dataset, key, bytes)? {
            Some(PutPreparation::Ingest(prep)) => {
                Ok(Some(PutPreparation::Ingest(Box::new(ShieldPreparingPut {
                    inner: prep,
                    shield: Arc::clone(&self.shield),
                    dataset,
                    key: key.to_owned(),
                    principal,
                    magic: [0u8; 16],
                    magic_len: 0,
                }))))
            }
            Some(PutPreparation::Buffered(_)) | None => Ok(None),
        }
    }

    fn put_object_bytes(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &[u8],
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<model::PutOutcome> {
        let principal = self.check_write()?;
        let info = self
            .inner
            .put_object_bytes(dataset, key, input, condition, metadata)?;
        self.shield.observe_put(
            &principal,
            dataset,
            key,
            &input[..input.len().min(16)],
            &info,
        );
        Ok(info)
    }

    fn put_verified_buffered(
        &self,
        dataset: DatasetId,
        key: &str,
        input: VerifiedBufferedPut,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<model::PutOutcome> {
        let principal = self.check_write()?;
        let mut sample = [0u8; 16];
        let slice = input.as_slice();
        let sample_len = slice.len().min(sample.len());
        sample[..sample_len].copy_from_slice(&slice[..sample_len]);
        let info = self
            .inner
            .put_verified_buffered(dataset, key, input, condition, metadata)?;
        self.shield
            .observe_put(&principal, dataset, key, &sample[..sample_len], &info);
        Ok(info)
    }

    fn delete_object(
        &self,
        dataset: DatasetId,
        key: &str,
        condition: ObjectCondition,
    ) -> Result<()> {
        let principal = self.check_write()?;
        self.inner.delete_object(dataset, key, condition)?;
        self.shield.observe_delete(&principal, dataset, key);
        Ok(())
    }
}

impl ObjectCloning for ShieldObjectService {
    contracts::delegate_object_cloning!(self => self.inner; domain_id, max_bytes);
    contracts::delegate_object_cloning!(
        self => guard self.check_write() => self.inner, "object cloning unavailable".into();
        clone_object,
        compose_objects,
    );
}

impl ObjectPublication for ShieldObjectService {
    contracts::delegate_object_publication!(
        self => self.inner, "publication service unavailable".into();
        lookup_publication,
    );

    fn put_object_once(
        &self,
        request: &PublicationRequest,
        input: &mut dyn Read,
    ) -> Result<model::PutOutcome> {
        let principal = self.check_write()?;
        let pub_svc = self.inner.publication().ok_or(Error::InvalidArgument(
            "publication service unavailable".into(),
        ))?;
        let mut reader = MagicCaptureReader::new(input);
        let info = pub_svc.put_object_once(request, &mut reader)?;
        self.shield.observe_put(
            &principal,
            request.dataset_id,
            &request.key,
            reader.sample(),
            &info,
        );
        Ok(info)
    }

    fn put_composed_once(
        &self,
        request: &PublicationRequest,
        domain: [u8; 16],
        sources: &[ObjectInfo],
    ) -> Result<ObjectInfo> {
        let _principal = self.check_write()?;
        let pub_svc = self.inner.publication().ok_or(Error::InvalidArgument(
            "publication service unavailable".into(),
        ))?;
        pub_svc.put_composed_once(request, domain, sources)
    }
}

impl VerifiedFrameSource for ShieldObjectService {
    contracts::delegate_verified_frame_source!(
        self => guard self.check_read() => self.inner, fallback_copy
    );
}
