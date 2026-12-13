use super::{AdmissionLease, Catalog};
use contracts::{
    ObjectCloning, ObjectPublication, ObjectService,
    frames::{FrameSink, VerifiedFrameSource},
    puts::{BufferedPutGuard, PreparingPut, PutFuture, PutPreparation, PutWorker, VerifiedPut},
    shard::{ReadBody, ReadReply, ReadRequest, open_local},
};
use model::{DatasetId, Error, Result};
use std::{io::Write, sync::Arc};

/// Routes ordinary bucket objects and shared NFS root filesystem objects.
pub struct UserObjectRouter {
    pub ordinary: Arc<dyn ObjectService>,
    pub shared: Option<(DatasetId, Arc<dyn ObjectService>)>,
}

impl UserObjectRouter {
    fn route(&self, dataset: DatasetId) -> &Arc<dyn ObjectService> {
        if let Some((id, service)) = &self.shared
            && *id == dataset
        {
            return service;
        }
        &self.ordinary
    }
}

impl ObjectService for UserObjectRouter {
    fn merge_object(&self, request: contracts::branch_merge::ObjectMerge<'_>) -> Result<()> {
        self.route(request.dataset).merge_object(request)
    }

    contracts::delegate_object_service!(self => always_self; verified_frames, publication);
    contracts::delegate_object_service!(self => self.ordinary; cloning_as_self);
    contracts::delegate_object_service!(
        self, dataset => self.route(dataset);
        open_read,
        head_object,
        put_object,
        prepare_put,
        put_object_bytes,
        put_verified_buffered,
        get_range,
        delete_object,
        list_objects,
        rename_object,
    );
}

impl ObjectCloning for UserObjectRouter {
    contracts::delegate_object_cloning!(self => self.ordinary; domain_id, max_bytes);
    contracts::delegate_object_cloning!(
        self, dataset => self.route(dataset), "cloning unavailable".into();
        clone_object,
        compose_objects,
    );
}

impl ObjectPublication for UserObjectRouter {
    contracts::delegate_object_publication!(
        self, dataset => self.route(dataset), "publication unavailable".into();
        all,
    );
}

impl VerifiedFrameSource for UserObjectRouter {
    contracts::delegate_verified_frame_source!(self, dataset => self.route(dataset), fallback_copy);
}

/// Catalog-admitted object service wrapper enforcing admission leases and mountpoint collision guards.
pub struct AdmittedObjects {
    pub catalog: Arc<Catalog>,
    pub inner: Arc<dyn ObjectService>,
}

struct AdmittedRead {
    body: Box<dyn ReadBody>,
    _lease: AdmissionLease,
}

impl ReadBody for AdmittedRead {
    fn copy(self: Box<Self>, offset: u64, length: u64, output: &mut dyn Write) -> Result<()> {
        let Self { body, _lease } = *self;
        let _lease = _lease;
        body.copy(offset, length, output)
    }

    fn supports_frames(&self) -> bool {
        self.body.supports_frames()
    }

    fn frames(self: Box<Self>, offset: u64, length: u64, sink: &mut dyn FrameSink) -> Result<()> {
        let Self { body, _lease } = *self;
        let _lease = _lease;
        body.frames(offset, length, sink)
    }
}

struct AdmittedPut {
    body: Box<dyn PreparingPut>,
    _lease: AdmissionLease,
}

impl PreparingPut for AdmittedPut {
    fn ingest<'a>(
        &'a mut self,
        bytes: &'a [u8],
        control: &'a contracts::upload::UploadControl,
    ) -> PutFuture<'a, ()> {
        self.body.ingest(bytes, control)
    }

    fn publish<'a>(
        self: Box<Self>,
        mut put: VerifiedPut,
        worker: &'a dyn PutWorker,
    ) -> PutFuture<'a, model::PutOutcome> {
        let Self { body, _lease } = *self;
        put.hold = Box::new((put.hold, _lease));
        body.publish(put, worker)
    }
}

struct AdmittedBufferedGuard {
    _lease: AdmissionLease,
}

impl BufferedPutGuard for AdmittedBufferedGuard {
    fn check(&self) -> Result<()> {
        Ok(())
    }
}

impl AdmittedObjects {
    fn enter_route(&self, dataset: DatasetId) -> Result<(AdmissionLease, Arc<dyn ObjectService>)> {
        let (lease, route) = self.catalog.enter_route(dataset)?;
        Ok((lease, route.unwrap_or_else(|| self.inner.clone())))
    }

    fn check_key(&self, dataset: DatasetId, key: &str) -> Result<()> {
        if Some(dataset.0) == self.catalog.root_nfs_dataset()
            && self.catalog.reserved(key.split('/').next().unwrap_or(""))
        {
            return Err(Error::Conflict("path is an NFS share mountpoint".into()));
        }
        Ok(())
    }
}

impl ObjectService for AdmittedObjects {
    fn merge_object(&self, request: contracts::branch_merge::ObjectMerge<'_>) -> Result<()> {
        let (_lease, service) = self.enter_route(request.dataset)?;
        self.check_key(request.dataset, request.key)?;
        service.merge_object(request)
    }

    contracts::delegate_object_service!(self => always_self; verified_frames, publication);
    contracts::delegate_object_service!(self => self.inner; cloning_as_self);
    contracts::delegate_object_service!(
        self, dataset => enter self.enter_route(dataset);
        head_object,
        get_range,
        list_objects,
    );
    contracts::delegate_object_service!(
        self, dataset, key => enter self.enter_route(dataset), check self.check_key(dataset, key);
        put_object,
        put_object_bytes,
        put_verified_buffered,
        delete_object,
    );

    fn open_read(&self, dataset: DatasetId, key: &str) -> Option<Result<ReadReply>> {
        Some((|| {
            let (lease, service) = self.enter_route(dataset)?;
            let mut reply = open_local(
                &service,
                ReadRequest {
                    dataset,
                    key,
                    expected_version: None,
                },
            )?;
            reply.body = Box::new(AdmittedRead {
                body: reply.body,
                _lease: lease,
            });
            Ok(reply)
        })())
    }

    fn prepare_put(
        self: Arc<Self>,
        dataset: DatasetId,
        key: &str,
        bytes: usize,
    ) -> Result<Option<PutPreparation>> {
        let (lease, service) = self.enter_route(dataset)?;
        self.check_key(dataset, key)?;
        match service.prepare_put(dataset, key, bytes)? {
            Some(PutPreparation::Ingest(body)) => {
                Ok(Some(PutPreparation::Ingest(Box::new(AdmittedPut {
                    body,
                    _lease: lease,
                }))))
            }
            Some(PutPreparation::Buffered(plan)) => Ok(Some(PutPreparation::Buffered(
                plan.guarded(Box::new(AdmittedBufferedGuard { _lease: lease }))?,
            ))),
            None => Ok(None),
        }
    }

    fn rename_object(&self, dataset: DatasetId, source: &str, destination: &str) -> Result<()> {
        let (_lease, service) = self.enter_route(dataset)?;
        self.check_key(dataset, source)?;
        self.check_key(dataset, destination)?;
        service.rename_object(dataset, source, destination)
    }
}

impl ObjectCloning for AdmittedObjects {
    contracts::delegate_object_cloning!(self => self.inner; domain_id, max_bytes);
    contracts::delegate_object_cloning!(
        self, dataset => enter self.enter_route(dataset), "cloning unavailable".into();
        clone_object,
        compose_objects,
    );
}

impl ObjectPublication for AdmittedObjects {
    contracts::delegate_object_publication!(
        self, dataset => enter self.enter_route(dataset), "publication unavailable".into();
        lookup_publication,
    );
    contracts::delegate_object_publication!(
        self, dataset, key => enter self.enter_route(dataset), check self.check_key(dataset, key), "publication unavailable".into();
        put_object_once,
        put_composed_once,
    );
}

impl VerifiedFrameSource for AdmittedObjects {
    contracts::delegate_verified_frame_source!(
        self, dataset => enter self.enter_route(dataset), fallback_copy
    );
}
