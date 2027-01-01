//! User `ObjectService` / `ObjectPublication` / `ObjectCloning` over shared `Runtime`.
use super::{Runtime, runtime::refuse_system_dataset};
use crate::object_approval;
use bytes::Bytes;
use contracts::{
    ObjectCloning, ObjectPublication, ObjectService,
    frames::{FrameSink, VerifiedFrameSource},
    puts::{BufferedPut, PutPreparation, VerifiedBufferedPut},
    s3_events::{ObjectCreatedKind, publication_kind},
    shard::ReadReply,
};
use model::{
    DatasetId, Error, ObjectCondition, ObjectInfo, ObjectPage, PublicationRequest, Result,
};
use std::{
    io::{Cursor, Read, Write},
    sync::Arc,
};

impl Runtime {
    pub(crate) fn stage_pages(&self, dataset: DatasetId, bytes: Vec<u8>) -> Result<()> {
        self.require_writable()?;
        let batch =
            super::table_kv::ValidatedTableKvBatch::manifest(&self.bound.pool.store, bytes.into())?;
        self.submit_kv_batch(dataset.0, batch)?
            .ok_or_else(|| Error::conflict("manifest attempt changed"))?;
        Ok(())
    }

    pub(crate) fn publish_roots(
        &self,
        guards: &[volume::KvGuard<'_>],
        ops: &[volume::KvOp<'_>],
    ) -> Result<bool> {
        self.require_writable()?;
        let payload = crate::branch::commit::encode_kv_ops_batch(guards, ops)?;
        let batch =
            super::table_kv::ValidatedTableKvBatch::branch(&self.bound.pool.store, payload.into())?;
        Ok(self.submit_kv_batch(0, batch)?.is_some())
    }

    /// System objects on the shared approval journal. The policy sees
    /// scope-relative destinations before any write or preparation.
    pub fn approved_protocol_objects(
        self: &Arc<Self>,
        scope: &str,
        policy: fn(&str) -> Result<()>,
    ) -> Result<Arc<dyn ObjectService>> {
        Ok(Arc::new(
            crate::protocol::ScopedObjects::new(
                Arc::new(SharedObjects {
                    runtime: self.clone(),
                }),
                scope,
            )?
            .with_write_policy(policy),
        ))
    }

    /// Ordinary user PUTs route through the shared approval journal.
    pub fn user_objects(self: &Arc<Self>) -> Arc<dyn ObjectService> {
        let service: Arc<dyn ObjectService> = Arc::new(SharedObjects {
            runtime: self.clone(),
        });
        Arc::new(crate::protocol::UserObjects(service))
    }
}

struct ReservedBody {
    memory: volume::budget::MemoryLease,
    deleted: u64,
}

enum Input<'a> {
    Stream(&'a mut dyn Read),
    Buffered(Bytes, Option<u64>),
    Compose([u8; 16], &'a [ObjectInfo], bool),
}

struct SharedObjects {
    runtime: Arc<Runtime>,
}

impl SharedObjects {
    fn check_put(
        &self,
        dataset: DatasetId,
        key: &str,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<()> {
        contracts::object_meta::validate_application_metadata(metadata)?;
        contracts::validation::validate_object_key_len(key)?;
        if condition == ObjectCondition::Any {
            return Ok(());
        }
        let current = match self.runtime.head_object(dataset, key) {
            Ok(object) => Some(object),
            Err(Error::NotFound) => None,
            Err(error) => return Err(error),
        };
        crate::storage::check_condition(condition, current.as_ref())
    }

    fn branch_cow_active(&self) -> Result<bool> {
        let store = &self.runtime.bound.pool.store;
        let pin_cache = crate::branch::pin_cache_for_store(store.id());
        if pin_cache.is_present() {
            return Ok(true);
        }
        pin_cache
            .has_any_pins_with(|| branch::pin_cache::has_any_branch_pins_snap(&store.snapshot()?))
    }

    fn settle_key(&self, dataset: DatasetId, key: &str) -> Result<()> {
        self.runtime.settle_pending(|| {
            object_approval::has_pending_key(&self.runtime.bound.shared.projection, dataset, key)
        })
    }

    fn publish_input(
        &self,
        dataset: DatasetId,
        key: &str,
        input: Input<'_>,
        condition: ObjectCondition,
        metadata: &[u8],
        binding: Option<contracts::storage::RequestBinding>,
    ) -> Result<model::PutOutcome> {
        self.runtime.require_writable()?;
        use crate::blob::journal::Stream;
        let pool = &self.runtime.bound.pool;
        let new_target = || {
            let mut target = object_approval::PutTarget::new(
                pool,
                dataset,
                key.to_owned(),
                condition,
                metadata.to_vec(),
            )?;
            target.binding = binding;
            Ok::<_, Error>(target)
        };
        let mut target = new_target()?;
        self.check_put(dataset, key, condition, metadata)?;
        let submit = |bytes| self.runtime.stage_pages(dataset, bytes);
        let mut attempt = None;
        let result = (|| {
            let (prefix, _memory, tail) = match input {
                Input::Compose(domain, sources, cloning) => {
                    if domain != self.domain_id()
                        || sources.is_empty()
                        || (cloning && sources[0].key == key)
                        || sources.iter().any(|s| s.dataset_id != dataset)
                    {
                        return Err(Error::InvalidArgument(
                            "invalid compose domain or sources".into(),
                        ));
                    }
                    for source in sources {
                        self.settle_key(dataset, &source.key)?;
                    }
                    let footprint = if cloning {
                        target.clone_source = Some(Box::new(sources[0].clone()));
                        self.runtime
                            .object_pair_footprint(dataset, &sources[0].key, key)?
                    } else {
                        target.footprint()
                    };
                    let stream = attempt.insert(Stream::new(dataset)?);
                    stream.compose(&pool.blob, sources, submit)?;
                    return self.publish(footprint, target.staged_stream(pool, stream)?);
                }
                Input::Buffered(body, deleted) => {
                    if deleted.is_some_and(|generation| generation != target.deleted) {
                        return Err(Error::conflict("key deleted during buffered upload"));
                    }
                    (body, None, None)
                }
                Input::Stream(input) => {
                    let (prefix, memory) = crate::objects::read_bounded_prefix(
                        input,
                        crate::blob::MAX_SMALL_BYTES,
                        &pool.store,
                    )?;
                    (Bytes::from(prefix), Some(memory), Some(input))
                }
            };
            if prefix.len() <= crate::blob::MAX_SMALL_BYTES {
                let deleted = target.deleted;
                for attempt in 0..3 {
                    let footprint = target.footprint();
                    match self.publish(footprint, target.stage(pool, &prefix)?) {
                        Err(ref error)
                            if attempt < 2 && crate::blob::gc::is_chunk_retired(error) =>
                        {
                            target = new_target()?;
                            if target.deleted != deleted {
                                return Err(Error::conflict("key deleted during PUT"));
                            }
                        }
                        result => return result,
                    }
                }
                return Err(crate::blob::gc::ChunkRetired::RetryExhausted.into());
            }
            let mut input = Cursor::new(prefix)
                .chain(tail.ok_or_else(|| Error::corruption("missing stream tail"))?);
            let stream = attempt.insert(Stream::new(dataset)?);
            stream.prepare(&pool.blob, &mut input, submit)?;
            let footprint = target.footprint();
            let staged = target.staged_stream(pool, stream)?;
            self.publish(footprint, staged)
        })();
        if let (Err(error), Some(stream)) = (&result, attempt)
            && !matches!(error, Error::OutcomeUnknown(_))
            && self.runtime.require_healthy().is_ok()
        {
            stream.cancel(submit)?;
        }
        result
    }

    fn publish(
        &self,
        footprint: super::Footprint,
        staged: object_approval::StagedPut,
    ) -> Result<model::PutOutcome> {
        let charge = self.runtime.dataset_charge(
            volume::journal::approval::Service::Object,
            staged.dataset(),
            staged.bytes(),
        );
        let object = self
            .runtime
            .admit(footprint, charge, None, 0)?
            .publish(
                model::io::Class::S3,
                Box::new(move |pool, projection, publication, ordinal| {
                    object_approval::prepare_write(pool, projection, publication, ordinal, staged)
                }),
            )?
            .blocking_wait_object()?;
        let info = object.info();
        let settled = self.branch_cow_active().and_then(|active| {
            if active || publication_kind() == Some(ObjectCreatedKind::Copy) {
                self.settle_key(info.dataset_id, &info.key)?;
            }
            Ok(())
        });
        if let Err(cause) = settled {
            self.runtime.report_unsettled(&cause);
        }
        Ok(object)
    }
}

impl ObjectService for SharedObjects {
    fn merge_object(&self, request: contracts::branch_merge::ObjectMerge<'_>) -> Result<()> {
        self.runtime.merge_object(request)
    }

    fn open_read(&self, dataset: DatasetId, key: &str) -> Option<Result<ReadReply>> {
        Some((|| {
            self.runtime.require_healthy()?;
            object_approval::open_read(
                &self.runtime.bound.shared.projection,
                &self.runtime.bound.pool,
                dataset,
                key,
            )
        })())
    }

    fn verified_frames(&self, object: &ObjectInfo) -> Option<&dyn VerifiedFrameSource> {
        self.runtime.require_healthy().ok()?;
        if object_approval::is_pending_reference(&self.runtime.bound.shared.projection, object)
            .unwrap_or(true)
        {
            return None;
        }
        self.runtime
            .bound
            .pool
            .objects
            .verified_frames(object)
            .map(|_| self as &dyn VerifiedFrameSource)
    }

    fn cloning(&self) -> Option<&dyn ObjectCloning> {
        Some(self)
    }

    fn publication(&self) -> Option<&dyn ObjectPublication> {
        self.runtime
            .bound
            .pool
            .objects
            .publication()
            .map(|_| self as &dyn ObjectPublication)
    }

    fn head_object(&self, dataset: DatasetId, key: &str) -> Result<ObjectInfo> {
        self.runtime.head_object(dataset, key)
    }

    fn prepare_put(
        self: Arc<Self>,
        dataset: DatasetId,
        key: &str,
        bytes: usize,
    ) -> Result<Option<PutPreparation>> {
        self.runtime.require_healthy()?;
        if bytes == 0 || bytes > crate::blob::MAX_SMALL_BYTES {
            return Ok(None);
        }
        let memory = match self.runtime.bound.pool.store.reserve_memory(bytes) {
            Ok(memory) => memory,
            Err(Error::ResourceExhausted(_)) => return Ok(None),
            Err(error) => return Err(error),
        };
        let deleted = self
            .runtime
            .pool()
            .object_storage(dataset)
            .metadata
            .removal_fence(dataset, key)?
            .0;
        Ok(Some(PutPreparation::Buffered(BufferedPut::new(
            self,
            dataset,
            key.to_owned(),
            bytes,
            Box::new(ReservedBody { memory, deleted }),
        ))))
    }

    fn put_object(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &mut dyn Read,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<model::PutOutcome> {
        self.publish_input(
            dataset,
            key,
            Input::Stream(input),
            condition,
            metadata,
            None,
        )
    }

    fn put_object_bytes(
        &self,
        dataset: DatasetId,
        key: &str,
        mut bytes: &[u8],
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<model::PutOutcome> {
        if bytes.len() > crate::blob::MAX_SMALL_BYTES {
            return self.put_object(dataset, key, &mut bytes, condition, metadata);
        }
        let _memory = self.runtime.bound.pool.store.reserve_memory(bytes.len())?;
        self.publish_input(
            dataset,
            key,
            Input::Buffered(Bytes::copy_from_slice(bytes), None),
            condition,
            metadata,
            None,
        )
    }

    fn put_verified_buffered(
        &self,
        dataset: DatasetId,
        key: &str,
        input: VerifiedBufferedPut,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<model::PutOutcome> {
        self.runtime.require_healthy()?;
        let source = input.as_slice();
        let Some(reserved) = input.reservation::<ReservedBody>() else {
            return self.put_object_bytes(dataset, key, source, condition, metadata);
        };
        if source.len() > crate::blob::MAX_SMALL_BYTES
            || reserved.memory.bytes() < source.len()
            || !self
                .runtime
                .pool()
                .store
                .owns_memory_lease(&reserved.memory)
        {
            return Err(Error::conflict(
                "prepared buffer changed participant or length",
            ));
        }
        let deleted = reserved.deleted;
        self.publish_input(
            dataset,
            key,
            Input::Buffered(input.into_bytes(), Some(deleted)),
            condition,
            metadata,
            None,
        )
    }

    fn get_range(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        self.runtime.require_healthy()?;
        object_approval::get_range(
            &self.runtime.bound.shared.projection,
            &self.runtime.bound.pool,
            object,
            offset,
            length,
            output,
        )
    }

    fn delete_object(
        &self,
        dataset: DatasetId,
        key: &str,
        condition: ObjectCondition,
    ) -> Result<()> {
        self.runtime.require_writable()?;
        let footprint = self.runtime.namespace_footprint(dataset, &[key])?;
        let charge =
            self.runtime
                .dataset_charge(volume::journal::approval::Service::Object, dataset, 0);
        let barrier = self.runtime.enter_barrier(footprint, charge)?;
        let (current, usage) = self.runtime.preflight_namespace_change(dataset, key, 0)?;
        if current.is_none()
            && let ObjectCondition::Version(expected) = condition
            && self
                .runtime
                .pool()
                .object_storage(dataset)
                .metadata
                .removal_fence(dataset, key)?
                .1
                == Some(expected)
        {
            return Ok(());
        }
        crate::storage::check_condition(condition, current.as_ref())?;
        if current.is_none() {
            return Ok(());
        }
        self.runtime.approve_delete(dataset, key, usage, barrier)
    }

    fn list_objects(
        &self,
        dataset: DatasetId,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<ObjectPage> {
        self.runtime.require_healthy()?;
        object_approval::list_objects(
            &self.runtime.bound.shared.projection,
            &self.runtime.bound.pool,
            dataset,
            prefix,
            after,
            limit,
        )
    }

    fn rename_object(&self, dataset: DatasetId, source: &str, target: &str) -> Result<()> {
        self.runtime.require_writable()?;
        refuse_system_dataset(dataset)?;
        let footprint = self
            .runtime
            .namespace_footprint(dataset, &[source, target])?;
        let charge =
            self.runtime
                .dataset_charge(volume::journal::approval::Service::Object, dataset, 0);
        let barrier = self.runtime.enter_barrier(footprint, charge)?;
        self.runtime.settle_pending(|| {
            let projection = &self.runtime.bound.shared.projection;
            Ok(
                object_approval::has_pending_key(projection, dataset, source)?
                    || object_approval::has_pending_key(projection, dataset, target)?,
            )
        })?;
        self.runtime
            .approve_rename(dataset, source, target, barrier)
    }
}

impl ObjectPublication for SharedObjects {
    fn lookup_publication(&self, request: &PublicationRequest) -> Result<Option<ObjectInfo>> {
        self.runtime.require_healthy()?;
        self.runtime.settle_pending(|| {
            object_approval::has_request(
                &self.runtime.bound.shared.projection,
                request.dataset_id,
                request.request_id,
            )
        })?;
        self.runtime
            .bound
            .pool
            .object_storage(request.dataset_id)
            .lookup_publication(request)
    }

    fn put_object_once(
        &self,
        request: &PublicationRequest,
        input: &mut dyn Read,
    ) -> Result<model::PutOutcome> {
        self.publish_once(request, Input::Stream(input))
    }

    fn put_composed_once(
        &self,
        request: &PublicationRequest,
        domain: [u8; 16],
        sources: &[ObjectInfo],
    ) -> Result<ObjectInfo> {
        self.publish_once(request, Input::Compose(domain, sources, false))
            .map(model::PutOutcome::into_info)
    }
}

impl SharedObjects {
    fn publish_once(
        &self,
        request: &PublicationRequest,
        input: Input<'_>,
    ) -> Result<model::PutOutcome> {
        self.runtime.require_healthy()?;
        let replay = || {
            self.lookup_publication(request).map(|v| {
                v.map(|info| model::PutOutcome::Replayed {
                    info: info.replayed(),
                })
            })
        };
        if let Some(prior) = replay()? {
            return Ok(prior);
        }
        let binding = contracts::storage::RequestBinding {
            id: request.request_id,
            fingerprint: request.fingerprint()?,
        };
        match self.publish_input(
            request.dataset_id,
            &request.key,
            input,
            request.condition,
            &request.application_metadata,
            Some(binding),
        ) {
            Err(error @ Error::Conflict(_)) => replay()?.ok_or(error),
            result => result,
        }
    }
}

impl ObjectCloning for SharedObjects {
    fn domain_id(&self) -> [u8; 16] {
        self.runtime.bound.pool.store.id()
    }

    fn max_bytes(&self) -> u64 {
        u64::MAX
    }

    fn clone_object(
        &self,
        domain: [u8; 16],
        source: &ObjectInfo,
        target: &str,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        self.publish_input(
            source.dataset_id,
            target,
            Input::Compose(domain, std::slice::from_ref(source), true),
            condition,
            metadata,
            None,
        )
        .map(model::PutOutcome::into_info)
    }

    fn compose_objects(
        &self,
        domain: [u8; 16],
        sources: &[ObjectInfo],
        target: &str,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        let first = sources
            .first()
            .ok_or_else(|| Error::InvalidArgument("compose requires sources".into()))?;
        self.publish_input(
            first.dataset_id,
            target,
            Input::Compose(domain, sources, false),
            condition,
            metadata,
            None,
        )
        .map(model::PutOutcome::into_info)
    }
}

impl VerifiedFrameSource for SharedObjects {
    fn get_range_frames(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        sink: &mut dyn FrameSink,
    ) -> Result<()> {
        self.runtime.require_healthy()?;
        if object_approval::is_pending_reference(&self.runtime.bound.shared.projection, object)? {
            return Err(Error::InvalidArgument(
                "verified frames unavailable for uncheckpointed object".into(),
            ));
        }
        self.runtime
            .bound
            .pool
            .objects
            .get_range_frames(object, offset, length, sink)
    }
}
