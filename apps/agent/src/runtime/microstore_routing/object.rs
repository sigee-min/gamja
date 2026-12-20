//! Multi-disk [`ObjectService`], [`ObjectCloning`], [`ObjectPublication`], and
//! [`VerifiedFrameSource`] router parameterized by object scope and sharded by [`DatasetId`].
#![forbid(unsafe_code)]

use contracts::{
    ObjectCloning, ObjectPublication, ObjectService,
    containers::{BucketInstance, Directory, Kind as ContainerKind},
    frames::{CopyWriter, FrameSink, VerifiedFrameSource},
    object_meta,
    puts::{PutPreparation, VerifiedBufferedPut},
    shard::ReadReply,
    slab::SlabId,
};
use model::{
    DatasetId, Error, ObjectCondition, ObjectInfo, ObjectPage, PublicationRequest, Result,
};
use pool::{MicroStoreRouter, MicroStoreShard};
use std::{
    io::{Read, Write},
    sync::Arc,
};

struct ObjectProfileEnforcer {
    catalog: Arc<dyn Directory>,
    profiles: Arc<crate::lifecycle::StorageProfileRegistry>,
    fabric: Arc<replication::SlabFabric>,
}

impl ObjectProfileEnforcer {
    fn resolve_bucket_profile(
        &self,
        dataset: DatasetId,
    ) -> Result<Option<contracts::ops::StorageProfile>> {
        let instance = self
            .catalog
            .containers(ContainerKind::Bucket)?
            .into_iter()
            .find(|c| c.dataset == dataset.0)
            .map(|c| c.bucket_instance());
        let Some(instance): Option<BucketInstance> = instance else {
            return Ok(None);
        };
        self.profiles.resolve_for_bucket(instance)
    }

    /// Enforce the bucket incarnation's bound storage profile on a foreground write.
    /// When `app_meta` already carries a verified `storage_profile` (e.g. an explicit ILM
    /// transition override), leave that explicit transition placement intact.
    fn apply_for_write(
        &self,
        dataset: DatasetId,
        bytes: &[u8],
        app_meta: &[u8],
    ) -> Result<(Vec<u8>, Option<SlabId>)> {
        let existing_meta = object_meta::decode(app_meta)?;
        if existing_meta
            .as_ref()
            .and_then(|m| m.storage_profile.as_ref())
            .is_some()
        {
            return Ok((app_meta.to_vec(), None));
        }
        let Some(profile) = self.resolve_bucket_profile(dataset)? else {
            return Ok((app_meta.to_vec(), None));
        };
        let receipt = self.fabric.write_bytes_for_profile(bytes, &profile)?;
        let mut meta = match existing_meta {
            Some(m) => m,
            None => object_meta::ObjectMeta {
                checksums: Default::default(),
                content_encoding: None,
                content_type: "application/octet-stream".to_owned(),
                etag: format!("v1-{}", &receipt.verified_checksum[..16]),
                metadata: Default::default(),
                modified: model::time::now_secs(),
                sse_kms: None,
                storage_profile: None,
                version: object_meta::S3_METADATA_VERSION,
            },
        };
        meta.storage_profile = Some(crate::lifecycle::effective_storage_from_receipt(
            &receipt, &profile, None,
        ));
        let encoded = object_meta::encode(&meta)?;
        Ok((encoded, Some(receipt.slab_id)))
    }

    fn rollback_slab(&self, slab_id: Option<SlabId>) {
        if let Some(id) = slab_id {
            let _ = self.fabric.delete_profile_slab_shards(id);
        }
    }
}

/// Object namespace scope served by a [`MicroStoreObjectRouter`] instance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MicroStoreObjectScope {
    /// Ordinary tenant user buckets (`"user"`).
    User,
    /// Tenant-scoped protocol objects co-located on the bucket's `DatasetId`
    /// (e.g. `"s3-parts"`, `"web-multipart-parts"`).
    TenantProtocol(String),
    /// System-scoped protocol objects (e.g. `"registry"` on [`DatasetId::SYSTEM`]).
    Protocol(String),
}

/// Routes `:7000` object requests across healthy [`MicroStoreShard`]s by [`DatasetId`],
/// preserving zero-copy [`ObjectCloning`], [`ObjectPublication`], and [`VerifiedFrameSource`].
///
/// All scopes backed by the same [`MicroStoreRouter`] advertise an identical node-wide
/// `domain_id()`, and because `tenant:s3-parts` and `user` route by the exact same bucket
/// [`DatasetId`], multipart parts and finalized objects ALWAYS co-locate on the same
/// [`MicroStoreShard`] for 100% zero-copy `compose_objects` / `put_composed_once` / `clone_object`.
pub struct MicroStoreObjectRouter {
    router: Arc<MicroStoreRouter>,
    scope: MicroStoreObjectScope,
    domain_id: [u8; 16],
    profile_enforcer: Option<ObjectProfileEnforcer>,
}

impl MicroStoreObjectRouter {
    /// Create a router for `"user"` bucket objects.
    pub fn new(router: Arc<MicroStoreRouter>) -> Self {
        let domain_id = router.shards().first().map_or([0; 16], |s| s.store_id());
        Self {
            router,
            scope: MicroStoreObjectScope::User,
            domain_id,
            profile_enforcer: None,
        }
    }

    /// Attach controller-synced storage profile enforcement for `"user"` bucket writes.
    pub fn with_storage_profiles(
        mut self,
        catalog: Arc<dyn Directory>,
        profiles: Arc<crate::lifecycle::StorageProfileRegistry>,
        fabric: Arc<replication::SlabFabric>,
    ) -> Self {
        if self.scope == MicroStoreObjectScope::User {
            self.profile_enforcer = Some(ObjectProfileEnforcer {
                catalog,
                profiles,
                fabric,
            });
        }
        self
    }

    /// Create a router for tenant-scoped protocol objects (e.g. `"s3-parts"`, `"web-multipart-parts"`).
    pub fn tenant_protocol(
        router: Arc<MicroStoreRouter>,
        scope: impl Into<String>,
    ) -> Result<Self> {
        let scope_name = scope.into();
        if let Some(first) = router.shards().first() {
            let _ = first.tenant_protocol_objects(&scope_name)?;
        }
        let domain_id = router.shards().first().map_or([0; 16], |s| s.store_id());
        Ok(Self {
            router,
            scope: MicroStoreObjectScope::TenantProtocol(scope_name),
            domain_id,
            profile_enforcer: None,
        })
    }

    /// Create a router for system-scoped protocol objects (e.g. `"registry"`).
    pub fn protocol(router: Arc<MicroStoreRouter>, scope: impl Into<String>) -> Result<Self> {
        let scope_name = scope.into();
        if let Some(first) = router.shards().first() {
            let _ = Self::system_service(first, &scope_name)?;
        }
        let domain_id = router.shards().first().map_or([0; 16], |s| s.store_id());
        Ok(Self {
            router,
            scope: MicroStoreObjectScope::Protocol(scope_name),
            domain_id,
            profile_enforcer: None,
        })
    }

    fn resolve_shard(&self, dataset: DatasetId) -> Result<Arc<MicroStoreShard>> {
        self.router.shard_for_dataset_healthy(dataset)
    }

    fn resolve_shard_for_write(&self, dataset: DatasetId) -> Result<Arc<MicroStoreShard>> {
        self.router.pin_dataset_healthy(dataset)
    }

    fn system_service(shard: &MicroStoreShard, scope: &str) -> Result<Arc<dyn ObjectService>> {
        match scope {
            "registry" => shard
                .runtime()
                .approved_protocol_objects(scope, contracts::registry::check_object_write),
            _ => shard.protocol_objects(scope),
        }
    }

    fn resolve_service(&self, shard: &MicroStoreShard) -> Result<Arc<dyn ObjectService>> {
        match &self.scope {
            MicroStoreObjectScope::User => Ok(shard.user_objects()),
            MicroStoreObjectScope::TenantProtocol(scope) => shard.tenant_protocol_objects(scope),
            MicroStoreObjectScope::Protocol(scope) => Self::system_service(shard, scope),
        }
    }

    fn resolve(&self, dataset: DatasetId) -> Result<Arc<dyn ObjectService>> {
        let shard = self.resolve_shard(dataset)?;
        self.resolve_service(&shard)
    }

    fn resolve_for_write(&self, dataset: DatasetId) -> Result<Arc<dyn ObjectService>> {
        let shard = self.resolve_shard_for_write(dataset)?;
        self.resolve_service(&shard)
    }

    fn validate_domain(
        &self,
        domain: [u8; 16],
        shard_domain: [u8; 16],
        msg: &'static str,
    ) -> Result<()> {
        if domain == [0; 16] || (domain != self.domain_id && domain != shard_domain) {
            return Err(Error::InvalidArgument(msg.into()));
        }
        Ok(())
    }
}

impl ObjectService for MicroStoreObjectRouter {
    fn merge_object(&self, request: contracts::branch_merge::ObjectMerge<'_>) -> Result<()> {
        let service = match request.receipt {
            Some(_) => self.resolve_for_write(request.dataset)?,
            None => self.resolve(request.dataset)?,
        };
        service.merge_object(request)
    }

    fn open_read(&self, dataset: DatasetId, key: &str) -> Option<Result<ReadReply>> {
        Some(
            self.resolve(dataset)
                .and_then(|svc| match svc.open_read(dataset, key) {
                    Some(r) => r,
                    None => Err(Error::NotFound),
                }),
        )
    }

    fn verified_frames(&self, object: &ObjectInfo) -> Option<&dyn VerifiedFrameSource> {
        self.resolve(object.dataset_id)
            .ok()?
            .verified_frames(object)
            .map(|_| self as &dyn VerifiedFrameSource)
    }

    fn cloning(&self) -> Option<&dyn ObjectCloning> {
        Some(self)
    }

    fn publication(&self) -> Option<&dyn ObjectPublication> {
        Some(self)
    }

    fn prepare_put(
        self: Arc<Self>,
        dataset: DatasetId,
        key: &str,
        bytes: usize,
    ) -> Result<Option<PutPreparation>> {
        self.resolve_for_write(dataset)?
            .prepare_put(dataset, key, bytes)
    }

    fn head_object(&self, dataset: DatasetId, key: &str) -> Result<ObjectInfo> {
        self.resolve(dataset)?.head_object(dataset, key)
    }

    fn put_object(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &mut dyn Read,
        condition: ObjectCondition,
        app_meta: &[u8],
    ) -> Result<model::PutOutcome> {
        if let Some(enforcer) = &self.profile_enforcer
            && enforcer.resolve_bucket_profile(dataset)?.is_some()
        {
            let mut buf = Vec::new();
            input.read_to_end(&mut buf)?;
            let (meta_bytes, staged_slab) = enforcer.apply_for_write(dataset, &buf, app_meta)?;
            let res = self.resolve_for_write(dataset)?.put_object_bytes(
                dataset,
                key,
                &buf,
                condition,
                &meta_bytes,
            );
            if res.is_err() {
                enforcer.rollback_slab(staged_slab);
            }
            return res;
        }
        self.resolve_for_write(dataset)?
            .put_object(dataset, key, input, condition, app_meta)
    }

    fn put_object_bytes(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &[u8],
        condition: ObjectCondition,
        app_meta: &[u8],
    ) -> Result<model::PutOutcome> {
        if let Some(enforcer) = &self.profile_enforcer {
            let (meta_bytes, staged_slab) = enforcer.apply_for_write(dataset, input, app_meta)?;
            let res = self.resolve_for_write(dataset)?.put_object_bytes(
                dataset,
                key,
                input,
                condition,
                &meta_bytes,
            );
            if res.is_err() {
                enforcer.rollback_slab(staged_slab);
            }
            return res;
        }
        self.resolve_for_write(dataset)?
            .put_object_bytes(dataset, key, input, condition, app_meta)
    }

    fn put_verified_buffered(
        &self,
        dataset: DatasetId,
        key: &str,
        input: VerifiedBufferedPut,
        condition: ObjectCondition,
        app_meta: &[u8],
    ) -> Result<model::PutOutcome> {
        if let Some(enforcer) = &self.profile_enforcer {
            let (meta_bytes, staged_slab) =
                enforcer.apply_for_write(dataset, input.as_slice(), app_meta)?;
            let res = self.resolve_for_write(dataset)?.put_verified_buffered(
                dataset,
                key,
                input,
                condition,
                &meta_bytes,
            );
            if res.is_err() {
                enforcer.rollback_slab(staged_slab);
            }
            return res;
        }
        self.resolve_for_write(dataset)?
            .put_verified_buffered(dataset, key, input, condition, app_meta)
    }

    fn get_range(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        self.resolve(object.dataset_id)?
            .get_range(object, offset, length, output)
    }

    fn delete_object(
        &self,
        dataset: DatasetId,
        key: &str,
        condition: ObjectCondition,
    ) -> Result<()> {
        self.resolve(dataset)?
            .delete_object(dataset, key, condition)
    }

    fn list_objects(
        &self,
        dataset: DatasetId,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<ObjectPage> {
        self.resolve(dataset)?
            .list_objects(dataset, prefix, after, limit)
    }

    fn rename_object(&self, dataset: DatasetId, source: &str, destination: &str) -> Result<()> {
        self.resolve_for_write(dataset)?
            .rename_object(dataset, source, destination)
    }
}

impl VerifiedFrameSource for MicroStoreObjectRouter {
    fn get_range_frames(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        sink: &mut dyn FrameSink,
    ) -> Result<()> {
        let svc = self.resolve(object.dataset_id)?;
        if let Some(source) = svc.verified_frames(object) {
            source.get_range_frames(object, offset, length, sink)
        } else {
            let mut copy = CopyWriter(sink);
            svc.get_range(object, offset, length, &mut copy)
        }
    }
}

impl ObjectCloning for MicroStoreObjectRouter {
    fn domain_id(&self) -> [u8; 16] {
        self.domain_id
    }

    fn max_bytes(&self) -> u64 {
        self.router
            .healthy_shards()
            .iter()
            .filter_map(|shard| self.resolve_service(shard).ok())
            .filter_map(|svc| svc.cloning().map(|c| c.max_bytes()))
            .min()
            .unwrap_or(u64::MAX)
    }

    fn clone_object(
        &self,
        domain: [u8; 16],
        source: &ObjectInfo,
        target: &str,
        condition: ObjectCondition,
        application_metadata: &[u8],
    ) -> Result<ObjectInfo> {
        let svc = self.resolve_for_write(source.dataset_id)?;
        if let Some(enforcer) = &self.profile_enforcer
            && enforcer
                .resolve_bucket_profile(source.dataset_id)?
                .is_some()
        {
            let mut buf = Vec::with_capacity(source.size as usize);
            svc.get_range(source, 0, source.size, &mut buf)?;
            let (meta_bytes, staged_slab) =
                enforcer.apply_for_write(source.dataset_id, &buf, application_metadata)?;
            let res = svc.put_object_bytes(source.dataset_id, target, &buf, condition, &meta_bytes);
            return match res {
                Ok(
                    model::PutOutcome::Committed { info, .. }
                    | model::PutOutcome::Replayed { info }
                    | model::PutOutcome::Forwarded { info },
                ) => Ok(info),
                Err(err) => {
                    enforcer.rollback_slab(staged_slab);
                    Err(err)
                }
            };
        }
        let cloner = svc
            .cloning()
            .ok_or_else(|| Error::InvalidArgument("clone receiver unavailable".into()))?;
        let shard_domain = cloner.domain_id();
        self.validate_domain(domain, shard_domain, "native clone domain differs")?;
        cloner.clone_object(
            shard_domain,
            source,
            target,
            condition,
            application_metadata,
        )
    }

    fn compose_objects(
        &self,
        domain: [u8; 16],
        sources: &[ObjectInfo],
        target: &str,
        condition: ObjectCondition,
        application_metadata: &[u8],
    ) -> Result<ObjectInfo> {
        let first = sources.first().ok_or_else(|| {
            Error::InvalidArgument("native compose requires at least one source".into())
        })?;
        let dataset = first.dataset_id;
        if sources.iter().any(|s| s.dataset_id != dataset) {
            return Err(Error::InvalidArgument(
                "native compose sources must share one dataset".into(),
            ));
        }
        let svc = self.resolve_for_write(dataset)?;
        if let Some(enforcer) = &self.profile_enforcer
            && enforcer.resolve_bucket_profile(dataset)?.is_some()
        {
            let mut buf = Vec::new();
            for src in sources {
                svc.get_range(src, 0, src.size, &mut buf)?;
            }
            let (meta_bytes, staged_slab) =
                enforcer.apply_for_write(dataset, &buf, application_metadata)?;
            let res = svc.put_object_bytes(dataset, target, &buf, condition, &meta_bytes);
            return match res {
                Ok(
                    model::PutOutcome::Committed { info, .. }
                    | model::PutOutcome::Replayed { info }
                    | model::PutOutcome::Forwarded { info },
                ) => Ok(info),
                Err(err) => {
                    enforcer.rollback_slab(staged_slab);
                    Err(err)
                }
            };
        }
        let cloner = svc
            .cloning()
            .ok_or_else(|| Error::InvalidArgument("clone receiver unavailable".into()))?;
        let shard_domain = cloner.domain_id();
        self.validate_domain(domain, shard_domain, "native compose domain differs")?;
        cloner.compose_objects(
            shard_domain,
            sources,
            target,
            condition,
            application_metadata,
        )
    }
}

impl ObjectPublication for MicroStoreObjectRouter {
    fn lookup_publication(&self, request: &PublicationRequest) -> Result<Option<ObjectInfo>> {
        self.resolve(request.dataset_id)?
            .publication()
            .ok_or_else(|| Error::InvalidArgument("publication receiver unavailable".into()))?
            .lookup_publication(request)
    }

    fn put_object_once(
        &self,
        request: &PublicationRequest,
        input: &mut dyn Read,
    ) -> Result<model::PutOutcome> {
        if let Some(enforcer) = &self.profile_enforcer
            && enforcer
                .resolve_bucket_profile(request.dataset_id)?
                .is_some()
        {
            let mut buf = Vec::new();
            input.read_to_end(&mut buf)?;
            let (meta_bytes, staged_slab) = enforcer.apply_for_write(
                request.dataset_id,
                &buf,
                &request.application_metadata,
            )?;
            let mut updated = request.clone();
            updated.application_metadata = meta_bytes;
            let res = self
                .resolve_for_write(request.dataset_id)?
                .publication()
                .ok_or_else(|| Error::InvalidArgument("publication receiver unavailable".into()))?
                .put_object_once(&updated, &mut std::io::Cursor::new(&buf));
            if res.is_err() {
                enforcer.rollback_slab(staged_slab);
            }
            return res;
        }
        self.resolve_for_write(request.dataset_id)?
            .publication()
            .ok_or_else(|| Error::InvalidArgument("publication receiver unavailable".into()))?
            .put_object_once(request, input)
    }

    fn put_composed_once(
        &self,
        request: &PublicationRequest,
        domain: [u8; 16],
        sources: &[ObjectInfo],
    ) -> Result<ObjectInfo> {
        if sources.iter().any(|s| s.dataset_id != request.dataset_id) {
            return Err(Error::InvalidArgument(
                "composed publication sources must match request dataset".into(),
            ));
        }
        let shard = self.resolve_shard_for_write(request.dataset_id)?;
        let svc = self.resolve_service(&shard)?;
        if let Some(enforcer) = &self.profile_enforcer
            && enforcer
                .resolve_bucket_profile(request.dataset_id)?
                .is_some()
        {
            let mut buf = Vec::new();
            for src in sources {
                svc.get_range(src, 0, src.size, &mut buf)?;
            }
            let (meta_bytes, staged_slab) = enforcer.apply_for_write(
                request.dataset_id,
                &buf,
                &request.application_metadata,
            )?;
            let mut updated = request.clone();
            updated.application_metadata = meta_bytes;
            let pub_svc = svc
                .publication()
                .ok_or_else(|| Error::InvalidArgument("publication receiver unavailable".into()))?;
            let res = pub_svc.put_object_once(&updated, &mut std::io::Cursor::new(&buf));
            return match res {
                Ok(
                    model::PutOutcome::Committed { info, .. }
                    | model::PutOutcome::Replayed { info }
                    | model::PutOutcome::Forwarded { info },
                ) => Ok(info),
                Err(err) => {
                    enforcer.rollback_slab(staged_slab);
                    Err(err)
                }
            };
        }
        let pub_svc = svc
            .publication()
            .ok_or_else(|| Error::InvalidArgument("publication receiver unavailable".into()))?;
        let shard_domain = svc.cloning().map_or(shard.store_id(), |c| c.domain_id());
        self.validate_domain(domain, shard_domain, "native compose domain differs")?;
        pub_svc.put_composed_once(request, shard_domain, sources)
    }
}
