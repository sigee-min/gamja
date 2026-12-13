//! Multi-disk [`ObjectService`], [`ObjectCloning`], [`ObjectPublication`], and
//! [`VerifiedFrameSource`] router parameterized by object scope and sharded by [`DatasetId`].
#![forbid(unsafe_code)]

use contracts::{
    ObjectCloning, ObjectPublication, ObjectService,
    frames::{CopyWriter, FrameSink, VerifiedFrameSource},
    puts::{PutPreparation, VerifiedBufferedPut},
    shard::ReadReply,
};
use model::{
    DatasetId, Error, ObjectCondition, ObjectInfo, ObjectPage, PublicationRequest, Result,
};
use pool::{MicroStoreRouter, MicroStoreShard};
use std::{
    io::{Read, Write},
    sync::Arc,
};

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
}

impl MicroStoreObjectRouter {
    /// Create a router for `"user"` bucket objects.
    pub fn new(router: Arc<MicroStoreRouter>) -> Self {
        let domain_id = router.shards().first().map_or([0; 16], |s| s.store_id());
        Self {
            router,
            scope: MicroStoreObjectScope::User,
            domain_id,
        }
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
        let pub_svc = svc
            .publication()
            .ok_or_else(|| Error::InvalidArgument("publication receiver unavailable".into()))?;
        let shard_domain = svc.cloning().map_or(shard.store_id(), |c| c.domain_id());
        self.validate_domain(domain, shard_domain, "native compose domain differs")?;
        pub_svc.put_composed_once(request, shard_domain, sources)
    }
}
