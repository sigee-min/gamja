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
};
use model::{
    ChunkId, DatasetId, Error, ObjectCondition, ObjectInfo, ObjectPage, PublicationRequest, Result,
};
use pool::{MicroStoreRouter, MicroStoreShard};
use replication::slab::{ProfileWriteScope, active_profile_write_scope, with_profile_write_scope};
use std::{
    io::{Read, Write},
    sync::Arc,
};

/// Bounded window size used when stream-copying across differing storage profiles.
const PROFILE_COPY_WINDOW_BYTES: usize = 1024 * 1024;

type ResolvedWriteProfile = (
    contracts::ops::StorageProfile,
    Option<object_meta::ObjectMeta>,
    Option<String>,
);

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

    fn resolve_profile_for_write(
        &self,
        dataset: DatasetId,
        app_meta: &[u8],
    ) -> Result<Option<ResolvedWriteProfile>> {
        let existing_meta = object_meta::decode(app_meta)?;
        if let Some(sp) = existing_meta
            .as_ref()
            .and_then(|m| m.storage_profile.as_ref())
        {
            let profile = self
                .profiles
                .get(&sp.profile_id, Some(sp.profile_revision))?;
            let transitioned_from = sp.transitioned_from_version.clone();
            return Ok(Some((profile, existing_meta, transitioned_from)));
        }
        let Some(profile) = self.resolve_bucket_profile(dataset)? else {
            return Ok(None);
        };
        Ok(Some((profile, existing_meta, None)))
    }

    /// Pre-allocate a profile-isolated slab scope and encode matching `EffectiveObjectStorage`
    /// metadata so the underlying `ObjectService` writes each object version physically ONCE
    /// directly onto the profile-selected slab(s).
    fn prepare_write(
        &self,
        dataset: DatasetId,
        app_meta: &[u8],
        known_empty: bool,
        verified_checksum: Option<String>,
    ) -> Result<(Option<ProfileWriteScope>, Vec<u8>)> {
        let Some((profile, existing_meta, transitioned_from)) =
            self.resolve_profile_for_write(dataset, app_meta)?
        else {
            return Ok((None, app_meta.to_vec()));
        };
        let scope = self.fabric.prepare_profile_write_scope(&profile)?;
        let plan = scope.initial_plan();
        let slab_ids = if known_empty {
            Vec::new()
        } else {
            vec![scope.initial_slab_id().0]
        };
        let effective = crate::lifecycle::effective_storage_from_plan(
            &plan,
            slab_ids,
            &profile,
            verified_checksum.clone(),
            transitioned_from,
        );
        let mut meta = match existing_meta {
            Some(m) => m,
            None => object_meta::ObjectMeta {
                checksums: Default::default(),
                content_encoding: None,
                content_type: "application/octet-stream".to_owned(),
                etag: verified_checksum
                    .as_deref()
                    .map(|s| format!("v1-{}", &s[..s.len().min(16)]))
                    .unwrap_or_default(),
                metadata: Default::default(),
                modified: model::time::now_secs(),
                sse_kms: None,
                storage_profile: None,
                version: object_meta::S3_METADATA_VERSION,
            },
        };
        meta.storage_profile = Some(effective);
        let encoded = object_meta::encode(&meta)?;
        Ok((Some(scope), encoded))
    }
}

fn object_matches_profile(obj: &ObjectInfo, profile: &contracts::ops::StorageProfile) -> bool {
    let Ok(Some(meta)) = object_meta::decode(&obj.application_metadata) else {
        return false;
    };
    let Some(sp) = meta.storage_profile else {
        return false;
    };
    sp.profile_id == profile.profile_id
        && sp.profile_revision == profile.revision
        && sp.disk_class == profile.disk_class
        && sp.tier_role == profile.tier_role.as_str()
        && sp.coding == profile.protection.coding_label()
        && (!sp.slab_ids.is_empty() || obj.size == 0)
}

/// Bounded streaming `Read` adapter over one or more `ObjectService` source ranges.
/// Holds at most [`PROFILE_COPY_WINDOW_BYTES`] in memory regardless of total object/part size.
struct BoundedSourcesReader<'a> {
    svc: &'a dyn ObjectService,
    sources: &'a [ObjectInfo],
    source_idx: usize,
    source_offset: u64,
    buf: Vec<u8>,
    buf_pos: usize,
}

impl<'a> BoundedSourcesReader<'a> {
    fn new(svc: &'a dyn ObjectService, sources: &'a [ObjectInfo]) -> Self {
        Self {
            svc,
            sources,
            source_idx: 0,
            source_offset: 0,
            buf: Vec::new(),
            buf_pos: 0,
        }
    }

    fn refill(&mut self) -> std::io::Result<usize> {
        self.buf.clear();
        self.buf_pos = 0;
        while self.source_idx < self.sources.len() {
            let src = &self.sources[self.source_idx];
            let remaining = src.size.saturating_sub(self.source_offset);
            if remaining == 0 {
                self.source_idx += 1;
                self.source_offset = 0;
                continue;
            }
            let chunk_len = remaining.min(PROFILE_COPY_WINDOW_BYTES as u64);
            self.buf.reserve(chunk_len as usize);
            self.svc
                .get_range(src, self.source_offset, chunk_len, &mut self.buf)
                .map_err(std::io::Error::other)?;
            self.source_offset = self.source_offset.saturating_add(self.buf.len() as u64);
            return Ok(self.buf.len());
        }
        Ok(0)
    }
}

impl Read for BoundedSourcesReader<'_> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        if self.buf_pos >= self.buf.len() && self.refill()? == 0 {
            return Ok(0);
        }
        let n = (self.buf.len() - self.buf_pos).min(out.len());
        out[..n].copy_from_slice(&self.buf[self.buf_pos..self.buf_pos + n]);
        self.buf_pos += n;
        Ok(n)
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

    fn run_with_profile<R>(
        &self,
        dataset: DatasetId,
        app_meta: &[u8],
        known_empty: bool,
        verified_checksum: Option<String>,
        f: impl FnOnce(&[u8]) -> Result<R>,
    ) -> Result<R> {
        if active_profile_write_scope().is_some() {
            return f(app_meta);
        }
        let Some(enforcer) = &self.profile_enforcer else {
            return f(app_meta);
        };
        let (scope, meta_bytes) =
            enforcer.prepare_write(dataset, app_meta, known_empty, verified_checksum)?;
        match scope {
            Some(scope) => with_profile_write_scope(scope, || f(&meta_bytes)),
            None => f(&meta_bytes),
        }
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
        let svc = self.resolve_for_write(dataset)?;
        self.run_with_profile(dataset, app_meta, false, None, |meta| {
            svc.put_object(dataset, key, input, condition, meta)
        })
    }

    fn put_object_bytes(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &[u8],
        condition: ObjectCondition,
        app_meta: &[u8],
    ) -> Result<model::PutOutcome> {
        let svc = self.resolve_for_write(dataset)?;
        let checksum = if self.profile_enforcer.is_some() {
            Some(model::hex::encode(&ChunkId::from_bytes(input).0))
        } else {
            None
        };
        self.run_with_profile(dataset, app_meta, input.is_empty(), checksum, |meta| {
            svc.put_object_bytes(dataset, key, input, condition, meta)
        })
    }

    fn put_verified_buffered(
        &self,
        dataset: DatasetId,
        key: &str,
        input: VerifiedBufferedPut,
        condition: ObjectCondition,
        app_meta: &[u8],
    ) -> Result<model::PutOutcome> {
        let svc = self.resolve_for_write(dataset)?;
        let empty = input.as_slice().is_empty();
        let checksum = if self.profile_enforcer.is_some() {
            Some(model::hex::encode(&ChunkId::from_bytes(input.as_slice()).0))
        } else {
            None
        };
        self.run_with_profile(dataset, app_meta, empty, checksum, |meta| {
            svc.put_verified_buffered(dataset, key, input, condition, meta)
        })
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
            && let Some((profile, _, _)) =
                enforcer.resolve_profile_for_write(source.dataset_id, application_metadata)?
            && !object_matches_profile(source, &profile)
        {
            let sources = std::slice::from_ref(source);
            let mut reader = BoundedSourcesReader::new(svc.as_ref(), sources);
            return self
                .run_with_profile(
                    source.dataset_id,
                    application_metadata,
                    source.size == 0,
                    None,
                    |meta| svc.put_object(source.dataset_id, target, &mut reader, condition, meta),
                )
                .map(|o| o.info().clone());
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
            && let Some((profile, _, _)) =
                enforcer.resolve_profile_for_write(dataset, application_metadata)?
            && !sources.iter().all(|s| object_matches_profile(s, &profile))
        {
            let total_empty = sources.iter().all(|s| s.size == 0);
            let mut reader = BoundedSourcesReader::new(svc.as_ref(), sources);
            return self
                .run_with_profile(dataset, application_metadata, total_empty, None, |meta| {
                    svc.put_object(dataset, target, &mut reader, condition, meta)
                })
                .map(|o| o.info().clone());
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
        let svc = self.resolve_for_write(request.dataset_id)?;
        let pub_svc = svc
            .publication()
            .ok_or_else(|| Error::InvalidArgument("publication receiver unavailable".into()))?;
        self.run_with_profile(
            request.dataset_id,
            &request.application_metadata,
            false,
            None,
            |meta| {
                let mut updated = request.clone();
                updated.application_metadata = meta.to_vec();
                pub_svc.put_object_once(&updated, input)
            },
        )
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
            && let Some((profile, _, _)) = enforcer
                .resolve_profile_for_write(request.dataset_id, &request.application_metadata)?
            && !sources.iter().all(|s| object_matches_profile(s, &profile))
        {
            let total_empty = sources.iter().all(|s| s.size == 0);
            let mut reader = BoundedSourcesReader::new(svc.as_ref(), sources);
            let pub_svc = svc
                .publication()
                .ok_or_else(|| Error::InvalidArgument("publication receiver unavailable".into()))?;
            return self
                .run_with_profile(
                    request.dataset_id,
                    &request.application_metadata,
                    total_empty,
                    None,
                    |meta| {
                        let mut updated = request.clone();
                        updated.application_metadata = meta.to_vec();
                        pub_svc.put_object_once(&updated, &mut reader)
                    },
                )
                .map(|o| o.info().clone());
        }
        let pub_svc = svc
            .publication()
            .ok_or_else(|| Error::InvalidArgument("publication receiver unavailable".into()))?;
        let shard_domain = svc.cloning().map_or(shard.store_id(), |c| c.domain_id());
        self.validate_domain(domain, shard_domain, "native compose domain differs")?;
        pub_svc.put_composed_once(request, shard_domain, sources)
    }
}
