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
    DatasetId, Error, ObjectCondition, ObjectInfo, ObjectPage, PublicationRequest, Result,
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

fn apply_effective_storage(
    caller_metadata: &[u8],
    content_hash_hex: &str,
    effective: object_meta::EffectiveObjectStorage,
) -> Result<Vec<u8>> {
    let mut meta = match object_meta::decode(caller_metadata)? {
        Some(m) => m,
        None => object_meta::ObjectMeta {
            checksums: Default::default(),
            content_encoding: None,
            content_type: "application/octet-stream".to_owned(),
            etag: format!("v1-{}", &content_hash_hex[..content_hash_hex.len().min(16)]),
            metadata: Default::default(),
            modified: model::time::now_secs(),
            sse_kms: None,
            storage_profile: None,
            version: object_meta::S3_METADATA_VERSION,
        },
    };
    meta.storage_profile = Some(effective);
    object_meta::encode(&meta)
}

fn source_verified_flat_checksum(source: &ObjectInfo) -> Option<String> {
    object_meta::decode(&source.application_metadata)
        .ok()
        .flatten()
        .and_then(|m| m.storage_profile)
        .and_then(|sp| sp.verified_checksum)
}

fn checked_total_size(sources: &[ObjectInfo]) -> Result<u64> {
    sources.iter().try_fold(0u64, |acc, s| {
        acc.checked_add(s.size)
            .ok_or_else(|| Error::InvalidArgument("composed object size overflow".into()))
    })
}

fn merged_effective_storage_from_sources(
    sources: &[ObjectInfo],
    profile: &contracts::ops::StorageProfile,
    transitioned_from: Option<String>,
) -> Result<object_meta::EffectiveObjectStorage> {
    let mut slab_ids = Vec::new();
    let mut disk_ids = Vec::new();
    let mut shard_nodes = Vec::new();
    let mut shard_replicas = Vec::new();
    let mut write_quorum: Option<u8> = None;
    for src in sources {
        let Some(sp) =
            object_meta::decode(&src.application_metadata)?.and_then(|m| m.storage_profile)
        else {
            continue;
        };
        for sid in sp.slab_ids {
            if !slab_ids.contains(&sid) {
                slab_ids.push(sid);
            }
        }
        if sp.write_quorum > 0 {
            write_quorum =
                Some(write_quorum.map_or(sp.write_quorum, |cur| cur.min(sp.write_quorum)));
        }
        for id in sp.disk_ids {
            if !disk_ids.contains(&id) {
                disk_ids.push(id);
            }
        }
        for node in sp.shard_nodes {
            if !shard_nodes.contains(&node) {
                shard_nodes.push(node);
            }
        }
        for rep in sp.shard_replicas {
            if !shard_replicas.contains(&rep) {
                shard_replicas.push(rep);
            }
        }
    }
    Ok(object_meta::EffectiveObjectStorage {
        coding: profile.protection.coding_label(),
        disk_class: profile.disk_class.clone(),
        disk_ids,
        profile_id: profile.profile_id.clone(),
        profile_revision: profile.revision,
        rf1_risk_ack: profile.is_explicit_cold_rf1(),
        shard_nodes,
        shard_replicas,
        slab_ids,
        tier_role: profile.tier_role.as_str().to_owned(),
        transitioned_from_version: transitioned_from,
        verified_checksum: None,
        write_quorum: write_quorum.unwrap_or(0),
    })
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

    fn build_scope_finalizer(
        scope: ProfileWriteScope,
        profile: contracts::ops::StorageProfile,
        transitioned_from: Option<String>,
        expected_bytes: Option<u64>,
        expected_checksum: Option<String>,
    ) -> Arc<object_meta::MetadataFinalizer> {
        Arc::new(move |input| {
            if let Some(want) = expected_bytes
                && input.logical_bytes != want
            {
                return Err(Error::Corruption(
                    "profiled write payload length mismatch before publication".into(),
                ));
            }
            let actual_hex = model::hex::encode(&input.content_hash.0);
            if let Some(ref want) = expected_checksum
                && want != &actual_hex
            {
                return Err(Error::Corruption(
                    "profiled write source checksum mismatch before publication".into(),
                ));
            }
            let effective = crate::lifecycle::effective_storage_from_plan(
                &scope.written_placements(),
                &profile,
                Some(actual_hex.clone()),
                transitioned_from.clone(),
            );
            apply_effective_storage(input.caller_metadata, &actual_hex, effective)
        })
    }

    fn build_native_reuse_finalizer(
        sources: &[ObjectInfo],
        profile: contracts::ops::StorageProfile,
        transitioned_from: Option<String>,
    ) -> Result<Arc<object_meta::MetadataFinalizer>> {
        let expected_bytes = checked_total_size(sources)?;
        let base_effective =
            merged_effective_storage_from_sources(sources, &profile, transitioned_from)?;
        let single_verified = if sources.len() == 1 {
            source_verified_flat_checksum(&sources[0])
        } else {
            None
        };
        Ok(Arc::new(move |input| {
            if input.logical_bytes != expected_bytes {
                return Err(Error::Corruption(
                    "native clone/compose payload length mismatch before publication".into(),
                ));
            }
            let actual_hex = model::hex::encode(&input.content_hash.0);
            let mut effective = base_effective.clone();
            if let Some(ref src_sum) = single_verified {
                if src_sum != &actual_hex {
                    return Err(Error::Corruption(
                        "native clone source checksum mismatch before publication".into(),
                    ));
                }
                effective.verified_checksum = Some(src_sum.clone());
            }
            apply_effective_storage(input.caller_metadata, &actual_hex, effective)
        }))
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
        && object_meta::has_consistent_storage_placement(obj, &sp)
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

    fn run_with_profile_expecting<R>(
        &self,
        dataset: DatasetId,
        app_meta: &[u8],
        expected_bytes: Option<u64>,
        expected_checksum: Option<String>,
        f: impl FnOnce() -> Result<R>,
    ) -> Result<R> {
        if active_profile_write_scope().is_some() {
            return f();
        }
        let Some(enforcer) = &self.profile_enforcer else {
            return f();
        };
        let Some((profile, _, transitioned_from)) =
            enforcer.resolve_profile_for_write(dataset, app_meta)?
        else {
            return f();
        };
        let scope = enforcer.fabric.prepare_profile_write_scope(&profile)?;
        let finalizer = ObjectProfileEnforcer::build_scope_finalizer(
            scope.clone(),
            profile,
            transitioned_from,
            expected_bytes,
            expected_checksum,
        );
        with_profile_write_scope(scope, || object_meta::with_metadata_finalizer(finalizer, f))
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
        self.run_with_profile_expecting(dataset, app_meta, None, None, || {
            svc.put_object(dataset, key, input, condition, app_meta)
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
        self.run_with_profile_expecting(dataset, app_meta, None, None, || {
            svc.put_object_bytes(dataset, key, input, condition, app_meta)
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
        self.run_with_profile_expecting(dataset, app_meta, None, None, || {
            svc.put_verified_buffered(dataset, key, input, condition, app_meta)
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
        let cloner = svc
            .cloning()
            .ok_or_else(|| Error::InvalidArgument("clone receiver unavailable".into()))?;
        let shard_domain = cloner.domain_id();
        self.validate_domain(domain, shard_domain, "native clone domain differs")?;
        let native_finalizer = if let Some(enforcer) = &self.profile_enforcer
            && let Some((profile, _, transitioned_from)) =
                enforcer.resolve_profile_for_write(source.dataset_id, application_metadata)?
        {
            if !object_matches_profile(source, &profile) {
                let sources = std::slice::from_ref(source);
                let mut reader = BoundedSourcesReader::new(svc.as_ref(), sources);
                return self
                    .run_with_profile_expecting(
                        source.dataset_id,
                        application_metadata,
                        Some(source.size),
                        source_verified_flat_checksum(source),
                        || {
                            svc.put_object(
                                source.dataset_id,
                                target,
                                &mut reader,
                                condition,
                                application_metadata,
                            )
                        },
                    )
                    .map(|o| o.info().clone());
            }
            Some(ObjectProfileEnforcer::build_native_reuse_finalizer(
                std::slice::from_ref(source),
                profile,
                transitioned_from,
            )?)
        } else {
            None
        };
        match native_finalizer {
            Some(finalizer) => object_meta::with_metadata_finalizer(finalizer, || {
                cloner.clone_object(
                    shard_domain,
                    source,
                    target,
                    condition,
                    application_metadata,
                )
            }),
            None => cloner.clone_object(
                shard_domain,
                source,
                target,
                condition,
                application_metadata,
            ),
        }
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
        let native_finalizer = if let Some(enforcer) = &self.profile_enforcer
            && let Some((profile, _, transitioned_from)) =
                enforcer.resolve_profile_for_write(dataset, application_metadata)?
        {
            if !sources.iter().all(|s| object_matches_profile(s, &profile)) {
                let expected_bytes = checked_total_size(sources)?;
                let expected_sum = (sources.len() == 1)
                    .then(|| source_verified_flat_checksum(&sources[0]))
                    .flatten();
                let mut reader = BoundedSourcesReader::new(svc.as_ref(), sources);
                return self
                    .run_with_profile_expecting(
                        dataset,
                        application_metadata,
                        Some(expected_bytes),
                        expected_sum,
                        || {
                            svc.put_object(
                                dataset,
                                target,
                                &mut reader,
                                condition,
                                application_metadata,
                            )
                        },
                    )
                    .map(|o| o.info().clone());
            }
            Some(ObjectProfileEnforcer::build_native_reuse_finalizer(
                sources,
                profile,
                transitioned_from,
            )?)
        } else {
            None
        };
        match native_finalizer {
            Some(finalizer) => object_meta::with_metadata_finalizer(finalizer, || {
                cloner.compose_objects(
                    shard_domain,
                    sources,
                    target,
                    condition,
                    application_metadata,
                )
            }),
            None => cloner.compose_objects(
                shard_domain,
                sources,
                target,
                condition,
                application_metadata,
            ),
        }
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
        if let Some(existing) = self.lookup_publication(request)? {
            return Ok(model::PutOutcome::Replayed {
                info: existing.replayed(),
            });
        }
        let svc = self.resolve_for_write(request.dataset_id)?;
        let pub_svc = svc
            .publication()
            .ok_or_else(|| Error::InvalidArgument("publication receiver unavailable".into()))?;
        self.run_with_profile_expecting(
            request.dataset_id,
            &request.application_metadata,
            None,
            None,
            || pub_svc.put_object_once(request, input),
        )
    }

    fn put_composed_once(
        &self,
        request: &PublicationRequest,
        domain: [u8; 16],
        sources: &[ObjectInfo],
    ) -> Result<ObjectInfo> {
        if let Some(existing) = self.lookup_publication(request)? {
            return Ok(existing.replayed());
        }
        if sources.is_empty() {
            return Err(Error::InvalidArgument(
                "native compose requires at least one source".into(),
            ));
        }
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
        let native_finalizer = if let Some(enforcer) = &self.profile_enforcer
            && let Some((profile, _, transitioned_from)) = enforcer
                .resolve_profile_for_write(request.dataset_id, &request.application_metadata)?
        {
            if !sources.iter().all(|s| object_matches_profile(s, &profile)) {
                let expected_bytes = checked_total_size(sources)?;
                let expected_sum = (sources.len() == 1)
                    .then(|| source_verified_flat_checksum(&sources[0]))
                    .flatten();
                let mut reader = BoundedSourcesReader::new(svc.as_ref(), sources);
                return self
                    .run_with_profile_expecting(
                        request.dataset_id,
                        &request.application_metadata,
                        Some(expected_bytes),
                        expected_sum,
                        || pub_svc.put_object_once(request, &mut reader),
                    )
                    .map(|o| o.info().clone());
            }
            Some(ObjectProfileEnforcer::build_native_reuse_finalizer(
                sources,
                profile,
                transitioned_from,
            )?)
        } else {
            None
        };
        match native_finalizer {
            Some(finalizer) => object_meta::with_metadata_finalizer(finalizer, || {
                pub_svc.put_composed_once(request, shard_domain, sources)
            }),
            None => pub_svc.put_composed_once(request, shard_domain, sources),
        }
    }
}
