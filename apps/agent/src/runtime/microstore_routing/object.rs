//! Multi-disk [`ObjectService`], [`ObjectCloning`], [`ObjectPublication`], and
//! [`VerifiedFrameSource`] router parameterized by object scope and sharded by [`DatasetId`].
#![forbid(unsafe_code)]

use crate::object_reader::BoundedSourcesReader;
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
use replication::slab::{active_profile_write_scope, with_profile_write_scope};
use std::{
    io::{Read, Write},
    sync::Arc,
};

struct ObjectProfileEnforcer {
    catalog: Arc<dyn Directory>,
    profiles: Arc<crate::lifecycle::StorageProfileRegistry>,
    fabric: Arc<replication::SlabFabric>,
}

fn push_unique<T: PartialEq>(dst: &mut Vec<T>, src: impl IntoIterator<Item = T>) {
    for item in src {
        if !dst.contains(&item) {
            dst.push(item);
        }
    }
}

#[derive(Clone, Copy)]
enum SourceOp<'a> {
    Write(&'a str, ObjectCondition, &'a [u8], bool),
    Publish(&'a PublicationRequest),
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

fn prepare_native_reuse(
    sources: &[ObjectInfo],
    profile: &contracts::ops::StorageProfile,
    transitioned_from: Option<&str>,
) -> Result<Option<(u64, Option<String>, object_meta::EffectiveObjectStorage)>> {
    let mut expected_bytes = 0u64;
    let mut slab_ids = Vec::new();
    let mut disk_ids = Vec::new();
    let mut shard_nodes = Vec::new();
    let mut shard_replicas = Vec::new();
    let mut write_quorum: Option<u8> = None;
    let mut single_verified = None;
    for (idx, src) in sources.iter().enumerate() {
        let Ok(Some(meta)) = object_meta::decode(&src.application_metadata) else {
            return Ok(None);
        };
        let Some(sp) = meta.storage_profile else {
            return Ok(None);
        };
        if sp.profile_id != profile.profile_id
            || sp.profile_revision != profile.revision
            || sp.disk_class != profile.disk_class
            || sp.tier_role != profile.tier_role.as_str()
            || sp.coding != profile.protection.coding_label()
            || !object_meta::has_consistent_storage_placement(src, &sp)
        {
            return Ok(None);
        }
        expected_bytes = expected_bytes
            .checked_add(src.size)
            .ok_or_else(|| Error::InvalidArgument("composed object size overflow".into()))?;
        if idx == 0 && sources.len() == 1 {
            single_verified = sp.verified_checksum;
        }
        if sp.write_quorum > 0 {
            write_quorum =
                Some(write_quorum.map_or(sp.write_quorum, |cur| cur.min(sp.write_quorum)));
        }
        push_unique(&mut slab_ids, sp.slab_ids);
        push_unique(&mut disk_ids, sp.disk_ids);
        push_unique(&mut shard_nodes, sp.shard_nodes);
        push_unique(&mut shard_replicas, sp.shard_replicas);
    }
    let effective = object_meta::EffectiveObjectStorage {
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
        transitioned_from_version: transitioned_from.map(str::to_owned),
        verified_checksum: None,
        write_quorum: write_quorum.unwrap_or(0),
    };
    Ok(Some((expected_bytes, single_verified, effective)))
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
            .map(|c| c.bucket_instance())
            .transpose()?;
        let Some(instance): Option<BucketInstance> = instance else {
            return Ok(None);
        };
        self.profiles.resolve_for_bucket(instance)
    }

    fn resolve_profile_for_write(
        &self,
        dataset: DatasetId,
        app_meta: &[u8],
    ) -> Result<Option<(contracts::ops::StorageProfile, Option<String>)>> {
        if let Some(sp) = object_meta::decode(app_meta)?.and_then(|m| m.storage_profile) {
            let profile = self
                .profiles
                .get(&sp.profile_id, Some(sp.profile_revision))?;
            return Ok(Some((profile, sp.transitioned_from_version)));
        }
        Ok(self
            .resolve_bucket_profile(dataset)?
            .map(|profile| (profile, None)))
    }

    fn build_finalizer(
        expected_bytes: Option<u64>,
        expected_checksum: Option<String>,
        derive: impl Fn(&str, Option<&str>) -> object_meta::EffectiveObjectStorage
        + Send
        + Sync
        + 'static,
    ) -> Arc<object_meta::MetadataFinalizer> {
        Arc::new(move |input| {
            if expected_bytes.is_some_and(|want| input.logical_bytes != want) {
                return Err(Error::Corruption(
                    "profiled write payload length mismatch before publication".into(),
                ));
            }
            let actual_hex = model::hex::encode(&input.content_hash.0);
            if expected_checksum
                .as_deref()
                .is_some_and(|want| want != actual_hex)
            {
                return Err(Error::Corruption(
                    "profiled write source checksum mismatch before publication".into(),
                ));
            }
            let eff = derive(&actual_hex, expected_checksum.as_deref());
            apply_effective_storage(input.caller_metadata, &actual_hex, eff)
        })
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

    fn run_with_resolved_profile<R>(
        enforcer: &ObjectProfileEnforcer,
        profile: contracts::ops::StorageProfile,
        transitioned_from: Option<String>,
        expected_bytes: Option<u64>,
        expected_checksum: Option<String>,
        f: impl FnOnce() -> Result<R>,
    ) -> Result<R> {
        if active_profile_write_scope().is_some() {
            return f();
        }
        let scope = enforcer.fabric.prepare_profile_write_scope(&profile)?;
        let fin_scope = scope.clone();
        let finalizer = ObjectProfileEnforcer::build_finalizer(
            expected_bytes,
            expected_checksum,
            move |hex, _| {
                crate::lifecycle::effective_storage_from_plan(
                    &fin_scope.written_placements(),
                    &profile,
                    Some(hex.to_owned()),
                    transitioned_from.clone(),
                )
            },
        );
        with_profile_write_scope(scope, || object_meta::with_metadata_finalizer(finalizer, f))
    }

    fn run_with_profile<R>(
        &self,
        dataset: DatasetId,
        app_meta: &[u8],
        f: impl FnOnce() -> Result<R>,
    ) -> Result<R> {
        if active_profile_write_scope().is_some() {
            return f();
        }
        let Some(enforcer) = &self.profile_enforcer else {
            return f();
        };
        let Some((profile, transitioned_from)) =
            enforcer.resolve_profile_for_write(dataset, app_meta)?
        else {
            return f();
        };
        Self::run_with_resolved_profile(enforcer, profile, transitioned_from, None, None, f)
    }

    fn execute_source_write(
        &self,
        domain: [u8; 16],
        sources: &[ObjectInfo],
        op: SourceOp<'_>,
    ) -> Result<ObjectInfo> {
        let (dataset, app_meta, is_clone) = match op {
            SourceOp::Write(_, _, meta, true) => (sources[0].dataset_id, meta, true),
            SourceOp::Write(_, _, meta, false) => {
                let ds = sources.first().map(|s| s.dataset_id).ok_or_else(|| {
                    Error::InvalidArgument("native compose requires at least one source".into())
                })?;
                if sources.iter().any(|s| s.dataset_id != ds) {
                    return Err(Error::InvalidArgument(
                        "native compose sources must share one dataset".into(),
                    ));
                }
                (ds, meta, false)
            }
            SourceOp::Publish(req) => {
                if sources.is_empty() {
                    return Err(Error::InvalidArgument(
                        "native compose requires at least one source".into(),
                    ));
                }
                if sources.iter().any(|s| s.dataset_id != req.dataset_id) {
                    return Err(Error::InvalidArgument(
                        "composed publication sources must match request dataset".into(),
                    ));
                }
                (req.dataset_id, req.application_metadata.as_slice(), false)
            }
        };
        let shard = self.resolve_shard_for_write(dataset)?;
        let svc = self.resolve_service(&shard)?;
        let (cloner, pub_svc, shard_domain) = match op {
            SourceOp::Write(..) => {
                let c = svc
                    .cloning()
                    .ok_or_else(|| Error::InvalidArgument("clone receiver unavailable".into()))?;
                (Some(c), None, c.domain_id())
            }
            SourceOp::Publish(_) => {
                let p = svc.publication().ok_or_else(|| {
                    Error::InvalidArgument("publication receiver unavailable".into())
                })?;
                let d = svc.cloning().map_or(shard.store_id(), |c| c.domain_id());
                (None, Some(p), d)
            }
        };
        self.validate_domain(
            domain,
            shard_domain,
            if is_clone {
                "native clone domain differs"
            } else {
                "native compose domain differs"
            },
        )?;
        let run_native = || match (op, cloner, pub_svc) {
            (SourceOp::Write(t, c, m, true), Some(cl), _) => {
                cl.clone_object(shard_domain, &sources[0], t, c, m)
            }
            (SourceOp::Write(t, c, m, false), Some(cl), _) => {
                cl.compose_objects(shard_domain, sources, t, c, m)
            }
            (SourceOp::Publish(r), _, Some(p)) => p.put_composed_once(r, shard_domain, sources),
            _ => unreachable!(),
        };
        let Some(enforcer) = &self.profile_enforcer else {
            return run_native();
        };
        let Some((profile, transitioned_from)) =
            enforcer.resolve_profile_for_write(dataset, app_meta)?
        else {
            return run_native();
        };
        if let Some((expected_bytes, single_verified, base)) =
            prepare_native_reuse(sources, &profile, transitioned_from.as_deref())?
        {
            let fin = ObjectProfileEnforcer::build_finalizer(
                Some(expected_bytes),
                single_verified,
                move |_, sum| {
                    let mut eff = base.clone();
                    eff.verified_checksum = sum.map(str::to_owned);
                    eff
                },
            );
            return object_meta::with_metadata_finalizer(fin, run_native);
        }
        let expected_bytes = checked_total_size(sources)?;
        let expected_sum = (sources.len() == 1)
            .then(|| source_verified_flat_checksum(&sources[0]))
            .flatten();
        let mut reader = BoundedSourcesReader::new(svc.as_ref(), sources);
        Self::run_with_resolved_profile(
            enforcer,
            profile,
            transitioned_from,
            Some(expected_bytes),
            expected_sum,
            || match (op, pub_svc) {
                (SourceOp::Write(t, c, m, _), _) => svc.put_object(dataset, t, &mut reader, c, m),
                (SourceOp::Publish(r), Some(p)) => p.put_object_once(r, &mut reader),
                _ => unreachable!(),
            },
        )
        .map(|o| o.info().clone())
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
        self.run_with_profile(dataset, app_meta, || {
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
        self.run_with_profile(dataset, app_meta, || {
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
        self.run_with_profile(dataset, app_meta, || {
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
        self.execute_source_write(
            domain,
            std::slice::from_ref(source),
            SourceOp::Write(target, condition, application_metadata, true),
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
        self.execute_source_write(
            domain,
            sources,
            SourceOp::Write(target, condition, application_metadata, false),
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
        if let Some(existing) = self.lookup_publication(request)? {
            return Ok(model::PutOutcome::Replayed {
                info: existing.replayed(),
            });
        }
        let svc = self.resolve_for_write(request.dataset_id)?;
        let pub_svc = svc
            .publication()
            .ok_or_else(|| Error::InvalidArgument("publication receiver unavailable".into()))?;
        self.run_with_profile(request.dataset_id, &request.application_metadata, || {
            pub_svc.put_object_once(request, input)
        })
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
        self.execute_source_write(domain, sources, SourceOp::Publish(request))
    }
}
