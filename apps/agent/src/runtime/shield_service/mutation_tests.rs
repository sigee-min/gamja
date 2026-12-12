//! Shield destructive-activity classification follows committed mutation outcomes, not
//! request conditions: creates and replays never feed the burst window, replacements do.

use super::super::{quota::AgentQuotaRuntime, shield::AgentShieldRuntime};
use crate::catalog::Catalog;
use contracts::{
    ObjectService,
    branch::{BranchId, BranchScope, BranchSelector, CreateBranchReq},
    containers::{Create, Directory, Kind as ContainerKind, UploadActivity},
    shield::ShieldPolicy,
    test_support::MemObjects,
};
use model::{
    ChunkId, DatasetId, ObjectCondition, ObjectInfo, ObjectMutation, PublicationRequest, Result,
};
use std::{io::Cursor, sync::Arc};

/// Above `pool::blob::MAX_SMALL_BYTES`, so the put streams through `Storage::put_object_committing`.
const STREAMING_BYTES: usize = (1 << 20) + 4096;
const SMALL_BYTES: usize = 64 * 1024;
/// Shared NFS root dataset served by the user router's shared-filesystem backend.
const SHARED_ROOT: DatasetId = DatasetId(20);

struct Fixture {
    _dir: tempfile::TempDir,
    _approval: crate::lifecycle::ApprovalWorkers,
    owner: Arc<pool::approval::Owner>,
    router: Arc<pool::MicroStoreRouter>,
    catalog: Arc<Catalog>,
    shield: Arc<AgentShieldRuntime>,
    dataset: DatasetId,
}

impl Fixture {
    fn open() -> Result<Self> {
        struct NoUploads;
        impl UploadActivity for NoUploads {
            fn has_pending(&self, _: DatasetId) -> Result<bool> {
                Ok(false)
            }
        }
        let dir = tempfile::tempdir()?;
        let image = dir.path().join("shield-mutation.img");
        drop(pool::Pool::create_image(
            &image,
            32 << 20,
            volume::Limits::default(),
        )?);
        let owner = Arc::new(pool::approval::Owner::open_for_serving(
            &[image],
            volume::Limits::default(),
        )?);
        let approval = crate::lifecycle::ApprovalWorkers::start(&[(owner.as_ref(), 2)])?;
        let router = Arc::new(pool::MicroStoreRouter::for_primary_owner(
            Arc::clone(&owner),
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        )?);
        let mut cfg: crate::AgentConfig = toml::from_str(&format!(
            "devices = []\n[nfs_root]\ndataset = {}\ncreate = true\n",
            SHARED_ROOT.0
        ))
        .unwrap();
        cfg.datasets.buckets_enabled = true;
        let catalog = Catalog::open(
            Arc::clone(&owner),
            Arc::clone(&router),
            &cfg,
            None,
            Arc::new(NoUploads),
        )?;
        let bucket = catalog.create(Create {
            kind: ContainerKind::Bucket,
            name: "finance".into(),
            read_only: false,
            uid: None,
            gid: None,
            mode: None,
            creation_token: None,
        })?;
        let shield = Arc::new(AgentShieldRuntime::new(
            "agent-mutation",
            Arc::clone(&router),
            Arc::clone(&catalog),
        ));
        // Two destructive high-entropy writes in one window raise exactly one alert.
        shield.detector().update_policy(ShieldPolicy {
            min_burst_ops: 2,
            min_burst_bytes: 1,
            auto_quarantine_principal: false,
            ..ShieldPolicy::default()
        })?;
        Ok(Self {
            _dir: dir,
            _approval: approval,
            owner,
            router,
            catalog,
            shield,
            dataset: DatasetId(bucket.dataset),
        })
    }

    fn alerts(&self) -> u64 {
        self.shield.detector().suspected_alerts_total()
    }

    /// The serving user stack: Shield over quota over branch routing over catalog admission
    /// over the microstore and shared-filesystem routers.
    fn production_objects(&self) -> Result<Arc<dyn ObjectService>> {
        let quota = Arc::new(AgentQuotaRuntime::new(
            Arc::clone(&self.router),
            Arc::clone(&self.catalog),
        )?);
        let shared_root = self.owner.filesystem(SHARED_ROOT, true)?;
        let user = crate::runtime::start::build_user_object_router(
            &self.router,
            Some(&shared_root),
            &self.catalog,
            &quota,
        )?;
        Ok(self.shield.wrap_objects(user))
    }

    /// Burst windows are claimed only by writes that count as destructive.
    fn destructive_windows(&self) -> usize {
        self.shield.detector().active_slot_count()
    }
}

/// Incompressible deterministic bytes (splitmix64), so every write is high entropy.
fn noise(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed;
    let mut out = Vec::with_capacity(len + 8);
    while out.len() < len {
        state = state.wrapping_add(model::hash::SPLITMIX_GAMMA);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        out.extend_from_slice(&(z ^ (z >> 31)).to_le_bytes());
    }
    out.truncate(len);
    out
}

fn publication(dataset: DatasetId, key: &str, id: u8) -> PublicationRequest {
    PublicationRequest {
        dataset_id: dataset,
        key: key.to_owned(),
        request_id: ChunkId([id; 32]),
        signature: ChunkId([id.wrapping_add(0x80); 32]),
        condition: ObjectCondition::Any,
        application_metadata: Vec::new(),
    }
}

fn put(
    objects: &dyn ObjectService,
    dataset: DatasetId,
    key: &str,
    body: &[u8],
    condition: ObjectCondition,
) -> Result<ObjectInfo> {
    objects
        .put_object(dataset, key, &mut Cursor::new(body), condition, &[])
        .map(model::PutOutcome::into_info)
}

fn put_once(
    objects: &dyn ObjectService,
    request: &PublicationRequest,
    body: &[u8],
) -> Result<ObjectInfo> {
    objects
        .publication()
        .expect("user objects publish idempotently")
        .put_object_once(request, &mut Cursor::new(body))
        .map(model::PutOutcome::into_info)
}

#[test]
fn creates_and_replays_leave_destructive_counters_unchanged_while_replacements_count() -> Result<()>
{
    let fx = Fixture::open()?;
    let ds = fx.dataset;
    let objects = fx.shield.wrap_objects(fx.owner.user_objects());
    let objects = objects.as_ref();

    // Creates under every condition, through the approval journal, the streaming commit,
    // and an idempotent publication: none may enter a destructive burst window.
    let created = [
        put(
            objects,
            ds,
            "any-small",
            &noise(1, SMALL_BYTES),
            ObjectCondition::Any,
        )?,
        put(
            objects,
            ds,
            "missing-small",
            &noise(2, SMALL_BYTES),
            ObjectCondition::Missing,
        )?,
        put(
            objects,
            ds,
            "any-stream",
            &noise(3, STREAMING_BYTES),
            ObjectCondition::Any,
        )?,
        put_once(
            objects,
            &publication(ds, "once-fresh", 1),
            &noise(4, SMALL_BYTES),
        )?,
    ];
    for info in &created {
        assert_eq!(info.mutation, Some(ObjectMutation::Created), "{}", info.key);
    }
    let head = objects.head_object(ds, "any-small")?;
    assert_eq!(head.mutation, None, "reads report no mutation");
    assert_eq!((fx.destructive_windows(), fx.alerts()), (0, 0));

    // A replayed create commits nothing.
    let fresh_replay = put_once(
        objects,
        &publication(ds, "once-fresh", 1),
        &noise(4, SMALL_BYTES),
    )?;
    assert_eq!(fresh_replay.mutation, Some(ObjectMutation::Replayed));
    assert_eq!(fresh_replay, created[3]);
    assert_eq!((fx.destructive_windows(), fx.alerts()), (0, 0));

    // A real replacement via an `Any` publication counts once.
    let replace_once = publication(ds, "any-small", 2);
    let replaced = put_once(objects, &replace_once, &noise(5, SMALL_BYTES))?;
    assert_eq!(replaced.mutation, Some(ObjectMutation::Replaced));
    assert_eq!((fx.destructive_windows(), fx.alerts()), (1, 0));

    // Replaying that replacement, before and after its object is replaced again, must not
    // add a second destructive op (which would reach `min_burst_ops = 2` and alert).
    for _ in 0..3 {
        let replay = put_once(objects, &replace_once, &noise(5, SMALL_BYTES))?;
        assert_eq!(replay.mutation, Some(ObjectMutation::Replayed));
        assert_eq!(replay, replaced);
    }
    assert_eq!(fx.alerts(), 0, "replays must not count as replacements");

    // A second real replacement, streamed under `Any`, reaches the burst threshold.
    let streamed = put(
        objects,
        ds,
        "any-stream",
        &noise(6, STREAMING_BYTES),
        ObjectCondition::Any,
    )?;
    assert_eq!(streamed.mutation, Some(ObjectMutation::Replaced));
    assert_eq!(fx.alerts(), 1, "actual replacements still count");

    // Delete then recreate: the key has no live object, so the write is a create again.
    objects.delete_object(ds, "missing-small", ObjectCondition::Any)?;
    let recreated = put(
        objects,
        ds,
        "missing-small",
        &noise(7, SMALL_BYTES),
        ObjectCondition::Any,
    )?;
    assert_eq!(recreated.mutation, Some(ObjectMutation::Created));
    Ok(())
}

#[test]
fn version_conditioned_replacement_counts_and_unreported_outcomes_fail_closed() -> Result<()> {
    let fx = Fixture::open()?;
    let ds = fx.dataset;
    let objects = fx.shield.wrap_objects(fx.owner.user_objects());
    let first = put(
        objects.as_ref(),
        ds,
        "ledger",
        &noise(8, SMALL_BYTES),
        ObjectCondition::Missing,
    )?;
    assert_eq!(fx.destructive_windows(), 0);
    let second = put(
        objects.as_ref(),
        ds,
        "ledger",
        &noise(9, SMALL_BYTES),
        ObjectCondition::Version(first.version),
    )?;
    assert_eq!(second.mutation, Some(ObjectMutation::Replaced));
    assert_eq!((fx.destructive_windows(), fx.alerts()), (1, 0));

    // A backend that reports no committed outcome cannot prove a write non-destructive.
    let unreported = fx.shield.wrap_objects(Arc::new(MemObjects::new()));
    let info = put(
        unreported.as_ref(),
        ds,
        "ledger",
        &noise(10, SMALL_BYTES),
        ObjectCondition::Missing,
    )?;
    assert_eq!(info.mutation, None);
    assert_eq!(fx.alerts(), 1, "unreported outcome counts as destructive");
    Ok(())
}

#[test]
fn production_stack_reports_quota_replays_shared_files_and_branch_writes() -> Result<()> {
    let fx = Fixture::open()?;
    let ds = fx.dataset;
    let objects = fx.production_objects()?;
    let objects = objects.as_ref();
    let quiet = |fx: &Fixture| (fx.destructive_windows(), fx.alerts());

    // Ordinary bucket: the quota adapter returns its own replay lookup before reaching the pool.
    let request = publication(ds, "bucket-once", 11);
    let created = put_once(objects, &request, &noise(11, SMALL_BYTES))?;
    assert_eq!(created.mutation, Some(ObjectMutation::Created));
    for _ in 0..3 {
        let replay = put_once(objects, &request, &noise(11, SMALL_BYTES))?;
        assert_eq!(replay.mutation, Some(ObjectMutation::Replayed));
        assert_eq!(replay, created);
    }
    assert_eq!(quiet(&fx), (0, 0), "quota replays are not destructive");

    // Shared filesystem root: creates and publication replays never count.
    let shared_created = [
        put(
            objects,
            SHARED_ROOT,
            "shared-any",
            &noise(12, SMALL_BYTES),
            ObjectCondition::Any,
        )?,
        put(
            objects,
            SHARED_ROOT,
            "shared-missing",
            &noise(13, SMALL_BYTES),
            ObjectCondition::Missing,
        )?,
        put_once(
            objects,
            &publication(SHARED_ROOT, "shared-once", 14),
            &noise(14, SMALL_BYTES),
        )?,
    ];
    for info in &shared_created {
        assert_eq!(info.mutation, Some(ObjectMutation::Created), "{}", info.key);
    }
    let shared_replay = put_once(
        objects,
        &publication(SHARED_ROOT, "shared-once", 14),
        &noise(14, SMALL_BYTES),
    )?;
    assert_eq!(shared_replay.mutation, Some(ObjectMutation::Replayed));
    assert_eq!(
        quiet(&fx),
        (0, 0),
        "shared creates and replays are not destructive"
    );

    // Branch overlay: a branch-only create is quiet.
    fx.router
        .shard_for_dataset_healthy(ds)?
        .branch_store()
        .create_branch(&CreateBranchReq {
            branch_id: BranchId::parse("mutation/branch")?,
            parent_branch: None,
            scope: BranchScope::Bucket("finance".into()),
            as_of: None,
            owner: None,
        })?;
    let branch = BranchSelector {
        branch_name: Some("mutation/branch".into()),
        as_of_ms: None,
    };
    let branch_key = objects::encode_branch_object_key(&branch, "branch-only")?;
    let branch_created = put(
        objects,
        ds,
        &branch_key,
        &noise(15, SMALL_BYTES),
        ObjectCondition::Missing,
    )?;
    assert_eq!(branch_created.mutation, Some(ObjectMutation::Created));
    assert_eq!(quiet(&fx), (0, 0), "branch creates are not destructive");

    // Real replacements on each supported backend do count.
    let shared_replaced = put(
        objects,
        SHARED_ROOT,
        "shared-any",
        &noise(16, SMALL_BYTES),
        ObjectCondition::Any,
    )?;
    assert_eq!(shared_replaced.mutation, Some(ObjectMutation::Replaced));
    assert_eq!(quiet(&fx), (1, 0));
    let branch_replaced = put(
        objects,
        ds,
        &branch_key,
        &noise(17, SMALL_BYTES),
        ObjectCondition::Any,
    )?;
    assert_eq!(branch_replaced.mutation, Some(ObjectMutation::Replaced));
    // Burst windows are per dataset: one destructive op each in the shared root and bucket.
    assert_eq!(
        quiet(&fx),
        (2, 0),
        "replacements on supported backends still count"
    );
    Ok(())
}

#[test]
fn production_stack_classifies_branch_writes_by_visible_objects() -> Result<()> {
    let fx = Fixture::open()?;
    let ds = fx.dataset;
    let objects = fx.production_objects()?;
    let objects = objects.as_ref();
    let main_key = "branch-inherited";
    let main = put(
        objects,
        ds,
        main_key,
        &noise(18, SMALL_BYTES),
        ObjectCondition::Missing,
    )?;
    assert_eq!(main.mutation, Some(ObjectMutation::Created));
    let branch_id = BranchId::parse("mutation/inherited")?;
    fx.router
        .shard_for_dataset_healthy(ds)?
        .branch_store()
        .create_branch(&CreateBranchReq {
            branch_id,
            parent_branch: None,
            scope: BranchScope::Bucket("finance".into()),
            as_of: None,
            owner: None,
        })?;
    let branch = BranchSelector {
        branch_name: Some("mutation/inherited".into()),
        as_of_ms: None,
    };
    let branch_key = objects::encode_branch_object_key(&branch, main_key)?;
    assert_eq!(objects.head_object(ds, &branch_key)?.version, main.version);
    assert_eq!((fx.destructive_windows(), fx.alerts()), (0, 0));

    // No overlay record exists, but the inherited main object is visible and displaced.
    let replaced = put(
        objects,
        ds,
        &branch_key,
        &noise(19, SMALL_BYTES),
        ObjectCondition::Any,
    )?;
    assert_eq!(replaced.mutation, Some(ObjectMutation::Replaced));
    assert_eq!((fx.destructive_windows(), fx.alerts()), (1, 0));

    // The production object deletion persists an encoded Deleted record. It must mask
    // the still-visible main object, not count as a live object on the next write.
    objects.delete_object(ds, &branch_key, ObjectCondition::Any)?;
    assert!(matches!(
        objects.head_object(ds, &branch_key),
        Err(model::Error::NotFound)
    ));
    assert_eq!(objects.head_object(ds, main_key)?.version, main.version);
    let recreated = put(
        objects,
        ds,
        &branch_key,
        &noise(20, SMALL_BYTES),
        ObjectCondition::Any,
    )?;
    assert_eq!(recreated.mutation, Some(ObjectMutation::Created));
    assert_eq!(fx.alerts(), 0, "recreation adds no destructive write");
    assert_eq!(objects.head_object(ds, main_key)?.version, main.version);

    let replaced_again = put(
        objects,
        ds,
        &branch_key,
        &noise(21, SMALL_BYTES),
        ObjectCondition::Any,
    )?;
    assert_eq!(replaced_again.mutation, Some(ObjectMutation::Replaced));
    assert_eq!(
        fx.alerts(),
        1,
        "two genuine replacements reach the threshold"
    );
    Ok(())
}
