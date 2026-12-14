//! Deterministic Primary -> Follower catalog replication, refresh interleaving, and live
//! promotion proofs for the single `control.epoch` change signal (#893).

use super::{
    Catalog, ContainerPhase, RecoveryPass,
    active::{ContainerRecord, ControlRecord, container_key, encode},
    bucket::Buckets,
    kv_store::{CONTROL_KEY, put_kv},
    phase::{Publication, Reservation},
};
use contracts::{
    containers::{BucketLifecycle, Container, Create, Directory, Kind, UploadActivity},
    replication::{AuthorityTerm, ReplicaGroupId, ReplicaId},
    stack_rpc::StackTarget,
    table::{
        TransactId,
        decision::{DecisionId, Outcome},
    },
};
use model::{DatasetId, Error, Result};
use pool::approval::{Owner, Runtime};
use replication::{
    ApprovalApplyPort, CatchupLog, DEFAULT_MAX_CATCHUP_BYTES, QuorumConfig, QuorumCoordinator,
    QuorumPeer, ReplState, ReplicaApplier, ReplicatedLog,
};
use stack::{
    engine::{ResourceAddr, ResourceKind, canonical_json_digest},
    publication::{Descriptor, Intent, Mutation, Preparation, PublicationParticipant},
};
use std::{
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};
use volume::Limits;

struct NoUploads;
impl UploadActivity for NoUploads {
    fn has_pending(&self, _: DatasetId) -> Result<bool> {
        Ok(false)
    }
}

/// Drives `Runtime::dispatch_batch` until dropped, like the agent's approval workers.
struct Dispatch {
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl Dispatch {
    fn start(runtime: &Arc<Runtime>) -> Self {
        let (stop, rt) = (Arc::new(AtomicBool::new(false)), Arc::clone(runtime));
        let flag = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            while !flag.load(Ordering::Acquire) {
                if rt.dispatch_batch(Duration::from_millis(5)).is_err() {
                    break;
                }
            }
        });
        Self {
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for Dispatch {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

const GROUP: ReplicaGroupId = ReplicaGroupId([0x93; 16]);
const PRIMARY: ReplicaId = ReplicaId([1; 16]);
const FOLLOWER: ReplicaId = ReplicaId([2; 16]);

fn open_owner(dir: &Path, name: &str) -> Result<Arc<Owner>> {
    let image = dir.join(format!("{name}.img"));
    drop(pool::Pool::create_image(
        &image,
        32 << 20,
        Limits::default(),
    )?);
    Ok(Arc::new(Owner::open_for_serving(
        &[image],
        Limits::default(),
    )?))
}

fn data_router(
    dir: &Path,
) -> Result<(
    Arc<pool::MicroStoreRouter>,
    crate::lifecycle::ApprovalWorkers,
)> {
    let slab = Arc::new(replication::slab::SlabFabric::open_embedded_image(
        dir.join("slab.img"),
        volume::block_container::MIN_CONTAINER_CAPACITY,
        None,
    )?);
    let router = Arc::new(pool::MicroStoreRouter::open_with_fabric(
        Default::default(),
        vec![pool::DiskSpec {
            disk_id: "epoch-data".into(),
            control_path: dir.join("data"),
            devices: Vec::new(),
            media_class: placement::MediaClass::Nvme,
            shards_override: Some(4),
        }],
        32 << 20,
        Some(slab),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    )?);
    let shards = router.shards();
    assert_eq!(shards.len(), 4);
    let owners: Vec<_> = shards
        .iter()
        .map(|shard| (shard.owner.as_ref(), 1))
        .collect();
    let workers = crate::lifecycle::ApprovalWorkers::start(&owners)?;
    drop(shards);
    Ok((router, workers))
}

fn open_catalog(owner: &Arc<Owner>, router: Arc<pool::MicroStoreRouter>) -> Result<Arc<Catalog>> {
    let config = toml::from_str("devices = []").unwrap();
    Catalog::open(
        Arc::clone(owner),
        router,
        &config,
        None,
        Arc::new(NoUploads),
    )
}

fn catchup(dir: &Path, name: &str, owner: &Owner) -> Result<Arc<CatchupLog>> {
    Ok(Arc::new(CatchupLog::open(
        dir.join(name),
        owner.raw_store(),
        DEFAULT_MAX_CATCHUP_BYTES,
    )?))
}

/// A Tier 1 Primary whose catalog writes replicate to a live Follower catalog.
struct Pair {
    _workers: crate::lifecycle::ApprovalWorkers,
    dir: tempfile::TempDir,
    primary: Arc<Catalog>,
    follower: Arc<Catalog>,
    follower_owner: Arc<Owner>,
    applier: Arc<ReplicaApplier>,
    coordinator: Arc<QuorumCoordinator>,
    dispatch: Option<Dispatch>,
}

impl Pair {
    fn open() -> Result<Self> {
        let dir = tempfile::tempdir()?;
        let (p_owner, f_owner) = (open_owner(dir.path(), "p")?, open_owner(dir.path(), "f")?);
        f_owner.runtime().set_follower_mode();
        let f_rt = Arc::clone(f_owner.runtime()) as Arc<dyn ApprovalApplyPort>;
        let f_state = Arc::new(ReplState::new(f_owner.raw_store()));
        let f_log = catchup(dir.path(), "f-cl", &f_owner)?;
        let applier = Arc::new(ReplicaApplier::new(GROUP, FOLLOWER, f_rt, f_state, f_log)?);
        let p_rt = Arc::clone(p_owner.runtime()) as Arc<dyn ApprovalApplyPort>;
        let p_log = ReplicatedLog::new(
            GROUP,
            PRIMARY,
            &p_rt,
            catchup(dir.path(), "p-cl", &p_owner)?,
        )?;
        let peer = QuorumPeer {
            replica: FOLLOWER,
            node: "follower".into(),
            client: applier.clone(),
        };
        let config = QuorumConfig::new(GROUP, PRIMARY, AuthorityTerm(1));
        let p_state = Arc::new(ReplState::new(p_owner.raw_store()));
        let coordinator = QuorumCoordinator::new(config, vec![peer], p_state, p_log)?;
        p_owner.runtime().attach_quorum(coordinator.clone())?;
        let dispatch = Some(Dispatch::start(p_owner.runtime()));
        // Only the catalog is replicated here. Both replicas route to the same four data shards.
        let (router, workers) = data_router(dir.path())?;
        let primary = open_catalog(&p_owner, router.clone())?;
        let mut pair = Self {
            follower: Arc::clone(&primary),
            primary,
            follower_owner: f_owner,
            applier,
            coordinator,
            dispatch,
            _workers: workers,
            dir,
        };
        pair.replicate()?;
        pair.follower = open_catalog(&pair.follower_owner, router)?;
        Ok(pair)
    }

    /// Deliver the Primary's committed order to the Follower, as its next replicated batch would.
    fn replicate(&self) -> Result<()> {
        self.applier
            .replicated_log()
            .commit_through(self.coordinator.committed_order())
            .map(drop)
    }

    /// One Primary `CatalogKv::commit` of `record`, replicated to the Follower.
    fn commit_on_primary(
        &self,
        record: &ContainerRecord,
        with_index: bool,
    ) -> Result<ControlRecord> {
        let k = container_key(record.container.kind, &record.container.name);
        let bytes = encode(record)?;
        let committed = self.primary.records.commit(|_| {
            let mut changes = vec![put_kv(k.clone(), bytes)];
            if with_index {
                changes.push(put_kv(format!("active/{k}"), k.clone().into_bytes()));
            }
            Ok(changes)
        })?;
        self.replicate()?;
        Ok(committed)
    }

    /// Kill the Primary and promote the Follower live at term 2 (Tier 1 automatic failover).
    fn fail_over(&mut self) -> Result<Dispatch> {
        self.dispatch = None;
        self.coordinator.shutdown();
        let term = AuthorityTerm(2);
        self.applier.promote_to_term(term, 0)?;
        let coord = self
            .applier
            .assume_leadership(QuorumConfig::new(GROUP, FOLLOWER, term), Vec::new())?;
        let _ = self.follower_owner.runtime().replace_quorum(coord)?;
        assert!(!self.follower_owner.runtime().is_follower());
        Ok(Dispatch::start(self.follower_owner.runtime()))
    }
}

fn creating_bucket(name: &str, dataset: u64) -> ContainerRecord {
    ContainerRecord {
        container: Container {
            kind: Kind::Bucket,
            name: name.into(),
            id: name.into(),
            dataset,
            revision: 2,
            slot: 0,
            read_only: false,
            creation_token: None,
        },
        phase: ContainerPhase::Creating,
        uid: 0,
        gid: 0,
        mode: 0o755,
    }
}

fn control_epoch(catalog: &Catalog) -> Result<u64> {
    let raw = catalog.records.load(CONTROL_KEY)?.ok_or(Error::NotFound)?;
    Ok(super::active::decode::<ControlRecord>(&raw)?.epoch)
}

#[test]
fn follower_refresh_between_creating_and_active_then_promotion_resolves_bucket() -> Result<()> {
    let mut pair = Pair::open()?;
    let mut record = creating_bucket("photos", (1 << 63) + 7);

    // 1. Primary `create()` commit #1: `creating` + active index, replicated.
    pair.commit_on_primary(&record, true)?;
    // 2. Follower maintenance refresh lands between the two create commits: it skips the
    //    `creating` record and caches the epoch it saw.
    assert!(pair.follower.containers(Kind::Bucket)?.is_empty());
    assert!(matches!(
        pair.follower.bucket("photos"),
        Err(Error::NotFound)
    ));
    assert_eq!(pair.follower.stale_control_epoch()?, None);
    // 3. Primary `create()` commit #2: `creating -> active` advances `control.epoch` atomically.
    record.phase = ContainerPhase::Active;
    let activated = pair.commit_on_primary(&record, false)?;
    assert_eq!(control_epoch(&pair.follower)?, activated.epoch);
    assert_eq!(pair.follower.stale_control_epoch()?, Some(activated.epoch));
    assert_eq!(pair.follower.bucket("photos")?, DatasetId((1 << 63) + 7));

    // 4. Kill the Primary; the promoted Follower serves the bucket with no extra write.
    let _dispatch = pair.fail_over()?;
    assert_eq!(pair.follower.bucket("photos")?, DatasetId((1 << 63) + 7));
    assert_eq!(control_epoch(&pair.follower)?, activated.epoch);
    Ok(())
}

#[test]
fn crashed_create_is_resolved_once_by_the_promoted_primary_without_reload_loops() -> Result<()> {
    let mut pair = Pair::open()?;
    let record = creating_bucket("orphan", (1 << 63) + 7);
    let created = pair.commit_on_primary(&record, true)?;

    pair.follower = open_catalog(&pair.follower_owner, pair.primary.microstore_router.clone())?;
    assert_eq!(control_epoch(&pair.follower)?, created.epoch);
    // The Primary dies before `creating -> active`: every Follower tick stays a no-op.
    for _ in 0..3 {
        assert!(pair.follower.containers(Kind::Bucket)?.is_empty());
        assert_eq!(pair.follower.stale_control_epoch()?, None);
    }
    assert_eq!(pair.follower.epoch.load(Ordering::Acquire), created.epoch);

    // Promotion rebuilds once as Primary, which completes the pending create.
    let _dispatch = pair.fail_over()?;
    assert!(pair.follower.stale_control_epoch()?.is_some());
    assert_eq!(pair.follower.bucket("orphan")?, DatasetId((1 << 63) + 7));
    assert_eq!(control_epoch(&pair.follower)?, created.epoch + 1);
    // At most one follow-up reload observes the completion commit; then the epoch is settled.
    pair.follower.containers(Kind::Bucket)?;
    assert_eq!(pair.follower.stale_control_epoch()?, None);
    pair.follower.containers(Kind::Bucket)?;
    assert_eq!(
        pair.follower.epoch.load(Ordering::Acquire),
        created.epoch + 1
    );
    Ok(())
}

#[test]
fn every_catalog_write_advances_control_epoch_in_the_same_commit() -> Result<()> {
    let pair = Pair::open()?;
    let before = control_epoch(&pair.primary)?;
    let committed = pair.primary.records.commit(|_| Ok(Vec::new()))?;
    assert_eq!(committed.epoch, before + 1);
    assert_eq!(control_epoch(&pair.primary)?, before + 1);
    // `control` is owned by `CatalogKv::commit`; a caller can never overwrite it directly.
    let smuggled = pair
        .primary
        .records
        .commit(|_| Ok(vec![put_kv(CONTROL_KEY.into(), Vec::new())]));
    assert!(matches!(smuggled, Err(Error::InvalidArgument(_))));
    assert_eq!(control_epoch(&pair.primary)?, before + 1);

    // Public Directory create/delete each advance the epoch once per durable phase change.
    let created = pair.primary.create(contracts::containers::Create {
        kind: Kind::Bucket,
        name: "epochs".into(),
        read_only: false,
        uid: None,
        gid: None,
        mode: None,
        creation_token: None,
    })?;
    assert_eq!(control_epoch(&pair.primary)?, before + 3);
    pair.primary
        .delete(Kind::Bucket, "epochs", created.revision)?;
    assert_eq!(control_epoch(&pair.primary)?, before + 4);
    Ok(())
}

// Frozen before the phase field stopped being a String. These bytes are also
// inputs to the owner digest, so field order and omission matter.
const IMAGES: [(ContainerPhase, &[u8]); 4] = [
    (ContainerPhase::Creating, br#"{"container":{"kind":"bucket","name":"photos","id":"photos","dataset":42,"revision":2,"slot":0,"read_only":false},"phase":"creating","uid":0,"gid":0,"mode":493}"#),
    (ContainerPhase::Reserved, br#"{"container":{"kind":"bucket","name":"photos","id":"photos","dataset":42,"revision":2,"slot":0,"read_only":false},"phase":"reserved","uid":0,"gid":0,"mode":493}"#),
    (ContainerPhase::Active, br#"{"container":{"kind":"bucket","name":"photos","id":"photos","dataset":42,"revision":2,"slot":0,"read_only":false},"phase":"active","uid":0,"gid":0,"mode":493}"#),
    (ContainerPhase::Deleting, br#"{"container":{"kind":"bucket","name":"photos","id":"photos","dataset":42,"revision":2,"slot":0,"read_only":false},"phase":"deleting","uid":0,"gid":0,"mode":493}"#),
];

#[test]
fn durable_images_and_routing_matrix() -> Result<()> {
    use ContainerPhase::*;
    for (phase, bytes) in IMAGES {
        let r: ContainerRecord = super::decode(bytes)?;
        assert_eq!(r.phase, phase);
        assert_eq!(encode(&r)?, bytes);
        assert_eq!(phase.activate().ok(), (phase == Creating).then_some(Active));
        assert_eq!(phase.delete().ok(), (phase == Active).then_some(Deleting));
        assert_eq!(phase.check_branch_create().is_ok(), phase != Deleting);
        let pass = match phase {
            Creating => Some(RecoveryPass::Creating),
            Reserved | Deleting => None,
            Active => Some(RecoveryPass::Active),
        };
        assert_eq!(phase.recovery_pass().ok(), pass);
        match (phase, r.bucket_lifecycle("photos")?) {
            (Active, BucketLifecycle::Active(c)) | (Reserved, BucketLifecycle::Reserved(c)) => {
                assert_eq!(c.dataset, 42)
            }
            (Creating, BucketLifecycle::Absent { retired_through: 1 })
            | (Deleting, BucketLifecycle::Absent { retired_through: 2 }) => (),
            _ => panic!("wrong visibility for {phase:?}"),
        }
        for (op, commit, abort) in [
            (Reservation::Create, Publication::Bind, Publication::Discard),
            (
                Reservation::Delete,
                Publication::Retire,
                Publication::Restore,
            ),
            (
                Reservation::Policy,
                Publication::Restore,
                Publication::Restore,
            ),
        ] {
            assert_eq!(
                op.reserve(None),
                (op == Reservation::Create).then_some(Reserved)
            );
            assert_eq!(
                op.reserve(Some(phase)),
                (phase == Active && op != Reservation::Create).then_some(Reserved)
            );
            for (outcome, projection) in [(Outcome::Commit, commit), (Outcome::Abort, abort)] {
                assert_eq!(
                    op.finish(phase, outcome),
                    (phase == Reserved).then_some(projection)
                );
            }
        }
    }
    let mut zero = creating_bucket("photos", 42);
    zero.container.revision = 0;
    assert!(matches!(
        zero.bucket_lifecycle("photos")?,
        BucketLifecycle::Absent { retired_through: 0 }
    ));
    Ok(())
}

#[test]
fn bad_phase_identity_and_index_fail_before_recovery_writes() -> Result<()> {
    let pair = Pair::open()?;
    let cat = &pair.primary;
    let active = std::str::from_utf8(IMAGES[2].1).unwrap();
    for (index, image) in [
        ("bucket/photos", active.replace(r#""phase":"active","#, "")),
        ("bucket/photos", active.replace("active", "unknown")),
        (
            "bucket/photos",
            active.replace(r#""active""#, r#"{"active":null}"#),
        ),
        ("bucket/photos", active.replace("active", "reserved")),
        ("bucket/photos", active.replace("active", "deleting")),
        ("bucket/photos", active.replace("photos", "wrong")),
        (
            "bucket/photos",
            active.replace(r#""id":"photos""#, r#""id":"other""#),
        ),
        ("bucket/wrong", active.to_owned()),
    ] {
        let committed = cat.records.commit(|_| {
            Ok(vec![
                put_kv("bucket/photos".into(), image.into_bytes()),
                put_kv("active/bucket/photos".into(), index.as_bytes().to_vec()),
            ])
        })?;
        for follower in [true, false] {
            assert!(matches!(
                cat.reload_active_containers(follower),
                Err(Error::Corruption(_))
            ));
            assert_eq!(cat.active.load().len(), 0);
            assert_eq!(control_epoch(cat)?, committed.epoch);
        }
    }
    Ok(())
}

fn preparation(record: &ContainerRecord, operation: Reservation) -> Preparation {
    let id = record.container.bucket_instance_id();
    let digest = canonical_json_digest(&"journal").unwrap();
    let (kind, mutation) = match operation {
        Reservation::Create => (ResourceKind::Bucket, Mutation::Create),
        Reservation::Delete => (ResourceKind::Bucket, Mutation::Delete(id.clone().into())),
        Reservation::Policy => (ResourceKind::BucketPolicy, Mutation::Create),
    };
    Preparation {
        descriptor: Descriptor {
            intent: Intent {
                target: StackTarget::new("acme", "shop", "main"),
                address: ResourceAddr::new(kind, "photos"),
                name: "photos".into(),
                mutation,
                operation_id: digest.clone(),
                digest: digest.clone(),
            },
            region: "east".into(),
            incarnation: id.into(),
            owner_digest: [8; 32],
        },
        decision: DecisionId::publication(TransactId([7; 16])),
        revision_digest: digest,
        transaction_digest: [1; 32],
    }
}

fn request() -> Create {
    Create {
        kind: Kind::Bucket,
        name: "photos".into(),
        read_only: false,
        uid: None,
        gid: None,
        mode: None,
        creation_token: None,
    }
}

fn assert_clean(cat: &Catalog, dataset: u64) -> Result<()> {
    for key in [
        "bucket/photos",
        "active/bucket/photos",
        "bucket-publication/photos",
        "bucket-binding/photos",
    ] {
        assert!(cat.records.load(key)?.is_none(), "{key}");
    }
    assert!(
        cat.records
            .load(&contracts::containers::RetireKind::Bucket.record_key(dataset))?
            .is_none()
    );
    for shard in cat.microstore_router.shards().iter() {
        assert!(
            shard
                .pool()
                .dataset_residual_counts(DatasetId(dataset))?
                .is_zero()
        );
        let blob = shard.pool().blob();
        let slab = blob.fabric().unwrap();
        let cas = slab.cas_index();
        assert_eq!(cas.live_bytes(), 0);
        for id in slab
            .directory()
            .list_slab_ids(None, usize::MAX)
            .into_iter()
            .chain([slab.active_slab_id()])
        {
            assert_eq!(cas.slab_live_extents(id).unwrap_or_default(), 0);
        }
    }
    Ok(())
}

#[test]
fn reservation_publication_and_replay_count_durable_batches() -> Result<()> {
    use Outcome::*;
    use Reservation::*;
    let pair = Pair::open()?;
    let cat = &pair.primary;
    let mut active = None;
    for (operation, outcome) in [
        (Create, Abort),
        (Create, Commit),
        (Policy, Abort),
        (Policy, Commit),
        (Delete, Abort),
        (Delete, Commit),
    ] {
        let control: ControlRecord = super::decode(&cat.records.load(CONTROL_KEY)?.unwrap())?;
        let mut record = creating_bucket("photos", control.next);
        record.container.revision = control.epoch + 2;
        if let Some(c) = active.take() {
            record.container = c;
        }
        record.phase = ContainerPhase::Reserved;
        let dataset = record.container.dataset;
        let p = preparation(&record, operation);
        let participant = Buckets::planned(cat, p.descriptor.clone(), record, control.epoch);
        participant.prepare(&p)?;
        assert_eq!(control_epoch(cat)?, control.epoch + 1);
        assert!(matches!(
            cat.bucket_lifecycle("photos")?,
            BucketLifecycle::Reserved(_)
        ));
        assert!(matches!(cat.bucket("photos"), Err(Error::NotFound)));
        assert!(participant.prepare(&p).is_err());
        assert!(cat.create(request()).is_err());
        let mut stale = p.clone();
        stale.decision.transaction = TransactId([2; 16]);
        let recovery = Buckets::recovery(cat);
        recovery.finalize(&stale, Commit)?;
        assert_eq!(control_epoch(cat)?, control.epoch + 1);
        assert!(matches!(cat.bucket("photos"), Err(Error::NotFound)));
        recovery.finalize(&p, outcome)?;
        recovery.finalize(&p, outcome)?;
        assert_eq!(control_epoch(cat)?, control.epoch + 2);
        assert!(cat.records.load("bucket-publication/photos")?.is_none());
        match (operation, outcome) {
            (Create, Abort) => assert_clean(cat, dataset)?,
            (Delete, Commit) => {
                assert!(matches!(cat.bucket("photos"), Err(Error::NotFound)));
                assert!(cat.create(request()).is_err());
                assert_eq!(control_epoch(cat)?, control.epoch + 2);
                cat.retire_all_until_done(64)?;
                assert_clean(cat, dataset)?;
                let replacement = cat.create(request())?;
                assert_ne!(replacement.dataset, dataset);
                let epoch = control_epoch(cat)?;
                recovery.finalize(&p, Commit)?;
                assert!(
                    cat.delete(Kind::Bucket, "photos", replacement.revision - 1)
                        .is_err()
                );
                assert_eq!(control_epoch(cat)?, epoch);
                assert_eq!(cat.bucket("photos")?, DatasetId(replacement.dataset));
            }
            _ => {
                assert!(cat.records.load("bucket-binding/photos")?.is_some());
                let BucketLifecycle::Active(c) = cat.bucket_lifecycle("photos")? else {
                    panic!("missing publication")
                };
                assert_eq!(cat.bucket("photos")?, DatasetId(dataset));
                active = Some(c);
            }
        }
    }
    Ok(())
}

#[test]
fn invalid_publication_preimages_do_not_write_or_publish() -> Result<()> {
    let pair = Pair::open()?;
    let cat = &pair.primary;
    for (phase, _) in IMAGES {
        for operation in [
            Reservation::Create,
            Reservation::Delete,
            Reservation::Policy,
        ] {
            let mut r = creating_bucket("photos", 42);
            let p = preparation(&r, operation);
            r.phase = phase;
            if phase == ContainerPhase::Reserved {
                r.container.revision += 1;
            }
            let committed = cat.records.commit(|_| {
                Ok(vec![
                    put_kv("bucket/photos".into(), encode(&r)?),
                    put_kv("bucket-publication/photos".into(), encode(&p)?),
                ])
            })?;
            for outcome in [Outcome::Commit, Outcome::Abort] {
                assert!(matches!(
                    Buckets::recovery(cat).finalize(&p, outcome),
                    Err(Error::Conflict(_))
                ));
                assert_eq!(control_epoch(cat)?, committed.epoch);
                assert!(cat.records.load("active/bucket/photos")?.is_none());
                assert_eq!(cat.active.load().len(), 0);
            }
        }
    }
    Ok(())
}

#[test]
fn primary_retries_creating_share_after_conflict_and_capacity() -> Result<()> {
    let mut pair = Pair::open()?;
    let mut share = creating_bucket("photos", (1 << 63) + 7);
    share.container.kind = Kind::Share;
    share.container.slot = 1;
    let created = pair.commit_on_primary(&share, true)?;
    let cat = Arc::get_mut(&mut pair.primary).unwrap();
    let root = cat.filesystem_by_dataset(DatasetId(42), true)?;
    cat.root_nfs_dataset = Some(42);
    root.create_node(
        1,
        "photos",
        contracts::files::FileKind::File,
        &Default::default(),
        None,
    )?;
    cat.reload_active_containers(false)?;
    assert_eq!(cat.active.load().len(), 0);
    assert_eq!(control_epoch(cat)?, created.epoch);
    root.remove(1, "photos")?;
    let used = cat.files_count.swap(super::MAX_ACTIVE, Ordering::AcqRel);
    cat.reload_active_containers(false)?;
    assert_eq!(cat.active.load().len(), 0);
    assert_eq!(control_epoch(cat)?, created.epoch);
    cat.files_count.store(used, Ordering::Release);
    cat.reload_active_containers(false)?;
    assert_eq!(cat.active.load().len(), 1);
    assert_eq!(control_epoch(cat)?, created.epoch + 1);
    cat.reload_active_containers(false)?;
    assert_eq!(control_epoch(cat)?, created.epoch + 1);
    Ok(())
}

#[test]
fn follower_process_restart_keeps_unfinished_creation_invisible() -> Result<()> {
    const ROOT: &str = "CATALOG_FOLLOWER_TEST_ROOT";
    if let Some(dir) = std::env::var_os(ROOT) {
        let dir = Path::new(&dir);
        let owner = Arc::new(Owner::open_for_serving(
            &[dir.join("f.img")],
            Limits::default(),
        )?);
        owner.runtime().set_follower_mode();
        let (router, _workers) = data_router(dir)?;
        let cat = open_catalog(&owner, router)?;
        assert_eq!(control_epoch(&cat)?, 2);
        assert_eq!(cat.bucket("published")?, DatasetId(42));
        assert!(matches!(cat.bucket("photos"), Err(Error::NotFound)));
        assert_eq!(control_epoch(&cat)?, 2);
        return Ok(());
    }
    let dir = {
        let pair = Pair::open()?;
        let mut published = creating_bucket("published", 42);
        published.phase = ContainerPhase::Active;
        pair.commit_on_primary(&published, true)?;
        pair.commit_on_primary(&creating_bucket("photos", 43), true)?;
        pair.dir
    };
    let status = std::process::Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "catalog::epoch_tests::follower_process_restart_keeps_unfinished_creation_invisible",
        ])
        .env(ROOT, dir.path())
        .status()?;
    assert!(status.success());
    Ok(())
}

// CatalogKv takes one snapshot for each point read or list page and two per commit.
struct Reads {
    port: Arc<dyn pool::ReadSnapshotPort>,
    count: std::sync::atomic::AtomicUsize,
}

impl pool::ReadSnapshotPort for Reads {
    fn snapshot(&self) -> Result<volume::Snapshot> {
        self.count.fetch_add(1, Ordering::Relaxed);
        self.port.snapshot()
    }

    fn store_id(&self) -> [u8; 16] {
        self.port.store_id()
    }
    fn generation(&self) -> Result<u64> {
        self.port.generation()
    }
}

#[test]
fn catalog_snapshot_counts_on_hits_denials_and_rebuild() -> Result<()> {
    let mut pair = Pair::open()?;
    let cat = Arc::get_mut(&mut pair.primary).unwrap();
    let reads = Arc::new(Reads {
        port: cat.pool.runtime().clone(),
        count: Default::default(),
    });
    cat.records = super::kv_store::CatalogKv::new(reads.clone(), cat.pool.runtime().clone());
    let count = || reads.count.swap(0, Ordering::Relaxed);
    let created = cat.create(request())?;
    assert_eq!(count(), 7); // control, pending page, primary, two batches
    cat.bucket("photos")?;
    assert_eq!(count(), 0);
    cat.bucket_lifecycle("photos")?;
    assert_eq!(count(), 1);
    assert!(cat.create(request()).is_err());
    assert_eq!(count(), 2); // control and pending page
    assert!(
        cat.delete(Kind::Bucket, "photos", created.revision - 1)
            .is_err()
    );
    assert_eq!(count(), 1);
    cat.reload_active_containers(false)?;
    assert_eq!(count(), 6); // one page, one index and one primary in each pass
    assert_eq!(control_epoch(cat)?, 2);
    Ok(())
}

#[test]
fn ordinary_create_delete_and_reservation_reject_wrong_sources_without_commits() -> Result<()> {
    let pair = Pair::open()?;
    let cat = &pair.primary;
    for (phase, _) in IMAGES {
        let mut r = creating_bucket("photos", 42);
        r.phase = phase;
        let seeded = pair.commit_on_primary(&r, false)?;
        // Simulate a stale positive cache under a stable control epoch for delete,
        // and an unindexed primary for the create and reservation paths.
        cat.epoch.store(seeded.epoch, Ordering::Release);
        if phase != ContainerPhase::Active {
            cat.update_active(|set| set.insert(r.container.clone(), None))?;
            assert!(matches!(
                cat.delete(Kind::Bucket, "photos", 2),
                Err(Error::Conflict(_))
            ));
            cat.update_active(|set| {
                set.remove(Kind::Bucket, "photos");
                Ok(())
            })?;
        }
        for op in [
            Reservation::Create,
            Reservation::Delete,
            Reservation::Policy,
        ] {
            if phase == ContainerPhase::Active && op != Reservation::Create {
                continue;
            }
            let mut planned = creating_bucket("photos", 42);
            planned.phase = ContainerPhase::Reserved;
            let p = preparation(&planned, op);
            let participant = Buckets::planned(cat, p.descriptor.clone(), planned, seeded.epoch);
            assert!(matches!(participant.prepare(&p), Err(Error::Conflict(_))));
        }
        if phase == ContainerPhase::Creating {
            assert_eq!(cat.create(request())?.dataset, 42);
            assert_eq!(control_epoch(cat)?, seeded.epoch + 1);
            cat.update_active(|set| {
                set.remove(Kind::Bucket, "photos");
                Ok(())
            })?;
        } else {
            assert!(matches!(cat.create(request()), Err(Error::Conflict(_))));
            assert_eq!(control_epoch(cat)?, seeded.epoch);
            assert_eq!(cat.records.load("bucket/photos")?, Some(encode(&r)?));
        }
        assert!(cat.records.load("bucket-publication/photos")?.is_none());
        assert_eq!(cat.active.load().len(), 0);
    }
    Ok(())
}
