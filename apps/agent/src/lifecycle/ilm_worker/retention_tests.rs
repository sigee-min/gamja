//! Regression tests for #1013: ILM expiration must approve each delete against the retention
//! state current at execution time, never the stale decision captured during evaluation.

use super::super::{AgentIlmRuntime, IlmTickReport};
use crate::{
    catalog::Catalog,
    lifecycle::{dataset::ResolvedDataset, worm_guard::RetentionView},
};
use contracts::{
    ObjectService,
    containers::{Create, Directory, Kind, UploadActivity},
    object_meta::{self, ObjectMeta, S3_METADATA_MAGIC, S3_METADATA_VERSION},
    ops::{IlmAction, IlmPolicy, IlmRule},
    security_shield::WormLockTarget,
};
use model::{DatasetId, Error, ObjectCondition, ObjectInfo, ObjectPage, Result};
use parking_lot::Mutex;
use pool::{IlmPlannedAction, MicroStoreRouter, SealWormSnapshotReq, approval::Owner};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::Arc,
};

pub(super) const BUCKET: &str = "vault";
pub(super) const KEY: &str = "logs/old.bin";
const DAY_SECS: u64 = 86_400;
const LEGAL_HOLD: (&str, &str) = ("x-amz-object-lock-legal-hold", "ON");

pub(super) type Hook = Box<dyn FnOnce() -> Result<()> + Send>;

/// Runs a one-shot retention mutation right after ILM evaluation lists the batch, i.e. after the
/// plan's retention decision is fixed and before its deletes are approved.
struct AfterListing {
    inner: Arc<dyn ObjectService>,
    hook: Mutex<Option<Hook>>,
}

impl ObjectService for AfterListing {
    contracts::delegate_object_service!(
        self => self.inner;
        head_object, put_object, get_range, delete_object, rename_object,
    );

    fn list_objects(
        &self,
        dataset: DatasetId,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<ObjectPage> {
        let page = self.inner.list_objects(dataset, prefix, after, limit)?;
        if let Some(hook) = self.hook.lock().take() {
            hook()?;
        }
        Ok(page)
    }
}

struct NoUploads;

impl UploadActivity for NoUploads {
    fn has_pending(&self, _: DatasetId) -> Result<bool> {
        Ok(false)
    }
}

pub(super) struct Node {
    pub(super) owner: Arc<Owner>,
    pub(super) router: Arc<MicroStoreRouter>,
    pub(super) catalog: Arc<Catalog>,
    pub(super) objects: Arc<dyn ObjectService>,
}

pub(super) fn open_owner(image: &Path) -> Result<Arc<Owner>> {
    Ok(Arc::new(Owner::open_for_serving(
        &[image.to_path_buf()],
        volume::Limits::default(),
    )?))
}

impl Node {
    pub(super) fn open(image: &Path) -> Result<Self> {
        Self::serve(open_owner(image)?)
    }

    /// Mount the router and catalog over an already opened (and possibly replicated) owner.
    pub(super) fn serve(owner: Arc<Owner>) -> Result<Self> {
        let router = Arc::new(MicroStoreRouter::for_primary_owner(owner.clone())?);
        let catalog = Catalog::open(
            owner.clone(),
            Arc::clone(&router),
            &toml::from_str("devices = []").unwrap(),
            None,
            Arc::new(NoUploads),
        )?;
        let objects = owner.pool().offline_user_objects();
        Ok(Self {
            owner,
            router,
            catalog,
            objects,
        })
    }

    pub(super) fn ilm(&self, objects: Arc<dyn ObjectService>) -> Result<AgentIlmRuntime> {
        let runtime = AgentIlmRuntime::new(
            Arc::clone(&self.router),
            self.owner.runtime().clone(),
            self.catalog.clone(),
            objects,
            16,
        );
        runtime.sync_policies(&[expire_policy()])?;
        Ok(runtime)
    }

    pub(super) fn ilm_with_hook(&self, hook: Hook) -> Result<AgentIlmRuntime> {
        self.ilm(Arc::new(AfterListing {
            inner: self.objects.clone(),
            hook: Mutex::new(Some(hook)),
        }))
    }

    pub(super) fn dataset(&self) -> Result<ResolvedDataset> {
        let created = self.catalog.create(Create {
            kind: Kind::Bucket,
            name: BUCKET.into(),
            read_only: false,
            uid: None,
            gid: None,
            mode: None,
            creation_token: None,
        })?;
        let dataset_id = DatasetId(created.dataset);
        Ok(ResolvedDataset {
            name: BUCKET.into(),
            dataset_id,
        })
    }

    fn seal(&self, lock_id: &str, now_ms: u64) -> Result<()> {
        seal_on(&self.router, lock_id, now_ms)
    }
}

pub(super) fn seal_on(router: &MicroStoreRouter, lock_id: &str, now_ms: u64) -> Result<()> {
    router
        .primary_shard()
        .worm_lock_store()
        .seal_worm_snapshot(&seal_req(lock_id, now_ms))
        .map(|_| ())
}

pub(super) fn seal_req(lock_id: &str, now_ms: u64) -> SealWormSnapshotReq {
    SealWormSnapshotReq {
        lock_id: lock_id.into(),
        target: WormLockTarget {
            scope: format!("bucket:{BUCKET}"),
            snapshot_id: format!("snap-{lock_id}"),
            branch_id: None,
            base_generation: 1,
            principal_id: "user:alice".into(),
            reason: "retention published between ILM eval and execute".into(),
        },
        sealed_at_ms: now_ms,
        retain_secs: 3600,
        sealed_by: "controller".into(),
        objects: Vec::new(),
        pinned_receipts: Vec::new(),
    }
}

pub(super) fn expire_policy() -> IlmPolicy {
    IlmPolicy {
        policy_id: "expire-vault".into(),
        dataset: BUCKET.into(),
        rules: vec![IlmRule {
            id: "expire-old".into(),
            prefix: "logs/".into(),
            action: IlmAction::Expire { after_days: 30 },
            enabled: true,
        }],
        updated_at_ms: 1_700_000_000_000,
    }
}

fn meta(modified_secs: u64, extra: &[(&str, &str)]) -> Vec<u8> {
    object_meta::encode(&ObjectMeta {
        checksums: BTreeMap::new(),
        content_encoding: None,
        content_type: "application/octet-stream".into(),
        etag: format!("etag-{modified_secs}"),
        metadata: extra
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect(),
        modified: modified_secs,
        sse_kms: None,
        version: S3_METADATA_VERSION,
    })
    .unwrap()
}

/// Write one expirable object and return it with a tick time 40 days past its creation.
pub(super) fn put_expirable(node: &Node, dataset: &ResolvedDataset) -> Result<(ObjectInfo, u64)> {
    let created_secs = model::time::now_secs();
    let info = node.objects.put_object_bytes(
        dataset.dataset_id,
        KEY,
        b"protected-body",
        ObjectCondition::Missing,
        &meta(created_secs, &[]),
    )?;
    Ok((info.into_info(), (created_secs + 40 * DAY_SECS) * 1000))
}

fn image(dir: &Path) -> Result<PathBuf> {
    named_image(dir, "ilm-retention")
}

pub(super) fn named_image(dir: &Path, name: &str) -> Result<PathBuf> {
    let image = dir.join(format!("{name}.img"));
    drop(pool::Pool::create_image(
        &image,
        32 << 20,
        volume::Limits::default(),
    )?);
    Ok(image)
}

fn has_legal_hold(info: &ObjectInfo) -> bool {
    object_meta::decode(&info.application_metadata)
        .ok()
        .flatten()
        .is_some_and(|m| {
            m.metadata
                .iter()
                .any(|(k, v)| k == LEGAL_HOLD.0 && v == LEGAL_HOLD.1)
        })
}

#[test]
fn worm_lock_sealed_after_evaluation_keeps_the_live_entry() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let node = Node::open(&image(dir.path())?)?;
    let dataset = node.dataset()?;
    let (before, now_ms) = put_expirable(&node, &dataset)?;

    let router = Arc::clone(&node.router);
    let ilm = node.ilm_with_hook(Box::new(move || {
        seal_on(&router, "worm-after-eval", now_ms)
    }))?;
    let report = ilm.tick_at(now_ms, None)?;

    assert_eq!(report.skipped_worm, 1, "{report:?}");
    assert_eq!(report.expired_objects, 0, "{report:?}");
    let live = node.objects.head_object(dataset.dataset_id, KEY)?;
    assert_eq!(live.version, before.version);
    Ok(())
}

#[test]
fn legal_hold_published_after_evaluation_conflicts_the_stale_delete() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let node = Node::open(&image(dir.path())?)?;
    let dataset = node.dataset()?;
    let (before, now_ms) = put_expirable(&node, &dataset)?;

    let objects = node.objects.clone();
    let dataset_id = dataset.dataset_id;
    let ilm = node.ilm_with_hook(Box::new(move || {
        objects
            .put_object_bytes(
                dataset_id,
                KEY,
                b"protected-body",
                ObjectCondition::Version(before.version),
                &meta(model::time::now_secs(), &[LEGAL_HOLD]),
            )
            .map(|_| ())
    }))?;
    let report = ilm.tick_at(now_ms, None)?;

    assert_eq!(report.skipped_conflict, 1, "{report:?}");
    assert_eq!(report.expired_objects, 0, "{report:?}");
    let live = node.objects.head_object(dataset.dataset_id, KEY)?;
    assert_ne!(live.version, before.version);
    assert!(has_legal_hold(&live));

    // The next sweep evaluates the current hold and leaves the entry live.
    let report = ilm.tick_at(now_ms, None)?;
    assert_eq!(report.skipped_worm, 1, "{report:?}");
    assert!(has_legal_hold(
        &node.objects.head_object(dataset.dataset_id, KEY)?
    ));
    Ok(())
}

#[test]
fn expiry_approved_before_a_seal_stays_deleted_and_the_seal_still_commits() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let node = Node::open(&image(dir.path())?)?;
    let dataset = node.dataset()?;
    let (_, now_ms) = put_expirable(&node, &dataset)?;

    let report = node.ilm(node.objects.clone())?.tick_at(now_ms, None)?;
    assert_eq!(report.expired_objects, 1, "{report:?}");
    node.seal("worm-after-expiry", now_ms)?;

    assert!(matches!(
        node.objects.head_object(dataset.dataset_id, KEY),
        Err(Error::NotFound)
    ));
    let locks = node.router.primary_shard().list_worm_locks()?;
    assert_eq!(locks.len(), 1);
    assert_eq!(locks[0].lock_id, "worm-after-expiry");
    Ok(())
}

#[test]
fn stale_plan_executed_after_restart_rechecks_the_durable_lock() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let image = image(dir.path())?;
    let (dataset, before, now_ms) = {
        let node = Node::open(&image)?;
        let dataset = node.dataset()?;
        let (before, now_ms) = put_expirable(&node, &dataset)?;
        node.seal("worm-before-restart", now_ms)?;
        (dataset, before, now_ms)
    };

    // The plan was decided before the lock existed; it is executed by the restarted node.
    let node = Node::open(&image)?;
    let ilm = node.ilm(node.objects.clone())?;
    let mut report = IlmTickReport::default();
    ilm.execute_expirations(
        &expire_policy(),
        &dataset,
        &[IlmPlannedAction {
            dataset_id: dataset.dataset_id.0,
            key: KEY.into(),
            rule_id: "expire-old".into(),
            age_days: 40,
            size_bytes: before.size,
        }],
        &BTreeMap::from([(KEY.to_owned(), before.version)]),
        &mut RetentionView::read(&node.router, now_ms)?,
        &mut report,
    )?;

    assert_eq!(report.skipped_worm, 1, "{report:?}");
    assert_eq!(report.expired_objects, 0, "{report:?}");
    assert_eq!(
        node.objects.head_object(dataset.dataset_id, KEY)?.version,
        before.version
    );
    Ok(())
}

/// Replaces listed `application_metadata` for one key with a recognized `GAMJA_S3_META\0` prefix
/// followed by unreadable JSON, and supplies a valid modification timestamp on listed objects so
/// each object would qualify for expiration absent retention protection, while delegating every
/// read and delete to the real store.
struct CorruptListedMeta {
    inner: Arc<dyn ObjectService>,
    key: &'static str,
    corrupt_meta: Vec<u8>,
    modified_secs: u64,
}

impl ObjectService for CorruptListedMeta {
    contracts::delegate_object_service!(
        self => self.inner;
        head_object, put_object, get_range, delete_object, rename_object,
    );

    fn list_objects(
        &self,
        dataset: DatasetId,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<ObjectPage> {
        let mut page = self.inner.list_objects(dataset, prefix, after, limit)?;
        for obj in &mut page.objects {
            obj.modified_unix_seconds = Some(self.modified_secs);
            if obj.key == self.key {
                obj.application_metadata = self.corrupt_meta.clone();
            }
        }
        Ok(page)
    }
}

#[test]
fn unreadable_retention_metadata_is_excluded_without_stalling_valid_or_absent_objects() -> Result<()>
{
    let dir = tempfile::tempdir()?;
    let node = Node::open(&image(dir.path())?)?;
    let dataset = node.dataset()?;
    let (unreadable_before, now_ms) = put_expirable(&node, &dataset)?;
    let created_secs = now_ms / 1000 - 40 * DAY_SECS;
    let valid_key = "logs/valid.bin";
    let absent_meta_key = "logs/absent-meta.bin";
    node.objects.put_object_bytes(
        dataset.dataset_id,
        valid_key,
        b"valid-body",
        ObjectCondition::Missing,
        &meta(created_secs, &[]),
    )?;
    node.objects.put_object_bytes(
        dataset.dataset_id,
        absent_meta_key,
        b"absent-meta-body",
        ObjectCondition::Missing,
        b"",
    )?;

    let mut corrupt_meta = S3_METADATA_MAGIC.to_vec();
    corrupt_meta.extend_from_slice(b"{not-valid-json");
    assert!(object_meta::decode(&corrupt_meta).is_err());

    let ilm = node.ilm(Arc::new(CorruptListedMeta {
        inner: node.objects.clone(),
        key: KEY,
        corrupt_meta,
        modified_secs: created_secs,
    }))?;
    let report = ilm.tick_at(now_ms, None)?;

    assert_eq!(report.objects_scanned, 3, "{report:?}");
    assert_eq!(report.skipped_worm, 1, "{report:?}");
    assert_eq!(report.skipped_untracked, 0, "{report:?}");
    assert_eq!(report.expired_objects, 2, "{report:?}");
    assert_eq!(ilm.stats().skipped_worm_total, 1);
    assert_eq!(
        node.objects.head_object(dataset.dataset_id, KEY)?.version,
        unreadable_before.version
    );
    assert!(matches!(
        node.objects.head_object(dataset.dataset_id, valid_key),
        Err(Error::NotFound)
    ));
    assert!(matches!(
        node.objects
            .head_object(dataset.dataset_id, absent_meta_key),
        Err(Error::NotFound)
    ));
    Ok(())
}
