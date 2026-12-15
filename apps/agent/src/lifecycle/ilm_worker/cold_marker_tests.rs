//! Deterministic ILM page preparation tests. The object and marker reads are in-memory
//! ports so an injected failure never depends on disk corruption or timing.
use super::*;
use crate::catalog::Catalog;
use contracts::{
    ObjectService,
    containers::UploadActivity,
    object_meta::S3_METADATA_VERSION,
    ops::{IlmAction, IlmRule},
    test_support::MemObjects,
};
use model::ObjectCondition;
use placement::MediaClass;
use pool::{
    DiskSpec, MicroStoreConfig, MicroStoreRouter, PrimaryMicroStoreSpec, quota_ilm::MS_PER_DAY,
};
use std::sync::Arc;

const CREATED_SECS: u64 = 1_700_000_000;
const NOW_MS: u64 = CREATED_SECS * 1000 + 30 * MS_PER_DAY;

struct NoUploads;
impl UploadActivity for NoUploads {
    fn has_pending(&self, _: DatasetId) -> Result<bool> {
        Ok(false)
    }
}

struct Fixture {
    runtime: AgentIlmRuntime,
    objects: Arc<MemObjects>,
    target: ResolvedDataset,
    _dir: tempfile::TempDir,
}

impl Fixture {
    fn new(batch_size: usize) -> Result<Self> {
        let dir = tempfile::tempdir()?;
        let image = dir.path().join("primary.img");
        let limits = volume::Limits::default();
        drop(pool::Pool::create_image(&image, 32 << 20, limits.clone())?);
        let owner = Arc::new(pool::approval::Owner::open_for_serving(&[image], limits)?);
        let router = Arc::new(MicroStoreRouter::open_with_primary_and_fabric(
            PrimaryMicroStoreSpec {
                config: MicroStoreConfig::default(),
                primary_owner: owner.clone(),
                primary_disk_id: "disk-0".into(),
                primary_media_class: MediaClass::Nvme,
                extra_disks: (1..4)
                    .map(|i| DiskSpec {
                        disk_id: format!("disk-{i}"),
                        control_path: dir.path().join(format!("disk-{i}.img")),
                        devices: Vec::new(),
                        media_class: MediaClass::Nvme,
                        shards_override: Some(1),
                    })
                    .collect(),
                image_capacity: 32 << 20,
                fabric: None,
                branch_frame_format: contracts::branch::BranchFrameFormatSource::new_gjbr02(),
            },
        )?);
        assert_eq!(router.shards().len(), 4);
        let catalog = Catalog::open(
            owner.clone(),
            router.clone(),
            &toml::from_str("devices = []").unwrap(),
            None,
            Arc::new(NoUploads),
        )?;
        let objects = Arc::new(MemObjects::new().with_modified_unix_seconds(Some(CREATED_SECS)));
        let runtime = AgentIlmRuntime::new(
            router,
            owner.runtime().clone(),
            catalog,
            objects.clone(),
            batch_size,
        );
        Ok(Self {
            runtime,
            objects,
            target: ResolvedDataset {
                name: "test-bucket".into(),
                dataset_id: DatasetId(1),
            },
            _dir: dir,
        })
    }

    fn put(&self, key: &str) -> Result<ObjectVersion> {
        Ok(self
            .objects
            .put_bytes(self.target.dataset_id, key, b"x")?
            .version)
    }

    fn put_metadata_cold(&self, key: &str) -> Result<ObjectVersion> {
        let metadata = object_meta::encode(&ObjectMeta {
            checksums: BTreeMap::new(),
            content_encoding: None,
            content_type: "application/octet-stream".into(),
            etag: "cold".into(),
            metadata: BTreeMap::from([("X-Gamja-Storage-Class".into(), "CoLd".into())]),
            modified: CREATED_SECS,
            sse_kms: None,
            version: S3_METADATA_VERSION,
        })?;
        Ok(self
            .objects
            .put_object_bytes(
                self.target.dataset_id,
                key,
                b"x",
                ObjectCondition::Missing,
                &metadata,
            )?
            .info()
            .version)
    }
}

fn rule(id: &str, prefix: &str, action: IlmAction) -> IlmRule {
    IlmRule {
        id: id.into(),
        prefix: prefix.into(),
        action,
        enabled: true,
    }
}

fn policy(rules: Vec<IlmRule>) -> IlmPolicy {
    IlmPolicy {
        policy_id: "test-policy".into(),
        dataset: "test-bucket".into(),
        rules,
        updated_at_ms: NOW_MS,
    }
}

#[test]
fn expire_only_page_never_reads_markers() -> Result<()> {
    let fixture = Fixture::new(2)?;
    let expired = fixture.put("logs/expired")?;
    fixture.put("other/unmatched")?;
    let cursor_key = ("test-policy".into(), fixture.target.dataset_id.0);
    let retention = RetentionView::read(&fixture.runtime.router, NOW_MS)?;
    let policy = policy(vec![rule(
        "expire",
        "logs/",
        IlmAction::Expire { after_days: 30 },
    )]);
    let mut report = IlmTickReport::default();

    let batch = fixture
        .runtime
        .prepare_target_batch(
            &policy,
            &fixture.target,
            &retention,
            NOW_MS,
            &mut report,
            |_, _, _| panic!("an expire-only page must not read cold markers"),
        )?
        .expect("eligible target");

    assert_eq!(report.objects_scanned, 2);
    assert_eq!(batch.plan.to_expire.len(), 1);
    assert_eq!(batch.plan.to_expire[0].key, "logs/expired");
    assert_eq!(batch.versions["logs/expired"], expired);
    assert!(batch.plan.to_cold.is_empty());
    assert_eq!(fixture.runtime.cursors.get(&cursor_key), Some(None));
    Ok(())
}

#[test]
fn transition_read_failure_retries_same_page_and_preserves_precedence() -> Result<()> {
    let fixture = Fixture::new(8)?;
    fixture.put("01-previous")?;
    let expired = fixture.put("02-cold/expire")?;
    fixture.put_metadata_cold("02-cold/metadata")?;
    let marked = fixture.put("02-cold/marked")?;
    let retry = fixture.put("02-cold/retry")?;
    let stale_marker = fixture.put("02-cold/stale")?;
    let stale = fixture.put("02-cold/stale")?;
    assert_ne!(stale_marker, stale);
    fixture.put("03-young")?;
    fixture.put("04-disabled")?;
    fixture.put("05-unmatched")?;
    fixture.put("06-next")?;

    let mut disabled = rule(
        "disabled",
        "04-",
        IlmAction::TransitionCold { after_days: 1 },
    );
    disabled.enabled = false;
    let policy = policy(vec![
        rule(
            "z-transition",
            "02-cold/",
            IlmAction::TransitionCold { after_days: 30 },
        ),
        rule(
            "z-expire",
            "02-cold/expire",
            IlmAction::Expire { after_days: 30 },
        ),
        rule(
            "a-transition",
            "02-cold/",
            IlmAction::TransitionCold { after_days: 30 },
        ),
        rule(
            "a-expire",
            "02-cold/expire",
            IlmAction::Expire { after_days: 30 },
        ),
        rule(
            "too-young",
            "03-",
            IlmAction::TransitionCold { after_days: 31 },
        ),
        disabled,
    ]);
    let cursor_key = (policy.policy_id.clone(), fixture.target.dataset_id.0);
    let initial_cursor = Some("01-previous".into());
    fixture
        .runtime
        .cursors
        .insert(cursor_key.clone(), initial_cursor.clone());
    let retention = RetentionView::read(&fixture.runtime.router, NOW_MS)?;
    let mut report = IlmTickReport::default();
    let mut calls = Vec::new();
    let result = fixture.runtime.prepare_target_batch(
        &policy,
        &fixture.target,
        &retention,
        NOW_MS,
        &mut report,
        |dataset, key, version| {
            assert_eq!(dataset, fixture.target.dataset_id);
            calls.push((key.to_owned(), version));
            match key {
                "02-cold/marked" => Ok(version == marked),
                "02-cold/retry" => Err(Error::ResourceExhausted("transient marker read".into())),
                _ => panic!("unexpected marker read: {key}"),
            }
        },
    );
    assert!(matches!(result, Err(Error::ResourceExhausted(_))));
    assert_eq!(
        calls,
        [
            ("02-cold/marked".into(), marked),
            ("02-cold/retry".into(), retry)
        ]
    );
    assert_eq!(
        fixture.runtime.cursors.get(&cursor_key),
        Some(initial_cursor)
    );

    calls.clear();
    let mut retry_report = IlmTickReport::default();
    let batch = fixture
        .runtime
        .prepare_target_batch(
            &policy,
            &fixture.target,
            &retention,
            NOW_MS,
            &mut retry_report,
            |dataset, key, version| {
                assert_eq!(dataset, fixture.target.dataset_id);
                calls.push((key.to_owned(), version));
                match key {
                    "02-cold/marked" => Ok(version == marked),
                    "02-cold/retry" => Ok(false),
                    "02-cold/stale" => Ok(version == stale_marker),
                    _ => panic!("unexpected marker read: {key}"),
                }
            },
        )?
        .expect("eligible retry target");
    assert_eq!(retry_report.objects_scanned, 8);
    assert_eq!(
        calls,
        [
            ("02-cold/marked".into(), marked),
            ("02-cold/retry".into(), retry),
            ("02-cold/stale".into(), stale),
        ]
    );
    assert_eq!(batch.plan.to_expire.len(), 1);
    assert_eq!(batch.plan.to_expire[0].key, "02-cold/expire");
    assert_eq!(batch.plan.to_expire[0].rule_id, "a-expire");
    assert_eq!(batch.plan.to_expire[0].age_days, 30);
    assert_eq!(batch.versions["02-cold/expire"], expired);
    assert_eq!(
        batch
            .plan
            .to_cold
            .iter()
            .map(|action| (action.key.as_str(), action.rule_id.as_str()))
            .collect::<Vec<_>>(),
        [
            ("02-cold/retry", "a-transition"),
            ("02-cold/stale", "a-transition")
        ],
    );
    assert_eq!(batch.versions["02-cold/retry"], retry);
    assert_eq!(batch.versions["02-cold/stale"], stale);
    assert_eq!(
        fixture.runtime.cursors.get(&cursor_key),
        Some(Some("05-unmatched".into()))
    );
    Ok(())
}

#[test]
fn refresh_keeps_last_valid_state_until_recovery() -> Result<()> {
    let fixture = Fixture::new(2)?;
    let rt = &fixture.runtime;
    let apply = |items| {
        crate::lifecycle::refresh(
            "ILM",
            &rt.counters.controller_sync_errors_total,
            items,
            |items| rt.sync_policies(items),
        )
    };
    let valid = policy(vec![]);
    assert!(apply(Ok(vec![valid.clone()])));
    let key = (valid.policy_id.clone(), 1);
    rt.cursors.insert(key.clone(), Some("next".into()));
    let last = rt.stats().last_sync_ok_ms;
    assert_ne!(last, 0);
    let invalid = IlmPolicy {
        policy_id: String::new(),
        ..valid.clone()
    };
    for (count, input) in [(1, Err(Error::NotFound)), (2, Ok(vec![invalid]))] {
        assert!(!apply(input));
        assert_eq!(rt.stats().controller_sync_errors_total, count);
        assert_eq!(rt.stats().last_sync_ok_ms, last);
        assert_eq!(rt.active_policies(), std::slice::from_ref(&valid));
        assert_eq!(rt.cursors.get(&key), Some(Some("next".into())));
    }
    assert!(apply(Ok(vec![])));
    assert!(rt.active_policies().is_empty());
    assert_eq!(rt.stats().controller_sync_errors_total, 2);
    assert!(rt.cursors.is_empty());
    Ok(())
}
