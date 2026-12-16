//! Regression coverage for #1012: hard quota is reserved before an object or file write is
//! published, committed after publication, and released on every failure path.

use super::AgentQuotaRuntime;
use crate::catalog::Catalog;
use contracts::{
    ObjectService,
    containers::{Create, Directory, Kind as ContainerKind, UploadActivity},
    files::{FileKind, FileSetAttributes, FilesPort, FilesWriteIoPort},
    ops::{QuotaRule, TenantQuota},
};
use model::{DatasetId, Error, ObjectCondition, ObjectInfo, ObjectPage, Result};
use pool::{Pool, QuotaScope};
use std::{
    io::{self, Read, Write},
    sync::{
        Arc, Barrier, OnceLock,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

pub(super) const HARD: u64 = 1_000;

// Field order is drop order: the runtime and owner close before the approval workers stop and
// the backing image directory is removed.
pub(super) struct Fixture {
    pub(super) quota: Arc<AgentQuotaRuntime>,
    pub(super) dataset: DatasetId,
    pub(super) owner: Arc<pool::approval::Owner>,
    _approval: crate::lifecycle::ApprovalWorkers,
    _dir: tempfile::TempDir,
}

/// Boot a single-image owner with one bucket `name` and a hard cap of [`HARD`] on `tenant_id`.
pub(super) fn fixture(name: &str, tenant_id: &str) -> Result<Fixture> {
    struct NoUploads;
    impl UploadActivity for NoUploads {
        fn has_pending(&self, _: DatasetId) -> Result<bool> {
            Ok(false)
        }
    }
    let dir = tempfile::tempdir()?;
    let image = dir.path().join("reserve-quota.img");
    drop(Pool::create_image(
        &image,
        16 << 20,
        volume::Limits::default(),
    )?);
    let owner = Arc::new(pool::approval::Owner::open_for_serving(
        &[image],
        volume::Limits::default(),
    )?);
    let approval = crate::lifecycle::ApprovalWorkers::start(&[(owner.as_ref(), 2)])?;
    let router = Arc::new(pool::MicroStoreRouter::for_primary_owner(owner.clone())?);
    let mut cfg: crate::AgentConfig = toml::from_str("devices = []").unwrap();
    cfg.datasets.buckets_enabled = true;
    let catalog = Catalog::open(
        owner.clone(),
        Arc::clone(&router),
        &cfg,
        None,
        Arc::new(NoUploads),
    )?;
    let bucket = catalog.create(Create {
        kind: ContainerKind::Bucket,
        name: name.into(),
        read_only: false,
        uid: None,
        gid: None,
        mode: None,
        creation_token: None,
    })?;
    let quota = Arc::new(AgentQuotaRuntime::new(router, catalog)?);
    quota.sync_from_quotas(&[TenantQuota {
        tenant_id: tenant_id.into(),
        limits: QuotaRule {
            soft_bytes: 0,
            hard_bytes: HARD,
            max_iops: 0,
            max_bandwidth_bps: 0,
            warn_at_pct: 80,
        },
    }])?;
    Ok(Fixture {
        quota,
        dataset: DatasetId(bucket.dataset),
        owner,
        _approval: approval,
        _dir: dir,
    })
}

pub(super) type Hook = Box<dyn Fn() + Send + Sync>;

/// Object backend that runs `during_publish` while a put is in flight and can fail publication.
pub(super) struct HookObjects {
    pub(super) inner: Arc<dyn ObjectService>,
    pub(super) during_publish: OnceLock<Hook>,
    pub(super) fail_publish: AtomicBool,
}

impl ObjectService for HookObjects {
    fn head_object(&self, dataset: DatasetId, key: &str) -> Result<ObjectInfo> {
        self.inner.head_object(dataset, key)
    }

    fn put_object(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &mut dyn Read,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<model::PutOutcome> {
        if let Some(hook) = self.during_publish.get() {
            hook();
        }
        if self.fail_publish.load(Ordering::Acquire) {
            io::copy(input, &mut io::sink())?;
            return Err(Error::Io(io::Error::other("injected publish failure")));
        }
        self.inner
            .put_object(dataset, key, input, condition, metadata)
    }

    fn get_range(
        &self,
        object: &ObjectInfo,
        offset: u64,
        len: u64,
        out: &mut dyn Write,
    ) -> Result<()> {
        self.inner.get_range(object, offset, len, out)
    }

    fn delete_object(&self, dataset: DatasetId, key: &str, cond: ObjectCondition) -> Result<()> {
        self.inner.delete_object(dataset, key, cond)
    }

    fn list_objects(
        &self,
        dataset: DatasetId,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<ObjectPage> {
        self.inner.list_objects(dataset, prefix, after, limit)
    }

    fn rename_object(&self, dataset: DatasetId, source: &str, destination: &str) -> Result<()> {
        self.inner.rename_object(dataset, source, destination)
    }
}

struct FailingReader {
    remaining: usize,
}

impl Read for FailingReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.remaining == 0 {
            return Err(io::Error::other("client disconnected"));
        }
        let n = buf.len().min(self.remaining);
        buf[..n].fill(b'x');
        self.remaining -= n;
        Ok(n)
    }
}

pub(super) fn is_exhausted<T>(result: &Result<T>) -> bool {
    matches!(result, Err(Error::ResourceExhausted(_)))
}

#[test]
fn in_flight_object_publish_holds_quota_and_failures_release_it() -> Result<()> {
    let fx = fixture("reserve", "bucket:reserve")?;
    let scope = QuotaScope::bucket("reserve");
    let ds = fx.dataset;
    let hook = Arc::new(HookObjects {
        inner: fx.owner.user_objects(),
        during_publish: OnceLock::new(),
        fail_publish: AtomicBool::new(false),
    });
    let svc = fx.quota.wrap_objects(hook.clone());

    // While a 600-byte put is publishing, its growth is reserved: a concurrent 600-byte put
    // is rejected even though committed usage is still zero.
    let nested_rejected = Arc::new(AtomicBool::new(false));
    let armed = Arc::new(AtomicBool::new(true));
    {
        let (svc, quota, scope) = (Arc::clone(&svc), Arc::clone(&fx.quota), scope.clone());
        let (nested_rejected, armed) = (Arc::clone(&nested_rejected), Arc::clone(&armed));
        let installed = hook.during_publish.set(Box::new(move || {
            if !armed.swap(false, Ordering::AcqRel) {
                return;
            }
            assert_eq!(quota.enforcer().reserved_bytes(&scope), 600);
            assert_eq!(quota.enforcer().usage(&scope).unwrap().logical_bytes, 0);
            let nested = svc.put_object_bytes(ds, "b", &[b'b'; 600], ObjectCondition::Missing, b"");
            nested_rejected.store(is_exhausted(&nested), Ordering::Release);
        }));
        assert!(installed.is_ok());
    }
    svc.put_object_bytes(ds, "a", &[b'a'; 600], ObjectCondition::Missing, b"")?
        .into_info();
    assert!(nested_rejected.load(Ordering::Acquire));
    assert_eq!(fx.quota.enforcer().usage(&scope)?.logical_bytes, 600);
    assert_eq!(fx.quota.enforcer().reserved_bytes(&scope), 0);

    // Publish failure releases the reservation without committing usage.
    hook.fail_publish.store(true, Ordering::Release);
    assert!(
        svc.put_object_bytes(ds, "c", &[b'c'; 400], ObjectCondition::Missing, b"")
            .is_err()
    );
    let mut streamed = &[b'c'; 400][..];
    assert!(
        svc.put_object(ds, "c", &mut streamed, ObjectCondition::Missing, b"")
            .is_err()
    );
    hook.fail_publish.store(false, Ordering::Release);
    assert_eq!(fx.quota.enforcer().reserved_bytes(&scope), 0);
    assert_eq!(fx.quota.enforcer().usage(&scope)?.logical_bytes, 600);

    // A streamed body aborted by the client releases every chunk it reserved.
    let mut aborted = FailingReader { remaining: 300 };
    assert!(
        svc.put_object(ds, "d", &mut aborted, ObjectCondition::Missing, b"")
            .is_err()
    );
    assert_eq!(fx.quota.enforcer().reserved_bytes(&scope), 0);

    // A streamed body crossing the cap fails closed and releases its partial reservation.
    let mut oversized = &[b'e'; 401][..];
    assert!(is_exhausted(&svc.put_object(
        ds,
        "e",
        &mut oversized,
        ObjectCondition::Missing,
        b""
    )));
    assert_eq!(fx.quota.enforcer().reserved_bytes(&scope), 0);

    // A precondition failure on publish (key exists) releases the reservation too.
    assert!(
        svc.put_object_bytes(ds, "a", &[b'a'; 10], ObjectCondition::Missing, b"")
            .is_err()
    );
    assert_eq!(fx.quota.enforcer().reserved_bytes(&scope), 0);

    // Exact boundary: the remaining 400 bytes are admitted, one more byte is not.
    svc.put_object_bytes(ds, "f", &[b'f'; 400], ObjectCondition::Missing, b"")?
        .into_info();
    assert!(is_exhausted(&svc.put_object_bytes(
        ds,
        "g",
        b"g",
        ObjectCondition::Missing,
        b""
    )));
    assert_eq!(fx.quota.enforcer().usage(&scope)?.logical_bytes, HARD);
    assert_eq!(fx.quota.enforcer().reserved_bytes(&scope), 0);
    Ok(())
}

#[test]
fn concurrent_object_writers_at_the_hard_cap_never_over_admit() -> Result<()> {
    const WRITERS: usize = 8;
    let fx = fixture("race", "bucket:race")?;
    let scope = QuotaScope::bucket("race");
    let svc = fx.quota.wrap_objects(fx.owner.user_objects());
    let barrier = Barrier::new(WRITERS);
    let admitted = AtomicUsize::new(0);
    std::thread::scope(|s| {
        for writer in 0..WRITERS {
            let (svc, barrier, admitted) = (&svc, &barrier, &admitted);
            s.spawn(move || {
                barrier.wait();
                let key = format!("k{writer}");
                match svc.put_object_bytes(
                    fx.dataset,
                    &key,
                    &[b'r'; 250],
                    ObjectCondition::Missing,
                    b"",
                ) {
                    Ok(_) => {
                        admitted.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(err) => assert!(matches!(err, Error::ResourceExhausted(_)), "{err:?}"),
                }
            });
        }
    });
    // Every admitted write publishes, so exactly HARD / 250 writers fit under the cap.
    assert_eq!(admitted.load(Ordering::Relaxed), 4);
    assert_eq!(fx.quota.enforcer().usage(&scope)?.logical_bytes, HARD);
    assert_eq!(fx.quota.enforcer().reserved_bytes(&scope), 0);
    Ok(())
}

#[test]
fn concurrent_file_writers_reserve_before_publish_and_release_on_failure() -> Result<()> {
    const WRITERS: usize = 8;
    let fx = fixture("files", "*")?;
    let scope = QuotaScope::tenant("*");
    let files = fx.owner.filesystem(fx.dataset, true)?;
    let root = files.root();
    let attrs = FileSetAttributes {
        mode: Some(0o644),
        ..Default::default()
    };
    let inodes = (0..WRITERS)
        .map(|i| files.create_node(root, &format!("f{i}"), FileKind::File, &attrs, None))
        .collect::<std::result::Result<Vec<_>, _>>()
        .unwrap();
    let port = fx.quota.wrap_files(fx.dataset, files as Arc<dyn FilesPort>);

    // A write the backend rejects releases its reservation and commits nothing.
    assert!(port.write(u64::MAX, 0, &[0u8; 500]).is_err());
    assert_eq!(fx.quota.enforcer().reserved_bytes(&scope), 0);
    assert_eq!(fx.quota.enforcer().usage(&scope)?.logical_bytes, 0);

    let barrier = Barrier::new(WRITERS);
    let admitted = AtomicUsize::new(0);
    std::thread::scope(|s| {
        for &inode in &inodes {
            let (port, barrier, admitted) = (&port, &barrier, &admitted);
            s.spawn(move || {
                barrier.wait();
                if port.write(inode, 0, &[0xF1; 250]).is_ok() {
                    admitted.fetch_add(1, Ordering::Relaxed);
                }
            });
        }
    });
    assert_eq!(admitted.load(Ordering::Relaxed), 4);
    assert_eq!(fx.quota.enforcer().usage(&scope)?.logical_bytes, HARD);
    assert_eq!(fx.quota.enforcer().reserved_bytes(&scope), 0);
    Ok(())
}

#[test]
fn committed_write_does_not_double_count_its_own_reservation_for_soft_warning() -> Result<()> {
    // Warn threshold is 80% of HARD (800): two 300-byte writes stay below it, a third crosses it.
    let fx = fixture("soft", "bucket:soft")?;
    let scope = QuotaScope::bucket("soft");
    let svc = fx.quota.wrap_objects(fx.owner.user_objects());
    svc.put_object_bytes(fx.dataset, "a", &[b'a'; 300], ObjectCondition::Missing, b"")?
        .into_info();
    svc.put_object(
        fx.dataset,
        "b",
        &mut io::Cursor::new(vec![b'b'; 300]),
        ObjectCondition::Missing,
        b"",
    )?
    .into_info();
    assert_eq!(fx.quota.enforcer().usage(&scope)?.logical_bytes, 600);
    assert_eq!(fx.quota.soft_warnings_total(), 0);
    svc.put_object_bytes(fx.dataset, "c", &[b'c'; 300], ObjectCondition::Missing, b"")?
        .into_info();
    assert_eq!(fx.quota.soft_warnings_total(), 1);
    assert_eq!(fx.quota.enforcer().reserved_bytes(&scope), 0);
    Ok(())
}

#[test]
fn committed_peer_remains_reserved_until_its_own_settlement() -> Result<()> {
    let fx = fixture("overlap", "bucket:overlap")?;
    let ds = fx.dataset;
    let q = &fx.quota;
    let scope = QuotaScope::bucket("overlap");
    let scopes = std::slice::from_ref(&scope);
    let committed = Barrier::new(2);
    let settle = Barrier::new(2);
    let first = q.admit_known_write(ds, scopes, 250, 250)?;
    let peer = q.admit_known_write(ds, scopes, 250, 250)?;
    let backend = fx.owner.user_objects();
    backend.put_object_bytes(ds, "first", &[1; 250], ObjectCondition::Missing, &[])?;
    std::thread::scope(|threads| -> Result<()> {
        let worker = threads.spawn(|| {
            let result =
                backend.put_object_bytes(ds, "peer", &[2; 250], ObjectCondition::Missing, &[]);
            committed.wait();
            settle.wait();
            result?;
            q.refresh_after_commit(ds, scopes, 250, peer);
            Ok::<_, Error>(())
        });
        committed.wait();
        q.refresh_after_commit(ds, scopes, 250, first);
        let used = q.tracked_dataset_bytes(ds);
        let reserved = q.enforcer().reserved_bytes(&scope);
        let remaining = q.admit_known_write(ds, scopes, 500, 500);
        settle.wait();
        worker.join().unwrap()?;
        assert_eq!((used, reserved), (250, 250));
        let remaining = remaining?;
        assert!(is_exhausted(&q.admit_known_write(ds, scopes, 1, 1)));
        backend.put_object_bytes(ds, "last", &[3; 500], ObjectCondition::Missing, &[])?;
        q.refresh_after_commit(ds, scopes, 500, remaining);
        Ok(())
    })?;
    assert_eq!(fx.owner.runtime().durable_dataset_bytes(ds)?, Some(HARD));
    assert_eq!(q.tracked_dataset_bytes(ds), HARD);
    assert_eq!(q.enforcer().usage(&scope)?.logical_bytes, HARD);
    assert_eq!(q.enforcer().reserved_bytes(&scope), 0);
    Ok(())
}
