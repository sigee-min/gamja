//! Regression coverage for #1015: buffered and streaming bandwidth pacing under a controlled
//! clock across rates and chunk sizes, and zero-charge multi-scope refusal semantics.

use super::{AgentQuotaRuntime, PacingClock};
use crate::catalog::Catalog;
use contracts::{
    ObjectService,
    containers::{Create, Directory, Kind as ContainerKind, UploadActivity},
    files::{EntryCondition, FilesReadIoPort, FilesWriteIoPort},
    ops::{QuotaRule, TenantQuota},
    puts::{PreparingPut, PutFuture, PutPreparation, PutWork, PutWorker, VerifiedPut},
    upload::UploadControl,
};
use model::{DatasetId, Error, ObjectCondition, ObjectInfo, Result, time::Clock};
use pool::{DiskSpec, MicroStoreConfig, MicroStoreRouter, QuotaScope, RateLimitDecision};
use std::{
    io::{Cursor, Read},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    task::{Context, Poll, Waker},
    time::{Duration, Instant},
};

struct ControlledClock {
    now: AtomicU64,
    stalled: AtomicBool,
    wall_wait: AtomicBool,
    waiting: tokio::sync::Notify,
}

impl ControlledClock {
    fn new(start_ms: u64) -> Arc<Self> {
        Arc::new(Self {
            now: AtomicU64::new(start_ms),
            stalled: AtomicBool::new(false),
            wall_wait: AtomicBool::new(false),
            waiting: tokio::sync::Notify::new(),
        })
    }

    fn advance(&self, delta_ms: u64) {
        self.now.fetch_add(delta_ms, Ordering::AcqRel);
    }
}

impl Clock for ControlledClock {
    fn now_ms(&self) -> u64 {
        self.now.load(Ordering::Acquire)
    }
}

impl PacingClock for ControlledClock {
    #[allow(clippy::disallowed_methods)] // Exercise the real bounded blocking pacing wait.
    fn wait(&self, delay: Duration) {
        if self.stalled.load(Ordering::Acquire) {
            self.waiting.notify_one();
            std::thread::sleep(delay);
        } else {
            if self.wall_wait.load(Ordering::Acquire) {
                std::thread::sleep(delay);
            }
            self.advance(u64::try_from(delay.as_millis()).unwrap());
        }
    }

    fn wait_async<'a>(&'a self, delay: Duration, control: &'a UploadControl) -> PutFuture<'a, ()> {
        Box::pin(async move {
            control.check()?;
            if self.stalled.load(Ordering::Acquire) {
                self.waiting.notify_one();
                control.run(std::future::pending::<()>()).await?;
            } else {
                self.advance(u64::try_from(delay.as_millis()).unwrap());
            }
            Ok(())
        })
    }
}

struct PacingFixture {
    clock: Arc<ControlledClock>,
    quota: Arc<AgentQuotaRuntime>,
    dataset: DatasetId,
    objects: Arc<dyn ObjectService>,
    _approval: crate::lifecycle::ApprovalWorkers,
    _dir: tempfile::TempDir,
}

fn fixture(bucket_name: &str, quotas: &[TenantQuota]) -> Result<PacingFixture> {
    struct NoUploads;
    impl UploadActivity for NoUploads {
        fn has_pending(&self, _: DatasetId) -> Result<bool> {
            Ok(false)
        }
    }
    let dir = tempfile::tempdir()?;
    let router = Arc::new(MicroStoreRouter::open_with_image_capacity(
        MicroStoreConfig::default(),
        vec![DiskSpec {
            disk_id: "pacing".into(),
            control_path: dir.path().join("disk"),
            devices: Vec::new(),
            media_class: placement::MediaClass::Nvme,
            shards_override: Some(4),
        }],
        16 << 20,
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    )?);
    assert_eq!(router.shards().len(), 4);
    let shards = router.shards();
    let specs: Vec<_> = shards.iter().map(|s| (s.owner.as_ref(), 1)).collect();
    let approval = crate::lifecycle::ApprovalWorkers::start(&specs)?;
    drop(shards);
    let owner = router.primary_owner();
    let mut cfg: crate::AgentConfig = toml::from_str("devices = []").unwrap();
    cfg.datasets.buckets_enabled = true;
    let catalog = Catalog::open(owner, Arc::clone(&router), &cfg, None, Arc::new(NoUploads))?;
    let bucket = catalog.create(Create {
        kind: ContainerKind::Bucket,
        name: bucket_name.into(),
        read_only: false,
        uid: None,
        gid: None,
        mode: None,
        creation_token: None,
    })?;
    let dataset = DatasetId(bucket.dataset);
    let objects = router.shard_for_dataset_healthy(dataset)?.user_objects();
    let clock = ControlledClock::new(1_000);
    let quota = Arc::new(AgentQuotaRuntime::with_clock(
        router,
        catalog,
        Arc::clone(&clock) as Arc<dyn PacingClock>,
    )?);
    quota.sync_from_quotas(quotas)?;
    Ok(PacingFixture {
        clock,
        quota,
        dataset,
        objects,
        _approval: approval,
        _dir: dir,
    })
}

fn bw_quota(tenant_id: &str, max_iops: u64, max_bandwidth_bps: u64) -> TenantQuota {
    TenantQuota {
        tenant_id: tenant_id.into(),
        limits: QuotaRule {
            soft_bytes: 0,
            hard_bytes: 0,
            max_iops,
            max_bandwidth_bps,
            warn_at_pct: 80,
        },
    }
}

#[test]
fn buffered_writes_make_finite_progress_across_rates() -> Result<()> {
    for rate_bps in [2_000u64, 4_096u64] {
        // 1. Buffered writes larger than the 1s burst (2.5x rate) make finite progress at rate_bps.
        let buffered_size = rate_bps * 5 / 2;
        let fix = fixture("buf-paced", &[bw_quota("bucket:buf-paced", 100, rate_bps)])?;
        let scopes = fix.quota.resolve_scopes(fix.dataset, false);

        // First oversized buffered write succeeds at t=1000ms (burst + 1.5s debt).
        let _r1 = fix
            .quota
            .admit_known_write(fix.dataset, &scopes, 0, buffered_size)?;
        // Immediate retry is rejected without extending debt.
        assert!(matches!(
            fix.quota
                .admit_known_write(fix.dataset, &scopes, 0, buffered_size),
            Err(Error::ResourceExhausted(_))
        ));
        // Still throttled at +2499ms, then admitted at +2500ms (= buffered_size / rate_bps).
        fix.clock.advance(2_499);
        assert!(matches!(
            fix.quota
                .admit_known_write(fix.dataset, &scopes, 0, buffered_size),
            Err(Error::ResourceExhausted(_))
        ));
        fix.clock.advance(1);
        let _r2 = fix
            .quota
            .admit_known_write(fix.dataset, &scopes, 0, buffered_size)?;
    }
    Ok(())
}

#[test]
fn multi_scope_refusal_leaves_non_throttled_scope_uncharged() -> Result<()> {
    let fix = fixture(
        "multi-scope",
        &[
            bw_quota("bucket:multi-scope", 2, 1_000),
            bw_quota("*", 1, 500),
        ],
    )?;
    let bucket_scope = QuotaScope::bucket("multi-scope");
    let wildcard_scope = QuotaScope::tenant("*");
    let scopes = vec![bucket_scope.clone(), wildcard_scope.clone()];

    // First 500-byte write consumes wildcard's full IOPS (1/1) and bandwidth (500/500),
    // and leaves bucket:multi-scope with 1 IOPS and 500 bytes.
    let _r1 = fix.quota.admit_known_write(fix.dataset, &scopes, 0, 500)?;

    // Second buffered write fails on wildcard; bucket:multi-scope must NOT be partially charged.
    assert!(matches!(
        fix.quota.admit_known_write(fix.dataset, &scopes, 0, 400),
        Err(Error::ResourceExhausted(_))
    ));
    assert_eq!(
        fix.quota
            .enforcer()
            .bandwidth_read_budget(std::slice::from_ref(&bucket_scope), fix.clock.now_ms()),
        Some(500)
    );

    // The nonblocking streaming grant also refuses without debiting the wide scope.
    assert!(
        fix.quota
            .enforcer()
            .grant_stream_bandwidth(&scopes, 400, fix.clock.now_ms())
            .is_err()
    );
    assert_eq!(
        fix.quota
            .enforcer()
            .bandwidth_read_budget(std::slice::from_ref(&bucket_scope), fix.clock.now_ms()),
        Some(500)
    );

    // bucket:multi-scope's remaining 1 IOPS and 500 bytes are still completely available.
    assert_eq!(
        fix.quota
            .enforcer()
            .check_rate_limit(&bucket_scope, 1, 500, fix.clock.now_ms())?,
        (RateLimitDecision::Allow, RateLimitDecision::Allow)
    );
    Ok(())
}

/// Test sink whose streamed reader uses an exact caller buffer size and whose staged
/// preparation publishes the bytes fed to it through the real storage backend.
struct SizedObjects {
    inner: Arc<dyn ObjectService>,
    read_size: usize,
}

impl ObjectService for SizedObjects {
    contracts::delegate_object_service!(self => self.inner;
        head_object, get_range, list_objects, delete_object, rename_object,
    );

    fn put_object(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &mut dyn Read,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<model::PutOutcome> {
        let mut buffer = vec![0; self.read_size];
        let mut body = Vec::new();
        loop {
            let n = input.read(&mut buffer)?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&buffer[..n]);
        }
        self.inner
            .put_object_bytes(dataset, key, &body, condition, metadata)
    }

    fn prepare_put(
        self: Arc<Self>,
        dataset: DatasetId,
        key: &str,
        bytes: usize,
    ) -> Result<Option<PutPreparation>> {
        Ok(Some(PutPreparation::Ingest(Box::new(TestPut {
            inner: self.inner.clone(),
            dataset,
            key: key.into(),
            body: Vec::with_capacity(bytes),
        }))))
    }
}

struct TestPut {
    inner: Arc<dyn ObjectService>,
    dataset: DatasetId,
    key: String,
    body: Vec<u8>,
}

impl PreparingPut for TestPut {
    fn ingest<'a>(
        &'a mut self,
        bytes: &'a [u8],
        control: &'a contracts::upload::UploadControl,
    ) -> PutFuture<'a, ()> {
        Box::pin(async move {
            control.check()?;
            self.body.extend_from_slice(bytes);
            Ok(())
        })
    }

    fn publish<'a>(
        self: Box<Self>,
        put: VerifiedPut,
        _: &'a dyn PutWorker,
    ) -> PutFuture<'a, model::PutOutcome> {
        Box::pin(async move {
            self.inner.put_object_bytes(
                self.dataset,
                &self.key,
                &self.body,
                put.condition,
                &put.metadata,
            )
        })
    }
}

struct InlineWorker;

impl PutWorker for InlineWorker {
    fn run(&self, work: PutWork) -> PutFuture<'_, ()> {
        work();
        Box::pin(async { Ok(()) })
    }
}

fn assert_published(
    fix: &PacingFixture,
    info: &ObjectInfo,
    payload: &[u8],
    scope: &QuotaScope,
) -> Result<()> {
    assert_eq!(info.size, payload.len() as u64);
    let mut output = Vec::new();
    fix.objects.get_range(info, 0, info.size, &mut output)?;
    assert_eq!(output, payload);
    assert_eq!(fix.quota.enforcer().reserved_bytes(scope), 0);
    assert_eq!(fix.quota.hard_rejections_total(), 0);
    Ok(())
}

#[test]
fn streaming_and_staged_publication_paces_independently_of_buffer_and_feed_size() -> Result<()> {
    for rate in [2_000u64, 4_096] {
        let fix = fixture("paced", &[bw_quota("bucket:paced", 100, rate)])?;
        let scope = QuotaScope::bucket("paced");
        let payload: Vec<_> = (0..rate * 3).map(|i| (i % 251) as u8).collect();
        for size in [512, rate as usize, 65_536] {
            let svc = fix.quota.wrap_objects(Arc::new(SizedObjects {
                inner: fix.objects.clone(),
                read_size: size,
            }));
            let start = fix.clock.now_ms();
            let info = svc.put_object(
                fix.dataset,
                "stream",
                &mut Cursor::new(&payload),
                ObjectCondition::Any,
                b"",
            )?;
            assert_published(&fix, info.info(), &payload, &scope)?;
            // Only the production pacing loop advances this clock during the upload. The
            // initial burst plus 2 seconds of refill suffice, including the final EOF probe.
            assert_eq!(fix.clock.now_ms() - start, 2_000);
            fix.clock.advance(1_000); // Refill between independent uploads.

            let start = fix.clock.now_ms();
            let Some(PutPreparation::Ingest(mut put)) =
                svc.prepare_put(fix.dataset, "staged", payload.len())?
            else {
                panic!("expected prepared ingest");
            };
            let control = UploadControl::current();
            for chunk in payload.chunks(size) {
                let mut ingestion = put.ingest(chunk, &control);
                let Poll::Ready(result) = ingestion
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                else {
                    panic!("deterministic pacing clock must complete without parking");
                };
                result?;
            }
            let mut publish = put.publish(
                VerifiedPut {
                    condition: ObjectCondition::Any,
                    metadata: vec![],
                    hold: Box::new(()),
                },
                &InlineWorker,
            );
            // The test publisher uses synchronous storage and the target lock is
            // uncontended; poll outside Tokio to avoid blocking its reactor.
            let Poll::Ready(info) = publish
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
            else {
                panic!("uncontended staged publication did not finish");
            };
            let info = info?;
            assert_published(&fix, info.info(), &payload, &scope)?;
            assert_eq!(fix.clock.now_ms() - start, 2_000);
            assert_eq!(
                fix.quota.enforcer().usage(&scope)?.logical_bytes,
                2 * payload.len() as u64
            );
            fix.clock.advance(1_000);
        }

        // Exercise the production idempotent publication port on the actual storage
        // backend as well as the sized test sink above.
        let service = fix.quota.wrap_objects(fix.objects.clone());
        let request = model::PublicationRequest {
            dataset_id: fix.dataset,
            key: "receipt".into(),
            request_id: model::ChunkId::from_bytes(b"receipt"),
            signature: model::ChunkId::from_bytes(&payload),
            condition: ObjectCondition::Missing,
            application_metadata: Vec::new(),
        };
        let start = fix.clock.now_ms();
        let info = service
            .publication()
            .unwrap()
            .put_object_once(&request, &mut Cursor::new(&payload))?;
        assert_published(&fix, info.info(), &payload, &scope)?;
        assert_eq!(fix.clock.now_ms() - start, 2_000);
    }
    Ok(())
}

#[test]
fn file_stream_paces_to_eof_and_hard_quota_refusal_does_not_wait() -> Result<()> {
    let rate = 1_000;
    let fix = fixture("file-paced", &[bw_quota("*", 100, rate)])?;
    let scope = QuotaScope::tenant("*");
    let files = fix
        .quota
        .router
        .shard_for_dataset_healthy(fix.dataset)?
        .filesystem(fix.dataset, true)?;
    let root = files.root();
    let port = fix.quota.wrap_files(fix.dataset, files);
    let payload = vec![0xAF; (rate * 3) as usize];
    let start = fix.clock.now_ms();
    let attrs = port.replace_file(
        root,
        "file",
        EntryCondition::Missing,
        b"",
        None,
        &mut Cursor::new(&payload),
    )?;
    assert_eq!(attrs.size, payload.len() as u64);
    let mut output = vec![0; payload.len()];
    assert_eq!(port.read(attrs.inode, 0, &mut output)?, payload.len());
    assert_eq!(output, payload);
    assert_eq!(fix.clock.now_ms() - start, 2_000);
    assert_eq!(fix.quota.enforcer().reserved_bytes(&scope), 0);
    assert_eq!(fix.quota.hard_rejections_total(), 0);

    // At an empty bandwidth bucket, a true capacity refusal must not wait, or publish
    // the replacement. Depleting the rate budget alone did not reject the preceding file.
    let mut hard = bw_quota("*", 100, rate);
    hard.limits.hard_bytes = payload.len() as u64;
    fix.quota.sync_from_quotas(&[hard])?;
    let start = fix.clock.now_ms();
    let svc = fix.quota.wrap_objects(fix.objects.clone());
    assert!(matches!(
        svc.put_object(
            fix.dataset,
            "over",
            &mut Cursor::new([1]),
            ObjectCondition::Missing,
            b""
        ),
        Err(Error::ResourceExhausted(_))
    ));
    assert!(matches!(
        svc.head_object(fix.dataset, "over"),
        Err(Error::NotFound)
    ));
    assert_eq!(fix.clock.now_ms(), start);
    assert_eq!(fix.quota.enforcer().reserved_bytes(&scope), 0);
    assert_eq!(fix.quota.hard_rejections_total(), 1);
    Ok(())
}

#[test]
fn real_tcp_mux_upload_survives_saturated_ingress_during_quota_progress() -> Result<()> {
    const TOKEN: &str = "0123456789abcdef0123456789abcdef";
    const FRAME: usize = 1024;
    // 640 small wire frames exceed the 128-entry TCP body queue even
    // when ingress packs adjacent frames into 4 KiB slabs, after the
    // initial 8-frame bandwidth burst and the storage pump's buffered frames.
    const RATE: u64 = 8 * FRAME as u64;
    let payload = vec![0xAC; 640 * FRAME];
    let mut rule = bw_quota("bucket:mux-paced", 100, RATE);
    rule.limits.hard_bytes = 2 * payload.len() as u64;
    let fix = fixture("mux-paced", &[rule])?;
    let scope = QuotaScope::bucket("mux-paced");

    struct FramedInput<'a>(&'a [u8]);
    impl Read for FramedInput<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let cap = buf.len().min(FRAME);
            self.0.read(&mut buf[..cap])
        }
    }

    // The mux holds each pending buffer's receive lease until its ingress send
    // completes. Observe a real send blocked beyond the old 50 ms limit
    // while the quota clock advances through successful refill/grant steps.
    struct IngressLease {
        clock: Arc<ControlledClock>,
        observed: Arc<AtomicBool>,
        acquired: Instant,
        start_ms: u64,
    }
    impl Drop for IngressLease {
        fn drop(&mut self) {
            if self.acquired.elapsed() >= Duration::from_millis(75)
                && self.clock.now_ms() > self.start_ms
            {
                self.observed.store(true, Ordering::Release);
                // Once the physical boundary has been exercised, finish
                // the remaining quota waits using the deterministic clock.
                self.clock.wall_wait.store(false, Ordering::Release);
            }
        }
    }

    let observed = Arc::new(AtomicBool::new(false));
    fix.clock.wall_wait.store(true, Ordering::Release);
    let mut config = transport::ServerConfig::loopback(0, TOKEN);
    config.max_workers = 1;
    config.io_worker_threads = Some(2);
    config.request_timeout = Duration::from_secs(5);
    config.memory_reserve = Some(Arc::new({
        let clock = fix.clock.clone();
        let observed = observed.clone();
        move |bytes| -> Result<Box<dyn Send + Sync>> {
            if bytes >= FRAME {
                Ok(Box::new(IngressLease {
                    clock: clock.clone(),
                    observed: observed.clone(),
                    acquired: Instant::now(),
                    start_ms: clock.now_ms(),
                }))
            } else {
                Ok(Box::new(()))
            }
        }
    }));
    let server = transport::start_objects(config, fix.quota.wrap_objects(fix.objects.clone()), 1)?;
    let mut config = transport::ClientConfig::new(server.address(), TOKEN);
    config.timeout = Duration::from_secs(30);
    // Plaintext loopback RPC uses TCP mux (QUIC requires TLS).
    let client = transport::ObjectClient::with_config(config, 1)?;
    let start = fix.clock.now_ms();
    let committed = client.put_object(
        fix.dataset,
        "paced",
        &mut FramedInput(&payload),
        ObjectCondition::Missing,
        b"",
    )?;
    assert!(
        observed.load(Ordering::Acquire),
        "ingress queue never blocked across the old timeout"
    );
    assert_eq!(fix.clock.now_ms() - start, 79_000);
    assert_published(&fix, committed.info(), &payload, &scope)?;
    assert_eq!(
        fix.quota.enforcer().usage(&scope)?.logical_bytes,
        payload.len() as u64
    );
    assert!(!fix.quota.object_targets.is_held(fix.dataset, "paced"));
    server.shutdown()
}

#[test]
fn real_rpc_upload_paces_then_releases_target_reservation_and_worker_on_expiry_or_cancel()
-> Result<()> {
    const TOKEN: &str = "0123456789abcdef0123456789abcdef";
    let rate = 32 * 1024;
    let payload = vec![0xAC; (3 * rate) as usize];
    for cancel in [false, true] {
        let mut rule = bw_quota("bucket:rpc-paced", 100, rate);
        rule.limits.hard_bytes = 16 * rate;
        let fix = fixture("rpc-paced", &[rule])?;
        let scope = QuotaScope::bucket("rpc-paced");
        let service = fix.quota.wrap_objects(fix.objects.clone());
        let mut config = transport::ServerConfig::loopback(0, TOKEN);
        config.max_workers = 1;
        config.request_timeout = if cancel {
            Duration::from_secs(10)
        } else {
            Duration::from_secs(1)
        };
        let server = transport::start_objects(config, service.clone(), 1)?;
        let client = transport::ObjectClient::with_config(
            transport::ClientConfig::new(server.address(), TOKEN),
            1,
        )?;
        let start = fix.clock.now_ms();
        let committed = client.put_object(
            fix.dataset,
            "paced",
            &mut Cursor::new(&payload),
            ObjectCondition::Missing,
            b"",
        )?;
        assert_published(&fix, committed.info(), &payload, &scope)?;
        assert_eq!(fix.clock.now_ms() - start, 2_000);

        // The bucket is empty. Freeze refill and enter the actual RPC write's
        // paced read with a hard quota reservation and its target lock held.
        // In the cancellation case the client's deadline is much shorter than
        // the server deadline and must reset the stream instead of parking a worker.
        fix.clock.stalled.store(true, Ordering::Release);
        let mut client_config = transport::ClientConfig::new(server.address(), TOKEN);
        client_config.timeout = if cancel {
            Duration::from_millis(500)
        } else {
            Duration::from_secs(5)
        };
        let client = transport::ObjectClient::with_config(client_config, 1)?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let dataset = fix.dataset;
        let input = payload.clone();
        runtime.block_on(async {
            let upload = tokio::task::spawn_blocking(move || {
                client.put_object(
                    dataset,
                    "aborted",
                    &mut Cursor::new(input),
                    ObjectCondition::Missing,
                    b"",
                )
            });
            tokio::time::timeout(Duration::from_secs(2), fix.clock.waiting.notified())
                .await
                .unwrap();
            assert!(fix.quota.object_targets.is_held(dataset, "aborted"));
            assert!(fix.quota.enforcer().reserved_bytes(&scope) > 0);
            assert!(matches!(
                upload.await.unwrap(),
                Err(Error::OutcomeUnknown(_))
            ));
            tokio::time::timeout(Duration::from_secs(2), async {
                while fix.quota.object_targets.is_held(dataset, "aborted")
                    || fix.quota.enforcer().reserved_bytes(&scope) != 0
                {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .unwrap();
        });
        assert!(matches!(
            service.head_object(dataset, "aborted"),
            Err(Error::NotFound)
        ));
        assert_eq!(
            fix.quota.enforcer().usage(&scope)?.logical_bytes,
            payload.len() as u64
        );

        // Retry the same target through the sole RPC worker: all three holds
        // were released and the aborted upload never published.
        fix.clock.stalled.store(false, Ordering::Release);
        fix.clock.advance(1_000);
        let client = transport::ObjectClient::with_config(
            transport::ClientConfig::new(server.address(), TOKEN),
            1,
        )?;
        let retry = client.put_object(
            dataset,
            "aborted",
            &mut Cursor::new(&payload),
            ObjectCondition::Missing,
            b"",
        )?;
        assert_published(&fix, retry.info(), &payload, &scope)?;
        server.shutdown()?;
    }
    Ok(())
}

#[test]
fn actual_quota_staged_ingress_can_be_canceled_while_waiting_on_the_reactor() -> Result<()> {
    let mut rule = bw_quota("bucket:stage-cancel", 100, 1_000);
    rule.limits.hard_bytes = 10_000;
    let fix = fixture("stage-cancel", &[rule])?;
    let scope = QuotaScope::bucket("stage-cancel");
    let service = fix.quota.wrap_objects(Arc::new(SizedObjects {
        inner: fix.objects.clone(),
        read_size: 1024,
    }));
    let Some(PutPreparation::Ingest(mut put)) =
        service.clone().prepare_put(fix.dataset, "aborted", 3_000)?
    else {
        panic!("expected staged ingest");
    };
    fix.clock.stalled.store(true, Ordering::Release);
    let control = UploadControl::new(Duration::from_secs(30), None);
    let task_control = control.clone();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let task = tokio::spawn(async move {
            put.ingest(&[0xAC; 3_000], &task_control).await
        });
        tokio::time::timeout(Duration::from_secs(2), fix.clock.waiting.notified()).await.unwrap();
        assert_eq!(fix.quota.enforcer().reserved_bytes(&scope), 3_000);
        control.fail(std::io::ErrorKind::ConnectionAborted);
        assert!(matches!(task.await.unwrap(), Err(Error::Io(err)) if err.kind() == std::io::ErrorKind::ConnectionAborted));
    });
    assert_eq!(fix.quota.enforcer().reserved_bytes(&scope), 0);
    assert_eq!(fix.quota.enforcer().usage(&scope)?.logical_bytes, 0);
    assert!(matches!(
        service.head_object(fix.dataset, "aborted"),
        Err(Error::NotFound)
    ));
    Ok(())
}
