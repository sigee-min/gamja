use super::{super::shield::AgentShieldRuntime, AgentShieldRpc};
use crate::catalog::Catalog;
use contracts::{
    BranchId, BranchScope, CreateBranchReq, DeleteBranchReq,
    containers::{Create, Directory, Kind as ContainerKind, UploadActivity},
    security_shield::WormLockTarget,
};
use model::{DatasetId, Error, ObjectCondition, Result};
use pki::{
    CaAuthority, LEAF_CERT_TTL_SECS, LeafCertSpec, PeerRole, generate_keypair_and_pop, now_secs,
};
use pool::{
    backup::{is_branch_worm_locked, max_worm_pin_generation, visit_worm_live_receipts},
    branch::BranchStore,
};
use std::{
    io::Cursor,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use transport::{
    DirectPeerPool, MultiplexServices, RestoreWormRequest, SealWormRequest, ServerConfig,
    ShieldRpcExtension, ShieldRpcReq, start_multiplex_tls,
};

#[test]
fn shield_state_worm_e2e_pins_gc_and_branch_blocks_early_delete_and_restores_bytes() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let image = dir.path().join("worm-e2e.img");
    drop(pool::Pool::create_image(
        &image,
        32 << 20,
        volume::Limits::default(),
    )?);
    let owner = Arc::new(pool::approval::Owner::open_for_serving(
        &[image],
        volume::Limits::default(),
    )?);
    let _approval = crate::lifecycle::ApprovalWorkers::start(&[(owner.as_ref(), 2)])?;
    struct NoUploads;
    impl UploadActivity for NoUploads {
        fn has_pending(&self, _: DatasetId) -> Result<bool> {
            Ok(false)
        }
    }
    let uploads: Arc<dyn UploadActivity> = Arc::new(NoUploads);
    let router = Arc::new(pool::MicroStoreRouter::for_primary_owner(
        owner.clone(),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    )?);
    let mut cfg: crate::AgentConfig = toml::from_str("devices = []").unwrap();
    cfg.datasets.buckets_enabled = true;
    let catalog = Catalog::open(owner.clone(), Arc::clone(&router), &cfg, None, uploads)?;
    let bucket = catalog.create(Create {
        kind: ContainerKind::Bucket,
        name: "finance".into(),
        read_only: false,
        uid: None,
        gid: None,
        mode: None,
        creation_token: None,
    })?;
    let ds = DatasetId(bucket.dataset);

    let user_objects = owner.user_objects();
    let shield = Arc::new(AgentShieldRuntime::new("agent-worm-test", router, catalog));
    let wrapped = shield.wrap_objects(user_objects.clone());

    let clean_ledger = b"acct,balance\nA001,100000\n".repeat(128);
    let clean_report = b"{\"quarter\":\"Q4\",\"status\":\"clean\"}\n".repeat(128);
    wrapped.put_object(
        ds,
        "ledger.csv",
        &mut Cursor::new(&clean_ledger),
        ObjectCondition::Missing,
        b"text/csv",
    )?;
    wrapped.put_object(
        ds,
        "report.json",
        &mut Cursor::new(&clean_report),
        ObjectCondition::Missing,
        b"application/json",
    )?;
    for _ in 0..20 {
        match owner.runtime().checkpoint(64) {
            Ok(_) => break,
            Err(Error::ResourceExhausted(_)) => {
                // Synchronous unit test retry backoff for checkpoint slot.
                #[allow(clippy::disallowed_methods)]
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(err) => return Err(err),
        }
    }

    let branches = BranchStore::new(
        owner.raw_store(),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );
    let branch_id = BranchId::parse("exp/protected")?;
    branches.create_branch(&CreateBranchReq {
        branch_id: branch_id.clone(),
        parent_branch: None,
        scope: BranchScope::Bucket("finance".into()),
        as_of: None,
        owner: None,
    })?;

    let pre_gen = owner.raw_store().snapshot()?.generation();
    let handler = Arc::new(AgentShieldRpc::new(shield));
    let now = now_secs();
    let (_, ca) = CaAuthority::generate("worm-test-ca", now)?;
    let ca_pem = ca.cert_pem().as_bytes().to_vec();
    let kp = generate_keypair_and_pop(|pk| pk.to_vec())?;
    let leaf = ca.sign_leaf(&LeafCertSpec {
        serial: 2,
        role: PeerRole::Controller,
        node_id: "worm-test-ctrl",
        dns_names: &["localhost".into()],
        ip_addrs: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        pubkey_sec1: &kp.pubkey_sec1,
        ttl_secs: LEAF_CERT_TTL_SECS,
        now_unix_secs: now,
    })?;
    let cert_pem = leaf.cert_pem.into_bytes();
    let key_pem = kp.key_pem.as_bytes().to_vec();
    let srv = start_multiplex_tls(
        ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        MultiplexServices::default().with_extension(&ShieldRpcExtension::new(handler))?,
        &cert_pem,
        &key_pem,
        &ca_pem,
    )?;
    let pool_client = DirectPeerPool::new_mtls(&ca_pem, &cert_pem, &key_pem)?;
    let client = pool_client.shield_client(srv.address(), Duration::from_secs(5))?;

    // 1. Seal active WORM snapshot via /v1/shield/* over RPC.
    let seal_req = SealWormRequest {
        lock_id: Some("worm-finance-1".into()),
        target: WormLockTarget {
            scope: "bucket:finance".into(),
            snapshot_id: "snap-pre-attack".into(),
            branch_id: Some("exp/protected".into()),
            base_generation: pre_gen,
            principal_id: "user:mallory".into(),
            reason: "ransomware suspected".into(),
        },
        retain_secs: 86_400,
        sealed_at_ms: None,
        retain_until_ms: None,
        sealed_by: Some("controller".into()),
    };
    client.call(&ShieldRpcReq::WormSeal(seal_req.clone()))?;

    // Replaying the identical seal request must be idempotent (safe on multi-agent retry),
    // while reusing the same lock_id with conflicting parameters must fail closed with Conflict.
    client.call(&ShieldRpcReq::WormSeal(seal_req.clone()))?;
    let mut conflicting_req = seal_req;
    conflicting_req.target.reason = "conflicting overwrite".into();
    assert!(matches!(
        client.call(&ShieldRpcReq::WormSeal(conflicting_req)),
        Err(Error::Conflict(_))
    ));

    // Real WormLockStore pin must block branch deletion and pin GC live receipts/generation.
    let snap = owner.raw_store().snapshot()?;
    assert!(is_branch_worm_locked(&snap, "exp/protected")?);
    assert_eq!(max_worm_pin_generation(&snap)?, Some(pre_gen));
    let mut pinned_count = 0usize;
    visit_worm_live_receipts(&snap, &mut |_| {
        pinned_count += 1;
        Ok(())
    })?;
    assert!(pinned_count >= 2, "expected WORM-pinned blob receipts");
    assert!(matches!(
        branches.delete_branch(&DeleteBranchReq {
            branch_id: branch_id.clone()
        }),
        Err(Error::Unauthorized)
    ));

    // 2. Overwrite objects with ransomware garbage bytes.
    let encrypted = vec![0xDEu8; clean_ledger.len()];
    wrapped.put_object(
        ds,
        "ledger.csv",
        &mut Cursor::new(&encrypted),
        ObjectCondition::Any,
        b"encrypted",
    )?;
    wrapped.put_object(
        ds,
        "report.json",
        &mut Cursor::new(&encrypted),
        ObjectCondition::Any,
        b"encrypted",
    )?;
    let mut overwritten = Vec::new();
    let head = user_objects.head_object(ds, "ledger.csv")?;
    user_objects.get_range(&head, 0, head.size, &mut overwritten)?;
    assert_eq!(overwritten, encrypted);

    // 3. Early delete before retain_until_ms must fail closed with Unauthorized.
    assert!(matches!(
        client.call(&ShieldRpcReq::WormDelete {
            lock_id: "worm-finance-1".into()
        }),
        Err(Error::Unauthorized)
    ));

    // 4. Restore via /v1/shield/* must verify checksums and recover original bytes.
    let restore_req = RestoreWormRequest {
        lock_id: "worm-finance-1".into(),
        target_scope: Some("bucket:finance".into()),
        target_generation: Some(pre_gen),
        reason: Some("incident recovery".into()),
    };
    client.call(&ShieldRpcReq::WormRestore(restore_req.clone()))?;

    for (key, expected, expected_meta) in [
        ("ledger.csv", &clean_ledger, b"text/csv".as_slice()),
        ("report.json", &clean_report, b"application/json".as_slice()),
    ] {
        let info = user_objects.head_object(ds, key)?;
        assert_eq!(
            info.application_metadata.as_slice(),
            expected_meta,
            "restored application_metadata mismatch for {key}"
        );
        let mut got = Vec::new();
        user_objects.get_range(&info, 0, info.size, &mut got)?;
        assert_eq!(&got, expected, "restored bytes mismatch for {key}");
    }

    // 5. Zero worm_blk/ rows may exist; tampering with a stored WORM object entry must fail restore with Corruption.
    assert!(
        owner
            .raw_store()
            .snapshot()?
            .scan_prefix(b"\x82worm_blk/", None, 4)?
            .entries
            .is_empty()
    );
    let obj_prefix = b"\x82worm_obj/worm-finance-1\0";
    let page = owner
        .raw_store()
        .snapshot()?
        .scan_prefix(obj_prefix, None, 1)?;
    let (obj_key, mut obj_val) = page.entries.first().cloned().expect("worm object entry");
    obj_val[0] ^= 0xFF;
    owner
        .raw_store()
        .transaction_wait(std::time::Duration::from_secs(2), |tx| {
            tx.put(&obj_key, &obj_val)
        })?;
    assert!(matches!(
        client.call(&ShieldRpcReq::WormRestore(restore_req)),
        Err(Error::Corruption(_))
    ));

    // 6. Expired WORM lock deletes cleanly, missing lock returns NotFound.
    let expired_req = SealWormRequest {
        lock_id: Some("worm-expired-1".into()),
        target: WormLockTarget {
            scope: "bucket:finance".into(),
            snapshot_id: "snap-old".into(),
            branch_id: None,
            base_generation: pre_gen,
            principal_id: "user:eve".into(),
            reason: "expired test".into(),
        },
        retain_secs: 10,
        sealed_at_ms: Some(1_000),
        retain_until_ms: Some(2_000),
        sealed_by: Some("controller".into()),
    };
    client.call(&ShieldRpcReq::WormSeal(expired_req))?;
    client.call(&ShieldRpcReq::WormDelete {
        lock_id: "worm-expired-1".into(),
    })?;
    assert!(matches!(
        client.call(&ShieldRpcReq::WormDelete {
            lock_id: "worm-expired-1".into()
        }),
        Err(Error::NotFound)
    ));

    srv.shutdown()?;
    Ok(())
}

#[test]
fn worm_seal_fails_closed_on_catalog_error_allows_retry_and_preserves_valid_empty_scope()
-> Result<()> {
    let dir = tempfile::tempdir()?;
    let image = dir.path().join("worm-catalog-err.img");
    drop(pool::Pool::create_image(
        &image,
        32 << 20,
        volume::Limits::default(),
    )?);
    let owner = Arc::new(pool::approval::Owner::open_for_serving(
        &[image],
        volume::Limits::default(),
    )?);
    let _approval = crate::lifecycle::ApprovalWorkers::start(&[(owner.as_ref(), 2)])?;
    struct NoUploads;
    impl UploadActivity for NoUploads {
        fn has_pending(&self, _: DatasetId) -> Result<bool> {
            Ok(false)
        }
    }
    let uploads: Arc<dyn UploadActivity> = Arc::new(NoUploads);
    let router = Arc::new(pool::MicroStoreRouter::for_primary_owner(
        owner.clone(),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    )?);
    let mut cfg: crate::AgentConfig = toml::from_str("devices = []").unwrap();
    cfg.datasets.buckets_enabled = true;
    let catalog = Catalog::open(owner.clone(), Arc::clone(&router), &cfg, None, uploads)?;
    let bucket = catalog.create(Create {
        kind: ContainerKind::Bucket,
        name: "finance".into(),
        read_only: false,
        uid: None,
        gid: None,
        mode: None,
        creation_token: None,
    })?;
    let ds = DatasetId(bucket.dataset);

    let user_objects = owner.user_objects();
    let shield = Arc::new(AgentShieldRuntime::new(
        "agent-worm-catalog-err",
        Arc::clone(&router),
        catalog,
    ));
    let wrapped = shield.wrap_objects(user_objects);
    wrapped.put_object(
        ds,
        "ledger.csv",
        &mut Cursor::new(b"acct,balance\nA001,100000\n"),
        ObjectCondition::Missing,
        b"text/csv",
    )?;
    let rpc = AgentShieldRpc::new(Arc::clone(&shield));

    // Corrupt CatalogKv control row to force Catalog::containers to fail with Corruption.
    let control_key = b"\x81pool/protocol/v1/\x0acontainers\0control";
    let original = owner
        .raw_store()
        .snapshot()?
        .get(control_key)?
        .expect("catalog control row must exist")
        .to_vec();
    let mut corrupted = original.clone();
    corrupted[0] ^= 0xFF;
    owner
        .raw_store()
        .transaction_wait(Duration::from_secs(2), |tx| tx.put(control_key, &corrupted))?;

    let seal_req = SealWormRequest {
        lock_id: Some("worm-retry-1".into()),
        target: WormLockTarget {
            scope: "bucket:finance".into(),
            snapshot_id: "snap-retry-1".into(),
            branch_id: None,
            base_generation: 1,
            principal_id: "user:alice".into(),
            reason: "catalog fault fail-closed test".into(),
        },
        retain_secs: 3600,
        sealed_at_ms: Some(10_000),
        retain_until_ms: Some(3_610_000),
        sealed_by: Some("controller".into()),
    };
    let err = rpc.handle_worm_seal(&seal_req).unwrap_err();
    assert!(
        matches!(err, Error::Corruption(_)),
        "expected catalog Corruption error, got {err:?}"
    );

    // Zero WORM locks, object entries, or GC pin generations may exist on any shard.
    for shard in router.healthy_shards() {
        assert!(
            shard.worm_lock_store().list_worm_locks()?.is_empty(),
            "failed catalog resolution must write zero WORM locks"
        );
    }
    assert!(
        owner
            .raw_store()
            .snapshot()?
            .scan_prefix(b"\x82worm_obj/", None, 4)?
            .entries
            .is_empty(),
        "failed catalog resolution must write zero WORM object rows"
    );
    assert_eq!(
        max_worm_pin_generation(&owner.raw_store().snapshot()?)?,
        None
    );

    // Restore catalog control row and retry with the exact same lock_id: must succeed and capture ledger.csv.
    owner
        .raw_store()
        .transaction_wait(Duration::from_secs(2), |tx| tx.put(control_key, &original))?;
    rpc.handle_worm_seal(&seal_req)?;

    let primary_worm = router.healthy_shards()[0].worm_lock_store();
    let locks = primary_worm.list_worm_locks()?;
    assert_eq!(locks.len(), 1);
    assert_eq!(locks[0].lock_id, "worm-retry-1");
    let restored = primary_worm.restore_from_worm_lock("worm-retry-1")?;
    assert_eq!(restored.objects.len(), 1);
    assert_eq!(restored.objects[0].key, "ledger.csv");

    // Legitimate empty scope (`Ok(vec![])`) still seals cleanly on primary_worm_store() with 0 objects.
    let empty_req = SealWormRequest {
        lock_id: Some("worm-empty-1".into()),
        target: WormLockTarget {
            scope: "bucket:nonexistent".into(),
            snapshot_id: "snap-empty-1".into(),
            branch_id: None,
            base_generation: 1,
            principal_id: "user:alice".into(),
            reason: "valid empty scope seal".into(),
        },
        retain_secs: 3600,
        sealed_at_ms: Some(10_000),
        retain_until_ms: Some(3_610_000),
        sealed_by: Some("controller".into()),
    };
    rpc.handle_worm_seal(&empty_req)?;
    let empty_restored = primary_worm.restore_from_worm_lock("worm-empty-1")?;
    assert!(empty_restored.objects.is_empty());

    Ok(())
}

#[test]
fn two_agent_worm_seal_retry_succeeds_after_second_agent_catalog_recovery_and_rejects_conflict()
-> Result<()> {
    struct NoUploads;
    impl UploadActivity for NoUploads {
        fn has_pending(&self, _: DatasetId) -> Result<bool> {
            Ok(false)
        }
    }

    struct TestAgent {
        _dir: tempfile::TempDir,
        owner: Arc<pool::approval::Owner>,
        _approval: crate::lifecycle::ApprovalWorkers,
        router: Arc<pool::MicroStoreRouter>,
        rpc: AgentShieldRpc,
    }

    let make_agent = |label: &str| -> Result<TestAgent> {
        let dir = tempfile::tempdir()?;
        let img = dir.path().join(format!("{label}.img"));
        drop(pool::Pool::create_image(
            &img,
            32 << 20,
            volume::Limits::default(),
        )?);
        let owner = Arc::new(pool::approval::Owner::open_for_serving(
            &[img],
            volume::Limits::default(),
        )?);
        let approval = crate::lifecycle::ApprovalWorkers::start(&[(owner.as_ref(), 2)])?;
        let router = Arc::new(pool::MicroStoreRouter::for_primary_owner(
            Arc::clone(&owner),
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        )?);
        let mut cfg: crate::AgentConfig = toml::from_str("devices = []").unwrap();
        cfg.datasets.buckets_enabled = true;
        let catalog = Catalog::open(
            Arc::clone(&owner),
            Arc::clone(&router),
            &cfg,
            None,
            Arc::new(NoUploads),
        )?;
        let bucket = catalog.create(contracts::containers::Create {
            kind: ContainerKind::Bucket,
            name: "finance".into(),
            read_only: false,
            uid: None,
            gid: None,
            mode: None,
            creation_token: None,
        })?;
        let ds = DatasetId(bucket.dataset);
        let shield = Arc::new(AgentShieldRuntime::new(label, Arc::clone(&router), catalog));
        let wrapped = shield.wrap_objects(owner.user_objects());
        wrapped.put_object(
            ds,
            "ledger.csv",
            &mut Cursor::new(b"acct,balance\nA001,100000\n"),
            ObjectCondition::Missing,
            b"text/csv",
        )?;
        Ok(TestAgent {
            _dir: dir,
            owner,
            _approval: approval,
            router,
            rpc: AgentShieldRpc::new(shield),
        })
    };

    let agent1 = make_agent("agent-worm-1")?;
    let agent2 = make_agent("agent-worm-2")?;
    let (router1, rpc1) = (&agent1.router, &agent1.rpc);
    let (owner2, router2, rpc2) = (&agent2.owner, &agent2.router, &agent2.rpc);

    // Corrupt agent 2's CatalogKv control row so sequential seal succeeds on agent 1 and fails on agent 2.
    let control_key = b"\x81pool/protocol/v1/\x0acontainers\0control";
    let original2 = owner2
        .raw_store()
        .snapshot()?
        .get(control_key)?
        .expect("agent 2 catalog control row must exist")
        .to_vec();
    let mut corrupted2 = original2.clone();
    corrupted2[0] ^= 0xFF;
    owner2
        .raw_store()
        .transaction_wait(Duration::from_secs(2), |tx| {
            tx.put(control_key, &corrupted2)
        })?;

    let seal_all = |req: &SealWormRequest| -> Result<()> {
        for rpc in [rpc1, rpc2] {
            rpc.handle_worm_seal(req)?;
        }
        Ok(())
    };

    let seal_req = SealWormRequest {
        lock_id: Some("worm-two-agent-1".into()),
        target: WormLockTarget {
            scope: "bucket:finance".into(),
            snapshot_id: "snap-two-agent-1".into(),
            branch_id: None,
            base_generation: 1,
            principal_id: "user:alice".into(),
            reason: "multi-agent catalog retry test".into(),
        },
        retain_secs: 3600,
        sealed_at_ms: Some(10_000),
        retain_until_ms: Some(3_610_000),
        sealed_by: Some("controller".into()),
    };

    // Attempt 1: agent 1 seals while agent 2 fails with catalog Corruption.
    let err = seal_all(&seal_req).unwrap_err();
    assert!(
        matches!(err, Error::Corruption(_)),
        "expected agent 2 catalog Corruption error, got {err:?}"
    );
    let worm1 = router1.healthy_shards()[0].worm_lock_store();
    let worm2 = router2.healthy_shards()[0].worm_lock_store();
    let lock1_before = worm1.get_worm_lock("worm-two-agent-1")?;
    assert!(worm2.list_worm_locks()?.is_empty());

    // Recover agent 2's catalog and simulate a delayed controller retry (t1 = 12_500 > t0 = 10_000)
    // with the same lock_id and retention duration (3600s -> retain_until_ms = 3_612_500).
    owner2
        .raw_store()
        .transaction_wait(Duration::from_secs(2), |tx| tx.put(control_key, &original2))?;
    let mut delayed_retry = seal_req.clone();
    delayed_retry.sealed_at_ms = Some(12_500);
    delayed_retry.retain_until_ms = Some(3_612_500);
    seal_all(&delayed_retry)?;

    // Both agents now share the EXACT SAME effective deadline (`3_612_500`), matching the
    // controller's committed retry deadline, and agent 1 was monotonically extended from `t0`.
    let lock1_after = worm1.get_worm_lock("worm-two-agent-1")?;
    let lock2_after = worm2.get_worm_lock("worm-two-agent-1")?;
    assert_eq!(lock1_before.retain_until_ms, 3_610_000);
    assert_eq!(lock1_after, lock2_after);
    assert_eq!(lock1_after.sealed_at_ms, 12_500);
    assert_eq!(lock1_after.retain_until_ms, 3_612_500);
    // Agent 1 must NOT be able to expire early at `t0 + duration` (3_610_000) or before 3_612_500.
    assert!(matches!(
        worm1.delete_or_expire_worm_lock("worm-two-agent-1", lock1_before.retain_until_ms),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        worm1.delete_or_expire_worm_lock("worm-two-agent-1", 3_612_499),
        Err(Error::Unauthorized)
    ));
    assert_eq!(
        worm1.restore_from_worm_lock("worm-two-agent-1")?.objects[0].key,
        "ledger.csv"
    );
    assert_eq!(
        worm2.restore_from_worm_lock("worm-two-agent-1")?.objects[0].key,
        "ledger.csv"
    );

    // Replaying an earlier/shorter deadline (t0 = 10_000 -> 3_610_000) MUST fail closed on both agents.
    assert!(matches!(
        rpc1.handle_worm_seal(&seal_req),
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        rpc2.handle_worm_seal(&seal_req),
        Err(Error::Conflict(_))
    ));

    // Reusing the same lock_id with conflicting parameters must still fail closed with Conflict.
    let mut conflicting = delayed_retry;
    conflicting.retain_secs = 7200;
    conflicting.retain_until_ms = Some(7_212_500);
    assert!(matches!(
        rpc1.handle_worm_seal(&conflicting),
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        rpc2.handle_worm_seal(&conflicting),
        Err(Error::Conflict(_))
    ));
    Ok(())
}
