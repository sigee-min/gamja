//! Audited service-session issuance across id-vault replicas sharing one store: replica-safe audit
//! chain appends, and an audit failure that leaves no live session and no quota charge.

use crate::{
    IdVaultConfig, IdVaultService,
    audit::{AuditEvent, AuditInput, AuditLog, compute_entry_hash},
    crypto::StaticAutoUnseal,
    tables::VaultStore,
    tests::{TestVaultHandle, open_test_vault_with_auth},
    tests_peer_rpc::{assume_request, seed_lambda_exec_role},
};
use contracts::{
    audit::HashChain,
    authz::LAMBDA_SERVICE_PRINCIPAL,
    table::{
        AttributeValue, DeleteItemReq, DeleteItemResp, PutItemReq, PutItemResp, QueryReq,
        QueryResp, TableId, TablePort, UpdateItemReq, UpdateItemResp,
    },
};
use model::{Error, Result, hex::encode as hex_encode, time::now_ms};
use parking_lot::Mutex;
use pki::{PeerPrincipal, PeerRole};
use serde::{Deserialize, Serialize};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use transport::id_vault_rpc::{IdVaultRpcHandler, ServiceStsCredentials};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum PauseAt {
    TailRead,
    BeforePut,
    AfterPut,
}

struct Pause {
    at: PauseAt,
    entered: tokio::sync::oneshot::Sender<()>,
    release: std::sync::mpsc::Receiver<()>,
}

/// Shared-store `TablePort` that can fail every write to one table (the audit log).
struct FailingTable {
    inner: Arc<dyn TablePort>,
    table: TableId,
    fail: AtomicBool,
    pause: Mutex<Option<Pause>>,
    reads: Mutex<Vec<QueryReq>>,
    fail_continuation: AtomicBool,
}

impl FailingTable {
    fn pause_once(&self, at: PauseAt) {
        let pause = self.pause.lock().take_if(|p| p.at == at);
        if let Some(pause) = pause {
            pause.entered.send(()).unwrap();
            pause
                .release
                .recv_timeout(std::time::Duration::from_secs(10))
                .unwrap();
        }
    }

    fn check(&self, table: TableId) -> Result<()> {
        if table == self.table && self.fail.load(Ordering::Acquire) {
            return Err(Error::backend_message("injected audit store write failure"));
        }
        Ok(())
    }
}

impl contracts::test_support::TestTablePort for FailingTable {
    fn delegate(&self) -> Option<&dyn contracts::table::TablePort> {
        Some(self.inner.as_ref())
    }
    fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
        self.check(req.table_id)?;
        if req.table_id == self.table {
            self.pause_once(PauseAt::BeforePut);
        }
        let result = self.inner.put_item(req);
        if req.table_id == self.table {
            self.pause_once(PauseAt::AfterPut);
        }
        result
    }
    fn update_item(&self, req: &UpdateItemReq) -> Result<UpdateItemResp> {
        self.check(req.table_id)?;
        self.inner.update_item(req)
    }
    fn delete_item(&self, req: &DeleteItemReq) -> Result<DeleteItemResp> {
        self.check(req.table_id)?;
        self.inner.delete_item(req)
    }
    fn query(&self, req: &QueryReq) -> Result<QueryResp> {
        if req.table_id == self.table {
            self.pause_once(PauseAt::TailRead);
            self.reads.lock().push(req.clone());
            if req.exclusive_start_key.is_some() && self.fail_continuation.load(Ordering::Acquire) {
                return Err(Error::backend_message(
                    "injected audit continuation failure",
                ));
            }
        }
        self.inner.query(req)
    }
}
contracts::test_support::impl_table_port!(FailingTable);

struct Replicas {
    a: TestVaultHandle,
    b: Arc<IdVaultService>,
    b_table: Arc<FailingTable>,
}

/// Replica `a` and an independently constructed replica `b` (its own audit chain head) over the
/// same vault tables and credential authority.
async fn replicas(max_credentials: u64) -> Replicas {
    let unseal = Arc::new(StaticAutoUnseal::from_bytes([0x5au8; 32]));
    let a = open_test_vault_with_auth(unseal.clone(), |cfg| {
        cfg.limits.max_credentials = max_credentials;
    })
    .await
    .unwrap();
    seed_lambda_exec_role(&a.svc.authority);
    let b_table = Arc::new(FailingTable {
        inner: Arc::clone(&a.svc.store.table),
        table: a.svc.store.ids.vault_kms_audit,
        fail: AtomicBool::new(false),
        pause: Mutex::default(),
        reads: Mutex::default(),
        fail_continuation: AtomicBool::new(false),
    });
    let b = IdVaultService::new(
        VaultStore::new(b_table.clone(), a.svc.store.ids),
        Arc::clone(&a.svc.authority),
        unseal,
        IdVaultConfig {
            issuer: "https://id.gamja.test".to_owned(),
            region: "us-east-1".to_owned(),
            ..IdVaultConfig::default()
        },
        None,
    );
    Replicas { a, b, b_table }
}

fn gw_function() -> PeerPrincipal {
    PeerPrincipal {
        fingerprint: [3; 16],
        role: PeerRole::GatewayFunction,
        node_id: "gw-function-0".into(),
    }
}

async fn mint(svc: &IdVaultService) -> Result<ServiceStsCredentials> {
    svc.assume_role_as_service(&gw_function(), LAMBDA_SERVICE_PRINCIPAL, assume_request())
        .await
}

async fn is_live(svc: &IdVaultService, access_key_id: &str) -> bool {
    svc.authority
        .signing_session(access_key_id)
        .await
        .unwrap()
        .is_some()
}

#[tokio::test]
async fn interleaved_replicas_extend_one_audit_chain() {
    let r = replicas(64).await;
    let before = r.a.svc.audit.verify_chain().unwrap();
    // Each replica caches the head it last wrote, so every call after the first races a stale
    // cached head against the other replica's append and must recover from the durable tail.
    let mut minted = Vec::new();
    for svc in [&r.a.svc, &r.b, &r.a.svc, &r.b, &r.b, &r.a.svc] {
        minted.push(mint(svc).await.unwrap().access_key_id);
    }
    for access_key_id in &minted {
        assert!(is_live(&r.a.svc, access_key_id).await);
    }
    assert_eq!(r.a.svc.audit.verify_chain().unwrap(), before + 6);
    assert_eq!(r.b.audit.verify_chain().unwrap(), before + 6);
}

#[tokio::test]
async fn audit_failure_mints_nothing_and_charges_no_quota() {
    let r = replicas(1).await;
    r.b_table.fail.store(true, Ordering::Release);
    for _ in 0..3 {
        let err = mint(&r.b).await.unwrap_err();
        assert!(matches!(err, Error::Backend(_)), "{err:?}");
    }
    r.b_table.fail.store(false, Ordering::Release);

    // The single credential slot is still free: no failed attempt left a live session behind.
    let minted = mint(&r.a.svc).await.unwrap();
    assert!(is_live(&r.a.svc, &minted.access_key_id).await);
    let err = mint(&r.b).await.unwrap_err();
    assert!(matches!(err, Error::ResourceExhausted(_)), "{err:?}");
    // Replica b recovered its chain head after the failed appends and a's append.
    assert!(r.b.audit.verify_chain().unwrap() >= 2);
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct LegacyAuditHead {
    seq: u64,
    head_hash: [u8; 32],
}

/// Exact pre-upgrade `AuditLog` writer behavior: reads only `AUDIT_HEAD` once on startup, inserts
/// `AUDIT_LOG` with `put_json_if_absent` (no conflict retry), and writes `AUDIT_HEAD` without a
/// top-level `seq` attribute.
struct LegacyAuditWriter {
    store: VaultStore,
    state: Mutex<(bool, HashChain)>,
}

impl LegacyAuditWriter {
    fn open(store: VaultStore) -> Self {
        Self {
            store,
            state: Mutex::new((false, HashChain::new())),
        }
    }

    fn record(&self, input: AuditInput<'_>, after_insert: impl FnOnce()) -> Result<AuditEvent> {
        let mut guard = self.state.lock();
        if !guard.0 {
            if let Some(head) = self.store.get_json::<LegacyAuditHead>(
                self.store.ids.vault_kms_audit,
                "AUDIT_HEAD",
                "HEAD",
            )? {
                guard.1 = HashChain::from_head(head.seq, head.head_hash);
            }
            guard.0 = true;
        }
        let (next_seq, prev_hash) = guard.1.checked_next()?;
        let ts_ms = now_ms();
        let entry_hash = compute_entry_hash(&prev_hash, next_seq, ts_ms, &input);
        let event = AuditEvent {
            seq: next_seq,
            timestamp_ms: ts_ms,
            tenant: input.tenant.to_owned(),
            actor: input.actor.to_owned(),
            action: input.action.to_owned(),
            target: input.target.to_owned(),
            outcome: input.outcome.to_owned(),
            prev_hash_hex: hex_encode(&prev_hash),
            entry_hash_hex: hex_encode(&entry_hash),
        };
        let sk = format!("{next_seq:020}");
        let tbl = self.store.ids.vault_kms_audit;
        self.store
            .put_json_if_absent(tbl, "AUDIT_LOG", &sk, &event, |item| {
                item.insert("seq".to_owned(), AttributeValue::N(next_seq.to_string()));
            })?;
        after_insert();
        self.store.put_json(
            tbl,
            "AUDIT_HEAD",
            "HEAD",
            &LegacyAuditHead {
                seq: next_seq,
                head_hash: entry_hash,
            },
            |_| {},
        )?;
        guard.1.commit(next_seq, entry_hash);
        Ok(event)
    }
}

fn kms_encrypt_input(actor: &str) -> AuditInput<'_> {
    AuditInput {
        tenant: "acme",
        actor,
        action: "kms.encrypt",
        target: "key/k1",
        outcome: "ok",
    }
}

/// Initialize the legacy pointer as it would exist after the fixture's setup operations.
fn seed_legacy_head(r: &Replicas) -> u64 {
    let tail = r.a.svc.audit.list(0, 1024).unwrap().pop();
    let (seq, head_hash) = tail.map_or((0, contracts::audit::GENESIS_HASH), |event| {
        (
            event.seq,
            model::hex::decode_array_lower(&event.entry_hash_hex, "hash").unwrap(),
        )
    });
    let store = &r.a.svc.store;
    store
        .put_json(
            store.ids.vault_kms_audit,
            "AUDIT_HEAD",
            "HEAD",
            &LegacyAuditHead { seq, head_hash },
            |_| {},
        )
        .unwrap();
    seq
}

#[tokio::test]
async fn delayed_legacy_head_write_between_replica_appends_preserves_chain() {
    let r = replicas(64).await;
    let baseline = seed_legacy_head(&r);
    let store = &r.a.svc.store;
    let legacy = LegacyAuditWriter::open(store.clone());
    let first = legacy
        .record(kms_encrypt_input("legacy"), || {
            let second = r.a.svc.audit.record(kms_encrypt_input("new-a")).unwrap();
            assert_eq!(second.seq, baseline + 2);
        })
        .unwrap();
    assert_eq!(first.seq, baseline + 1);
    let third = r.b.audit.record(kms_encrypt_input("new-b")).unwrap();
    let fourth = r.a.svc.audit.record(kms_encrypt_input("new-a")).unwrap();
    assert_eq!((third.seq, fourth.seq), (baseline + 3, baseline + 4));
    assert_eq!(r.a.svc.audit.verify_chain().unwrap(), fourth.seq);
    let head: LegacyAuditHead = store
        .get_json(store.ids.vault_kms_audit, "AUDIT_HEAD", "HEAD")
        .unwrap()
        .unwrap();
    assert_eq!(head.seq, first.seq);
}

#[tokio::test]
async fn stale_cached_and_restarted_legacy_writers_fail_without_overwriting() {
    let r = replicas(64).await;
    seed_legacy_head(&r);
    let store = &r.a.svc.store;
    let legacy = LegacyAuditWriter::open(store.clone());
    legacy.record(kms_encrypt_input("legacy"), || {}).unwrap();
    let winner = r.b.audit.record(kms_encrypt_input("new")).unwrap();
    let before = r.b.audit.list(0, 1024).unwrap();
    for writer in [legacy, LegacyAuditWriter::open(store.clone())] {
        let err = writer
            .record(kms_encrypt_input("stale"), || {})
            .unwrap_err();
        assert!(matches!(err, Error::Conflict(_)), "{err:?}");
    }
    assert_eq!(r.b.audit.list(0, 1024).unwrap(), before);
    assert_eq!(r.b.audit.verify_chain().unwrap(), winner.seq);
}

#[tokio::test]
async fn new_writer_uses_log_tail_with_legacy_head_ahead_or_behind() {
    let r = replicas(64).await;
    let store = &r.a.svc.store;
    let mut tail = r.a.svc.audit.record(kms_encrypt_input("first")).unwrap();
    for seq in [tail.seq + 100, 0] {
        store
            .put_json(
                store.ids.vault_kms_audit,
                "AUDIT_HEAD",
                "HEAD",
                &LegacyAuditHead {
                    seq,
                    head_hash: [0xee; 32],
                },
                |_| {},
            )
            .unwrap();
        let fresh = AuditLog::new(store.clone());
        let next = fresh.record(kms_encrypt_input("fresh")).unwrap();
        assert_eq!(next.seq, tail.seq + 1);
        assert_eq!(next.prev_hash_hex, tail.entry_hash_hex);
        assert_eq!(fresh.verify_chain().unwrap(), next.seq);
        tail = next;
    }
}

#[tokio::test]
async fn audit_history_seeks_and_verifies_across_storage_pages() -> Result<()> {
    use contracts::table::MAX_QUERY_LIMIT;

    let r = replicas(64).await;
    let audit = &r.b.audit;
    let boundary = MAX_QUERY_LIMIT as u64;
    let initial = audit.verify_chain()?;
    assert!(initial < boundary);
    for _ in initial..boundary {
        r.a.svc.audit.record(kms_encrypt_input("writer"))?;
    }
    let mut last = r.a.svc.audit.record(kms_encrypt_input("last"))?;
    assert_eq!(last.seq, boundary + 1);

    let reads = &r.b_table.reads;
    reads.lock().clear();
    assert_eq!(audit.list(boundary, 1)?, [last.clone()]);
    {
        let requests = reads.lock();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].limit, 1);
    }
    reads.lock().clear();
    assert!(audit.list(0, 0)?.is_empty());
    assert!(audit.list(u64::MAX, 1)?.is_empty());
    assert!(reads.lock().is_empty());
    assert!(audit.list(last.seq, 1)?.is_empty());
    let page = audit.list(boundary - 1, 3)?;
    assert_eq!(
        page.iter().map(|e| e.seq).collect::<Vec<_>>(),
        [boundary, last.seq]
    );
    let all = audit.list(0, MAX_QUERY_LIMIT + 1)?;
    assert_eq!(all.len(), MAX_QUERY_LIMIT + 1);
    assert!(all.iter().enumerate().all(|(i, e)| e.seq == i as u64 + 1));

    reads.lock().clear();
    assert_eq!(audit.verify_chain()?, last.seq);
    {
        let requests = reads.lock();
        assert_eq!(requests.len(), 2);
        assert!(requests.iter().all(|q| q.limit <= MAX_QUERY_LIMIT));
        assert!(requests[1].exclusive_start_key.is_some());
    }

    r.b_table.fail_continuation.store(true, Ordering::Release);
    assert!(matches!(audit.verify_chain(), Err(Error::Backend(_))));
    assert!(matches!(
        audit.list(0, MAX_QUERY_LIMIT + 1),
        Err(Error::Backend(_))
    ));
    r.b_table.fail_continuation.store(false, Ordering::Release);

    // A correct first page cannot certify a tampered continuation.
    last.actor.push_str("-tampered");
    let store = &r.a.svc.store;
    store.put_json(
        store.ids.vault_kms_audit,
        "AUDIT_LOG",
        &format!("{:020}", last.seq),
        &last,
        |item| {
            item.insert("seq".into(), AttributeValue::N(last.seq.to_string()));
        },
    )?;
    assert!(matches!(audit.verify_chain(), Err(Error::Corruption(_))));
    Ok(())
}

#[tokio::test]
async fn stalled_audit_io_does_not_block_another_local_writer() {
    use std::time::Duration;
    let r = replicas(64).await;
    for at in [PauseAt::BeforePut, PauseAt::TailRead, PauseAt::AfterPut] {
        let log = Arc::new(AuditLog::new(r.b.store.clone()));
        let initial = log.verify_chain().unwrap();
        let (entered, waiting) = tokio::sync::oneshot::channel();
        let (resume, release) = std::sync::mpsc::channel();
        *r.b_table.pause.lock() = Some(Pause {
            at,
            entered,
            release,
        });
        let slow = Arc::clone(&log);
        let first = tokio::task::spawn_blocking(move || slow.record(kms_encrypt_input("slow")));
        tokio::time::timeout(Duration::from_secs(5), waiting)
            .await
            .unwrap()
            .unwrap();
        let fast = Arc::clone(&log);
        let second = tokio::task::spawn_blocking(move || {
            fast.record(AuditInput {
                tenant: "other",
                ..kms_encrypt_input("fast")
            })
        });
        let progress = tokio::time::timeout(Duration::from_secs(2), second).await;
        resume.send(()).unwrap();
        let slow = first.await.unwrap().unwrap();
        let fast = progress
            .unwrap_or_else(|_| panic!("blocked during {at:?}"))
            .unwrap()
            .unwrap();
        let (earlier, later) = if at == PauseAt::AfterPut {
            (slow, fast)
        } else {
            (fast, slow)
        };
        assert_eq!(earlier.seq, initial + 1);
        assert_eq!(later.seq, initial + 2);
        assert_eq!(later.prev_hash_hex, earlier.entry_hash_hex);
        // Late completions must not regress the cache or force a fresh tail read.
        r.b_table.reads.lock().clear();
        let next = log.record(kms_encrypt_input("next")).unwrap();
        assert!(r.b_table.reads.lock().is_empty());
        assert_eq!(next.seq, initial + 3);
        assert_eq!(log.verify_chain().unwrap(), next.seq);
    }
}
