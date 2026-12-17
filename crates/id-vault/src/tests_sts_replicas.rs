//! Audited service-session issuance across id-vault replicas sharing one store: replica-safe audit
//! chain appends, and an audit failure that leaves no live session and no quota charge.

use crate::{
    IdVaultConfig, IdVaultService,
    audit::{AuditInput, AuditLog},
    crypto::StaticAutoUnseal,
    tables::VaultStore,
    tests::{TestVaultHandle, open_test_vault_with_auth},
    tests_peer_rpc::{assume_request, seed_lambda_exec_role},
};
use contracts::{
    authz::LAMBDA_SERVICE_PRINCIPAL,
    table::{AttributeValue, QueryReq, TableId, TablePort},
    test_support::HookedTable,
};
use model::{Error, Result};
use parking_lot::Mutex;
use pki::{PeerPrincipal, PeerRole};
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
    fn table_port(self: &Arc<Self>) -> Arc<dyn TablePort> {
        let s_put = Arc::clone(self);
        let s_upd = Arc::clone(self);
        let s_del = Arc::clone(self);
        let s_q = Arc::clone(self);
        Arc::new(
            HookedTable::new(Arc::clone(&self.inner))
                .on_put(move |port, req| {
                    s_put.check(req.table_id)?;
                    if req.table_id == s_put.table {
                        s_put.pause_once(PauseAt::BeforePut);
                    }
                    let result = port.put_item(req);
                    if req.table_id == s_put.table {
                        s_put.pause_once(PauseAt::AfterPut);
                    }
                    result
                })
                .on_update(move |port, req| {
                    s_upd.check(req.table_id)?;
                    port.update_item(req)
                })
                .on_delete(move |port, req| {
                    s_del.check(req.table_id)?;
                    port.delete_item(req)
                })
                .on_query(move |port, req| {
                    if req.table_id == s_q.table {
                        s_q.pause_once(PauseAt::TailRead);
                        s_q.reads.lock().push(req.clone());
                        if req.exclusive_start_key.is_some()
                            && s_q.fail_continuation.load(Ordering::Acquire)
                        {
                            return Err(Error::backend_message(
                                "injected audit continuation failure",
                            ));
                        }
                    }
                    port.query(req)
                }),
        )
    }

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
        VaultStore::new(b_table.table_port(), a.svc.store.ids),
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

fn kms_encrypt_input(actor: &str) -> AuditInput<'_> {
    AuditInput {
        tenant: "acme",
        actor,
        action: "kms.encrypt",
        target: "key/k1",
        outcome: "ok",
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
