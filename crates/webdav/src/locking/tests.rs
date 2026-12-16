#![allow(clippy::disallowed_types)]
use super::*;
use auth::user::storage::{Directory, MoveOutcome, Node, Share, Storage};
use contracts::{
    table::{
        AttributeValue, BatchGetReq, BatchGetResp, BatchGetTableItems, DeleteItemReq, GetItemReq,
        GetItemResp, Item, MAX_QUERY_LIMIT, PlatformTableClient, PutItemReq, QueryReq, QueryResp,
        ScanReq, TableId, TablePort, TableScanPort, TransactWriteAction, TransactWriteReq,
        TransactWriteResp, platform_specs::webdav_locks_spec,
    },
    test_support::MemTable,
};
use model::ChunkId;
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    sync::{Condvar, Mutex},
};

macro_rules! stubs {
    ($(fn $n:ident($($a:ty),*) -> $r:ty;)*) => {
        $(fn $n(&self, $(_: $a),*) -> $r { Err(Error::InvalidArgument("unused".into())) })*
    };
}
struct Unused;
impl Storage for Unused {
    fn share(&self, _: &str) -> Result<Arc<Share>> {
        Err(Error::NotFound)
    }
    fn shares(&self) -> Result<Vec<Share>> {
        Ok(vec![])
    }
    stubs! {
        fn list(&str, &str, Option<&str>, usize) -> Result<Directory>;
        fn stat(&str, &str) -> Result<Node>;
        fn download(&str, &str, &str, &mut dyn Write) -> Result<()>;
        fn upload(&str, &str, &mut dyn Read) -> Result<Node>;
        fn replace(&str, &str, &str, &mut dyn Read, &str) -> Result<Node>;
        fn mkdir(&str, &str) -> Result<()>;
        fn delete(&str, &str, &str) -> Result<()>;
        fn copy(&str, &str, &str, &str, &str, &AtomicBool) -> Result<Node>;
        fn move_item(&str, &str, &str, &str, &str, &AtomicBool) -> Result<MoveOutcome>;
    }
}

type BatchGetHook = Arc<dyn Fn(&BatchGetReq, BatchGetResp) -> Result<BatchGetResp> + Send + Sync>;

#[derive(Default)]
struct Records {
    inner: MemTable,
    pause: AtomicBool,
    fail_apply: AtomicBool,
    entered: tokio::sync::Notify,
    released: Mutex<bool>,
    changed: Condvar,
    race_barrier: Mutex<Option<Arc<OneShotBarrier>>>,
    get_item_calls: std::sync::atomic::AtomicUsize,
    batch_get_calls: std::sync::atomic::AtomicUsize,
    transact_write_calls: std::sync::atomic::AtomicUsize,
    recorded_transact_writes: parking_lot::Mutex<Vec<TransactWriteReq>>,
    before_prune_delete: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    query_probe: parking_lot::Mutex<Option<Arc<QueryProbe>>>,
    batch_get_hook: parking_lot::Mutex<Option<BatchGetHook>>,
}

// Observe actual synchronous TablePort calls, not elapsed time. The first call
// waits for a second to enter; the deadline is only a deadlock guard for a
// regression to serial fanout, not a performance threshold.
#[derive(Default)]
struct QueryProbe {
    overlap: bool,
    page_size: Option<usize>,
    fail_prefix: Option<String>,
    state: parking_lot::Mutex<QueryProbeState>,
    entered: parking_lot::Condvar,
}

#[derive(Default)]
struct QueryProbeState {
    prefixes: Vec<String>,
    continuations: usize,
    in_flight: usize,
    peak: usize,
}

impl QueryProbe {
    fn query(&self, inner: &MemTable, req: &QueryReq) -> Result<QueryResp> {
        assert!(req.consistent_read);
        assert!(req.scan_index_forward);
        let Some(AttributeValue::S(prefix)) = req.key_condition.expr_attr_values.get(":p") else {
            panic!("expected a lock prefix query");
        };
        let mut state = self.state.lock();
        state.prefixes.push(prefix.clone());
        state.continuations += usize::from(req.exclusive_start_key.is_some());
        state.in_flight += 1;
        state.peak = state.peak.max(state.in_flight);
        self.entered.notify_all();
        while self.overlap && state.prefixes.len() < 2 {
            if self
                .entered
                .wait_for(&mut state, Duration::from_secs(5))
                .timed_out()
                && state.prefixes.len() < 2
            {
                state.in_flight -= 1;
                return Err(Error::backend_message("prefix queries did not overlap"));
            }
        }
        drop(state);

        let result = if self.fail_prefix.as_ref() == Some(prefix) {
            Err(Error::backend_message("injected prefix read failure"))
        } else {
            let mut req = req.clone();
            if let Some(size) = self.page_size {
                req.limit = size;
            }
            inner.query(&req)
        };
        self.state.lock().in_flight -= 1;
        result
    }
}

struct OneShotBarrier {
    remaining: std::sync::atomic::AtomicUsize,
    barrier: std::sync::Barrier,
}
impl OneShotBarrier {
    fn new(parties: usize) -> Arc<Self> {
        Arc::new(Self {
            remaining: std::sync::atomic::AtomicUsize::new(parties),
            barrier: std::sync::Barrier::new(parties),
        })
    }
    fn wait(&self) {
        if self
            .remaining
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1))
            .is_ok()
        {
            self.barrier.wait();
        }
    }
}
impl Records {
    fn client(self: &Arc<Self>) -> PlatformTableClient {
        PlatformTableClient::from_unified(Arc::clone(self))
    }

    fn probe(&self, probe: QueryProbe) -> Arc<QueryProbe> {
        let probe = Arc::new(probe);
        *self.query_probe.lock() = Some(probe.clone());
        probe
    }

    fn set_batch_get_hook(
        &self,
        hook: Option<
            impl Fn(&BatchGetReq, BatchGetResp) -> Result<BatchGetResp> + Send + Sync + 'static,
        >,
    ) {
        *self.batch_get_hook.lock() = hook.map(|f| Arc::new(f) as BatchGetHook);
    }

    fn take_recorded_transact_writes(&self) -> Vec<TransactWriteReq> {
        std::mem::take(&mut *self.recorded_transact_writes.lock())
    }

    fn release(&self) {
        *self.released.lock().unwrap() = true;
        self.changed.notify_all();
    }

    fn lock_count_in(self: &Arc<Self>, scope_filter: Option<&str>) -> usize {
        let tid = self.client().ensure_table(&webdav_locks_spec()).unwrap();
        let resp = self
            .inner
            .scan(&ScanReq {
                table_id: tid,
                index_name: None,
                filter: None,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
                consistent_read: true,
                limit: MAX_QUERY_LIMIT,
                segment: 0,
                total_segments: 1,
                exclusive_start_key: None,
            })
            .unwrap();
        resp.items
            .iter()
            .filter(|item| {
                let is_lock = matches!(
                    item.get("path_token"),
                    Some(AttributeValue::S(sk)) if sk.starts_with(store::LOCK_SK_PREFIX)
                );
                if !is_lock {
                    return false;
                }
                match scope_filter {
                    None => true,
                    Some(sk) => matches!(
                        item.get("scope_key"),
                        Some(AttributeValue::S(s)) if s == sk
                    ),
                }
            })
            .count()
    }

    fn count(self: &Arc<Self>) -> usize {
        self.lock_count_in(None)
    }

    fn load_rec(self: &Arc<Self>, l: &Locks, token: &str) -> Option<Record> {
        let id = l.token_id(token).unwrap();
        store::load_by_token(&self.client(), l.scope_key(), &id)
            .unwrap()
            .map(|(_, r, _)| r)
    }

    fn save_rec(self: &Arc<Self>, l: &Locks, token: &str, rec: &Record) {
        let id = l.token_id(token).unwrap();
        let tid = self.client().ensure_table(&webdav_locks_spec()).unwrap();
        let item = store::lock_item(l.scope_key(), &id, rec).unwrap();
        self.inner
            .put_item(&PutItemReq {
                table_id: tid,
                item,
                condition: None,
                return_values: contracts::table::ReturnValues::None,
            })
            .unwrap();
    }

    fn delete_rec(self: &Arc<Self>, l: &Locks, token: &str) {
        let id = l.token_id(token).unwrap();
        let Some((sk, _, _)) = store::load_by_token(&self.client(), l.scope_key(), &id).unwrap()
        else {
            return;
        };
        let tid = self.client().ensure_table(&webdav_locks_spec()).unwrap();
        self.inner
            .delete_item(&DeleteItemReq {
                table_id: tid,
                key: store::path_key(l.scope_key(), &sk),
                condition: None,
                return_values: contracts::table::ReturnValues::None,
            })
            .unwrap();
    }
}

impl contracts::test_support::TestTablePort for Records {
    fn delegate(&self) -> Option<&dyn contracts::table::TablePort> {
        Some(&self.inner)
    }
    fn get_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
        self.get_item_calls.fetch_add(1, Ordering::AcqRel);
        self.inner.get_item(req)
    }
    fn batch_get(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
        self.batch_get_calls.fetch_add(1, Ordering::AcqRel);
        let resp = self.inner.batch_get(req)?;
        let hook = self.batch_get_hook.lock().clone();
        match hook {
            Some(hook) => hook(req, resp),
            None => Ok(resp),
        }
    }
    fn query(&self, req: &QueryReq) -> Result<QueryResp> {
        let probe = self.query_probe.lock().clone();
        if let Some(probe) = probe
            && req.index_name.is_none()
        {
            return probe.query(&self.inner, req);
        }
        self.inner.query(req)
    }
    fn transact_write(&self, req: &TransactWriteReq) -> Result<TransactWriteResp> {
        self.transact_write_calls.fetch_add(1, Ordering::AcqRel);
        self.recorded_transact_writes.lock().push(req.clone());
        if self.fail_apply.load(Ordering::Acquire) {
            return Err(Error::backend_message("injected"));
        }
        let is_delete_only = !req.items.is_empty()
            && req
                .items
                .iter()
                .all(|item| matches!(item.as_ref(), TransactWriteAction::Delete { .. }));
        if is_delete_only && let Some(hook) = self.before_prune_delete.lock().unwrap().take() {
            hook();
        }
        let is_lock_put = req.items.iter().any(|item| match item.as_ref() {
            TransactWriteAction::Put { item, .. } => matches!(
                item.get("path_token"),
                Some(AttributeValue::S(sk)) if sk.starts_with(store::LOCK_SK_PREFIX)
            ),
            _ => false,
        });
        if is_lock_put {
            let barrier = self.race_barrier.lock().unwrap().clone();
            if let Some(barrier) = barrier {
                barrier.wait();
            }
            if self.pause.swap(false, Ordering::AcqRel) {
                self.entered.notify_one();
                let _g = self
                    .changed
                    .wait_while(self.released.lock().unwrap(), |v| !*v)
                    .unwrap();
            }
        }
        self.inner.transact_write(req)
    }
}
contracts::test_support::impl_table_port!(Records);

contracts::delegate_table_metadata!(Records, inner);

struct Release(Arc<Records>);
impl Drop for Release {
    fn drop(&mut self) {
        self.0.release();
    }
}

fn gw(r: &Arc<Records>) -> Gateway {
    Gateway::new(Arc::new(Unused), r.client(), Config::default()).unwrap()
}
fn bound(g: &Gateway, owner: &str, id: &str) -> Locks {
    Locks::new(request::test_scope_with_binding(g.0.clone(), owner, id))
}
async fn acq(l: &Locks, path: &str, owner: &str, ttl: Option<u64>, deep: bool) -> DavLock {
    l.lock(
        &DavPath::new(path).unwrap(),
        Some(owner),
        None,
        ttl.map(Duration::from_secs),
        false,
        deep,
    )
    .await
    .unwrap()
}
fn seed(r: &Arc<Records>, l: &Locks, idx: usize, path: &str, expires: u64) -> String {
    let token = format!("urn:uuid:00000000-0000-4000-8000-{idx:012x}");
    let rec = Record {
        path: path.into(),
        token: token.clone(),
        principal: "owner".into(),
        owner: None,
        expires,
        shared: false,
        deep: false,
    };
    let id = l.token_id(&token).unwrap();
    let tid = r.client().ensure_table(&webdav_locks_spec()).unwrap();
    r.put_item(&PutItemReq {
        table_id: tid,
        item: store::lock_item(l.scope_key(), &id, &rec).unwrap(),
        condition: None,
        return_values: contracts::table::ReturnValues::None,
    })
    .unwrap();
    token
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_lock_keeps_actual_worker_serialization_until_the_record_commits() {
    let r = Arc::new(Records::default());
    r.pause.store(true, Ordering::Release);
    let _cleanup = Release(r.clone());
    let g = gw(&r);
    let scope = request::test_scope(g.0.clone(), "owner");
    let first = Locks::new(scope.clone());
    let t1 = tokio::spawn(async move { acq(&first, "/file", "owner", Some(60), false).await });
    tokio::time::timeout(Duration::from_secs(3), r.entered.notified())
        .await
        .unwrap();
    t1.abort();
    assert!(t1.await.unwrap_err().is_cancelled());

    let second = Locks::new(scope);
    let t2 = tokio::spawn(async move {
        second
            .lock(
                &DavPath::new("/file").unwrap(),
                Some("owner"),
                None,
                None,
                false,
                false,
            )
            .await
    });
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(
        !t2.is_finished(),
        "cancelled response must not release writer guard"
    );
    r.release();
    assert!(
        tokio::time::timeout(Duration::from_secs(3), t2)
            .await
            .unwrap()
            .unwrap()
            .is_err()
    );
    assert_eq!(r.count(), 1);
    g.quiesce(Duration::from_secs(3)).await.unwrap();
}

#[tokio::test]
async fn locks_owner_expiry_prefix_covers_and_lazy_pruning() {
    let r = Arc::new(Records::default());
    let g = gw(&r);
    // 1. Owner binding, finite timeout, capacity limit.
    let (a, b) = (
        Locks::new(request::test_scope(g.0.clone(), "a")),
        Locks::new(request::test_scope(g.0.clone(), "b")),
    );
    let (p, child) = (
        DavPath::new("/folder").unwrap(),
        DavPath::new("/folder/child").unwrap(),
    );
    let lock = acq(&a, "/folder", "a", None, true).await;
    assert_eq!(lock.timeout.unwrap().as_secs(), 600);
    assert!(
        b.unlock(&p, &lock.token).await.is_err() && b.refresh(&p, &lock.token, None).await.is_err()
    );
    assert!(
        b.check(
            &child,
            Some("b"),
            true,
            false,
            std::slice::from_ref(&lock.token)
        )
        .await
        .is_err()
    );
    assert!(
        a.check(
            &child,
            Some("a"),
            false,
            false,
            std::slice::from_ref(&lock.token)
        )
        .await
        .is_ok()
    );
    a.unlock(&p, &lock.token).await.unwrap();
    let cap_scope = bound(&g, "a", "cap");
    let mut cap_tokens = Vec::new();
    let future = now() + 600;
    for i in 1..=(MAX_LOCKS as usize) {
        cap_tokens.push(seed(&r, &cap_scope, 1000 + i, &format!("cap/{i}"), future));
    }
    assert!(
        cap_scope
            .lock(&p, Some("a"), None, None, false, false)
            .await
            .is_err()
    );
    for tok in cap_tokens {
        r.delete_rec(&cap_scope, &tok);
    }

    // 2. Cached prefix escaping and covers() path boundary semantics.
    for (id, exp) in [
        ("1", "l/1/"),
        ("a/b c&d=1?x", "l/a%2Fb%20c%26d%3D1%3Fx/"),
        (
            "한글:바인딩",
            "l/%ED%95%9C%EA%B8%80%3A%EB%B0%94%EC%9D%B8%EB%94%A9/",
        ),
        ("", "l//"),
    ] {
        let l = bound(&g, "owner", id);
        assert!(l.prefix() == exp && std::ptr::eq(l.prefix(), l.clone().prefix()));
        assert_eq!(
            l.key("urn:uuid:00000000-0000-4000-8000-000000000001")
                .unwrap(),
            format!("{exp}00000000-0000-4000-8000-000000000001")
        );
    }
    for (x, y, deep, exp) in [
        ("", "a", false, false),
        ("", "a/b", true, true),
        ("dir", "dir", false, true),
        ("dir", "dir/f", false, false),
        ("dir", "dir/sub/f", true, true),
        ("dir", "dir2/f", true, false),
        ("dir/sub", "dir", true, false),
    ] {
        assert_eq!(covers(x, y, deep), exp);
    }

    // 3. Lazy pruning, scope isolation, bounded batch, CAS on refreshed lock, apply error safety.
    let (l, other, past) = (
        bound(&g, "owner", "share/1"),
        bound(&g, "owner", "share/2"),
        now().saturating_sub(10),
    );
    let (ea, aa, eb, ab, oe) = (
        acq(&l, "/exp-a", "owner", None, false).await,
        acq(&l, "/act-a", "owner", None, false).await,
        acq(&l, "/exp-b", "owner", None, false).await,
        acq(&l, "/act-b", "owner", None, false).await,
        acq(&other, "/other", "owner", None, false).await,
    );
    for (lk, tok) in [(&l, &ea.token), (&l, &eb.token), (&other, &oe.token)] {
        let mut rec = r.load_rec(lk, tok).unwrap();
        rec.expires = past;
        r.save_rec(lk, tok, &rec);
    }
    let mut paths: Vec<_> = l
        .scan()
        .await
        .unwrap()
        .into_iter()
        .map(|x| x.path)
        .collect();
    paths.sort_unstable();
    assert_eq!(
        (paths, r.count()),
        (vec!["act-a".into(), "act-b".into()], 3)
    );
    assert!(r.load_rec(&l, &ea.token).is_none() && r.load_rec(&l, &eb.token).is_none());
    assert!(r.load_rec(&l, &aa.token).is_some() && r.load_rec(&l, &ab.token).is_some());
    assert!(r.load_rec(&other, &oe.token).is_some());

    let bl = bound(&g, "owner", "bounded");
    let total = MAX_PRUNE_PER_SCAN + 5;
    for i in 1..=total {
        seed(&r, &bl, i, &format!("exp/{i}"), past);
    }
    let active = seed(&r, &bl, total + 1, "active", future);
    let first = bl.scan().await.unwrap();
    assert_eq!(
        (
            first.len(),
            first[0].token.as_str(),
            r.lock_count_in(Some(bl.scope_key())),
        ),
        (1, active.as_str(), 6)
    );

    let ref_tok = seed(&r, &bl, total + 2, "refreshed", past);
    let ref_id = bl.token_id(&ref_tok).unwrap();
    let (ref_sk, mut ref_rec, stale_rev) =
        store::load_by_token(&r.client(), bl.scope_key(), &ref_id)
            .unwrap()
            .unwrap();
    ref_rec.expires = future;
    r.save_rec(&bl, &ref_tok, &ref_rec);
    let tid = store::table_id(&r.client()).unwrap();
    prune_expired(&r.client(), tid, bl.scope_key(), &[(ref_sk, stale_rev)]).unwrap();
    assert!(r.load_rec(&bl, &ref_tok).is_some());

    r.fail_apply.store(true, Ordering::Release);
    assert_eq!(
        (
            bl.scan().await.unwrap().len(),
            r.lock_count_in(Some(bl.scope_key()))
        ),
        (2, 7)
    );
    r.fail_apply.store(false, Ordering::Release);
    assert_eq!(
        (
            bl.scan().await.unwrap().len(),
            r.lock_count_in(Some(bl.scope_key())),
        ),
        (2, 2)
    );

    seed(&r, &bl, total + 3, "extra-expired", past);
    assert_eq!(bl.scan().await.unwrap().len(), 2);
    g.quiesce(Duration::from_secs(3)).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn distributed_locks_enforce_cas_fencing_across_replicas_and_restarts() {
    let r = Arc::new(Records::default());
    let gw_a = gw(&r);
    let gw_b = gw(&r);

    // 1. Lock acquired on replica A is enforced on replica B (even after A shuts down).
    let la = bound(&gw_a, "alice", "share-1");
    let lb = bound(&gw_b, "alice", "share-1");
    let lb_bob = bound(&gw_b, "bob", "share-1");
    let doc = DavPath::new("/shared/doc.txt").unwrap();

    let lock = acq(&la, "/shared/doc.txt", "alice", Some(120), false).await;
    gw_a.quiesce(Duration::from_secs(2)).await.unwrap();
    drop(gw_a);

    assert_eq!(lb.discover(&doc).await.len(), 1);
    assert!(
        lb_bob
            .check(&doc, Some("bob"), false, false, &[])
            .await
            .is_err()
    );
    assert!(
        lb_bob
            .lock(&doc, Some("bob"), None, None, false, false)
            .await
            .is_err()
    );
    assert!(
        lb.check(
            &doc,
            Some("alice"),
            false,
            false,
            std::slice::from_ref(&lock.token)
        )
        .await
        .is_ok()
    );

    let refreshed = lb
        .refresh(&doc, &lock.token, Some(Duration::from_secs(300)))
        .await
        .unwrap();
    assert_eq!(refreshed.token, lock.token);
    lb.unlock(&doc, &lock.token).await.unwrap();
    assert_eq!(r.count(), 0);
    // Refresh after unlock must fail and never resurrect the lock.
    assert!(
        lb.refresh(&doc, &lock.token, Some(Duration::from_secs(300)))
            .await
            .is_err()
    );
    assert_eq!(r.count(), 0);

    // 2. Simultaneous conflicting lock race across two replicas: CAS fencing admits exactly one.
    let gw_1 = gw(&r);
    let gw_2 = gw(&r);
    let l1 = bound(&gw_1, "alice", "share-1");
    let l2 = bound(&gw_2, "bob", "share-1");
    *r.race_barrier.lock().unwrap() = Some(OneShotBarrier::new(2));

    let t1 = tokio::spawn(async move {
        l1.lock(
            &DavPath::new("/race/doc.txt").unwrap(),
            Some("alice"),
            None,
            Some(Duration::from_secs(60)),
            false,
            false,
        )
        .await
    });
    let t2 = tokio::spawn(async move {
        l2.lock(
            &DavPath::new("/race/doc.txt").unwrap(),
            Some("bob"),
            None,
            Some(Duration::from_secs(60)),
            false,
            false,
        )
        .await
    });
    let (res1, res2) = tokio::join!(t1, t2);
    *r.race_barrier.lock().unwrap() = None;
    let won = usize::from(res1.unwrap().is_ok()) + usize::from(res2.unwrap().is_ok());
    assert_eq!(won, 1, "exactly one replica must win exclusive lock");
    assert_eq!(r.count(), 1);

    // 3. Simultaneous non-conflicting lock race across two replicas: CAS retry commits both.
    let l1 = bound(&gw_1, "alice", "share-1");
    let l2 = bound(&gw_2, "bob", "share-1");
    *r.race_barrier.lock().unwrap() = Some(OneShotBarrier::new(2));
    let d1 = tokio::spawn(async move {
        l1.lock(
            &DavPath::new("/disjoint/a").unwrap(),
            Some("alice"),
            None,
            Some(Duration::from_secs(60)),
            false,
            false,
        )
        .await
    });
    let d2 = tokio::spawn(async move {
        l2.lock(
            &DavPath::new("/disjoint/b").unwrap(),
            Some("bob"),
            None,
            Some(Duration::from_secs(60)),
            false,
            false,
        )
        .await
    });
    let (dr1, dr2) = tokio::join!(d1, d2);
    *r.race_barrier.lock().unwrap() = None;
    assert!(dr1.unwrap().is_ok() && dr2.unwrap().is_ok());
    assert_eq!(r.count(), 3);

    gw_1.quiesce(Duration::from_secs(2)).await.unwrap();
    gw_2.quiesce(Duration::from_secs(2)).await.unwrap();
    gw_b.quiesce(Duration::from_secs(2)).await.unwrap();
}

#[tokio::test]
async fn expired_lock_pruning_reuses_observed_revisions_without_point_reads() {
    let r = Arc::new(Records::default());
    let g = gw(&r);
    let l = bound(&g, "owner", "prune-rev");
    let past = now().saturating_sub(10);
    let future = now() + 600;
    let tid = store::table_id(&r.client()).unwrap();

    // 1. check() prunes expired locks directly via observed revisions with zero get_item reads.
    let exp_check = seed(&r, &l, 1, "check-path", past);
    let active_sibling = seed(&r, &l, 2, "active-path", future);
    r.get_item_calls.store(0, Ordering::Release);
    l.check(
        &DavPath::new("/check-path").unwrap(),
        Some("owner"),
        false,
        false,
        &[],
    )
    .await
    .unwrap();
    assert_eq!(
        r.get_item_calls.load(Ordering::Acquire),
        0,
        "check() must not issue redundant get_item point reads during expired-lock pruning"
    );
    assert!(r.load_rec(&l, &exp_check).is_none());
    assert!(r.load_rec(&l, &active_sibling).is_some());

    // 2. discover() prunes expired locks directly via observed revisions with zero get_item reads.
    let exp_discover = seed(&r, &l, 3, "discover-path", past);
    r.get_item_calls.store(0, Ordering::Release);
    let discovered = l.discover(&DavPath::new("/discover-path").unwrap()).await;
    assert!(discovered.is_empty());
    assert_eq!(
        r.get_item_calls.load(Ordering::Acquire),
        0,
        "discover() must not issue redundant get_item point reads during expired-lock pruning"
    );
    assert!(r.load_rec(&l, &exp_discover).is_none());

    // 3. lock() prunes expired locks directly via observed revisions with zero get_item reads.
    let exp_lock = seed(&r, &l, 4, "lock-path", past);
    r.get_item_calls.store(0, Ordering::Release);
    let created = acq(&l, "/lock-path", "owner", Some(60), false).await;
    assert_eq!(
        r.get_item_calls.load(Ordering::Acquire),
        0,
        "lock() must not issue redundant get_item point reads during expired-lock pruning"
    );
    assert!(r.load_rec(&l, &exp_lock).is_none());
    assert!(r.load_rec(&l, &created.token).is_some());

    // 4. Concurrently renewed lock racing between check() scan and conditional delete is preserved.
    let race_tok = seed(&r, &l, 5, "race-check", past);
    let r_hook = Arc::clone(&r);
    let l_hook = l.clone();
    let tok_hook = race_tok.clone();
    *r.before_prune_delete.lock().unwrap() = Some(Box::new(move || {
        let mut rec = r_hook.load_rec(&l_hook, &tok_hook).unwrap();
        rec.expires = future;
        r_hook.save_rec(&l_hook, &tok_hook, &rec);
    }));
    r.get_item_calls.store(0, Ordering::Release);
    l.check(
        &DavPath::new("/race-check").unwrap(),
        Some("owner"),
        false,
        false,
        &[],
    )
    .await
    .unwrap();
    assert_eq!(
        r.get_item_calls.load(Ordering::Acquire),
        0,
        "conditional prune after concurrent renewal must not perform point reads"
    );
    let surviving = r
        .load_rec(&l, &race_tok)
        .expect("concurrently renewed lock must be skipped by revision check");
    assert_eq!(surviving.expires, future);

    // 5. Boundary checks: empty slice is a no-op; oversized batch is capped at MAX_PRUNE_PER_SCAN.
    r.get_item_calls.store(0, Ordering::Release);
    r.transact_write_calls.store(0, Ordering::Release);
    prune_expired(&r.client(), tid, l.scope_key(), &[]).unwrap();
    assert_eq!(r.get_item_calls.load(Ordering::Acquire), 0);
    assert_eq!(r.transact_write_calls.load(Ordering::Acquire), 0);

    let bl = bound(&g, "owner", "prune-bound");
    let total = MAX_PRUNE_PER_SCAN + 5;
    let mut pairs = Vec::with_capacity(total);
    for i in 1..=total {
        let tok = seed(&r, &bl, 100 + i, &format!("b/{i}"), past);
        let id = bl.token_id(&tok).unwrap();
        let (sk, _, rev) = store::load_by_token(&r.client(), bl.scope_key(), &id)
            .unwrap()
            .unwrap();
        pairs.push((sk, rev));
    }
    r.get_item_calls.store(0, Ordering::Release);
    r.transact_write_calls.store(0, Ordering::Release);
    prune_expired(&r.client(), tid, bl.scope_key(), &pairs).unwrap();
    assert_eq!(r.get_item_calls.load(Ordering::Acquire), 0);
    assert_eq!(r.transact_write_calls.load(Ordering::Acquire), 1);
    assert_eq!(r.lock_count_in(Some(bl.scope_key())), 5);

    g.quiesce(Duration::from_secs(3)).await.unwrap();
}

#[tokio::test]
async fn nested_discovery_and_checks_overlap_consistent_prefix_reads() {
    let r = Arc::new(Records::default());
    let g = gw(&r);
    let l = bound(&g, "owner", "fanout");
    let path = DavPath::new("/a/b/c/d/e/f").unwrap();
    let mut expected: Vec<_> = [
        "",
        "a",
        "a/b",
        "a/b/c",
        "a/b/c/d",
        "a/b/c/d/e",
        "a/b/c/d/e/f",
    ]
    .into_iter()
    .map(|p| format!("l/{p}\0"))
    .collect();
    expected.sort_unstable();
    for discover in [true, false] {
        let probe = r.probe(QueryProbe {
            overlap: true,
            ..Default::default()
        });
        if discover {
            assert!(l.discover(&path).await.is_empty());
        } else {
            l.check(&path, Some("owner"), false, false, &[])
                .await
                .unwrap();
        }
        let state = probe.state.lock();
        let mut prefixes = state.prefixes.clone();
        prefixes.sort_unstable();
        assert_eq!(
            prefixes, expected,
            "seven exact-prefix queries, no scope scan"
        );
        assert!(
            (2..=store::MAX_PREFIX_FANOUT).contains(&state.peak),
            "seven serial round trips must become overlapping reads"
        );
        assert_eq!(state.in_flight, 0);
    }
    assert_eq!(r.transact_write_calls.load(Ordering::Acquire), 0);
    g.quiesce(Duration::from_secs(3)).await.unwrap();
}

#[tokio::test]
async fn parallel_prefix_results_preserve_applicability_pagination_and_prune_budget() {
    let r = Arc::new(Records::default());
    let g = gw(&r);
    let l = bound(&g, "owner", "fanout-mixed");
    let other = bound(&g, "owner", "fanout-other");
    let future = now() + 600;
    let past = now().saturating_sub(10);
    let root = seed(&r, &l, 1, "", future);
    let shallow = seed(&r, &l, 2, "a", future);
    let ancestor = seed(&r, &l, 3, "a/b", future);
    let target = seed(&r, &l, 4, "a/b/c", future);
    let descendant = seed(&r, &l, 5, "a/b/c/d", future);
    let sibling = seed(&r, &l, 6, "a/b/c2", past);
    let other_root = seed(&r, &other, 7, "", future);
    for (locks, tok) in [(&l, &root), (&l, &ancestor), (&other, &other_root)] {
        let mut rec = r.load_rec(locks, tok).unwrap();
        rec.deep = true;
        r.save_rec(locks, tok, &rec);
    }
    // More expired rows than one prune transaction, spread across prefixes.
    let expired: Vec<_> = (0..MAX_PRUNE_PER_SCAN + 5)
        .map(|i| {
            seed(
                &r,
                &l,
                10 + i,
                if i < MAX_PRUNE_PER_SCAN - 2 { "" } else { "a" },
                past,
            )
        })
        .collect();

    let probe = r.probe(QueryProbe {
        overlap: true,
        page_size: Some(2),
        ..Default::default()
    });
    let path = DavPath::new("/a/b/c").unwrap();
    let tokens: Vec<_> = l
        .discover(&path)
        .await
        .into_iter()
        .map(|lock| lock.token)
        .collect();
    assert_eq!(tokens, vec![root, ancestor, target]);
    {
        let state = probe.state.lock();
        assert!(state.continuations > 0, "must exhaust each cursor");
        assert_eq!(state.prefixes.len() - state.continuations, 4);
        assert!((2..=store::MAX_PREFIX_FANOUT).contains(&state.peak));
    }
    assert_eq!(r.transact_write_calls.load(Ordering::Acquire), 1);
    for (i, token) in expired.iter().enumerate() {
        assert_eq!(
            r.load_rec(&l, token).is_none(),
            i < MAX_PRUNE_PER_SCAN,
            "one global prune budget in ancestor/key order"
        );
    }
    assert!(r.load_rec(&l, &shallow).is_some());
    assert!(r.load_rec(&l, &sibling).is_some());
    assert!(r.load_rec(&l, &descendant).is_some());
    assert!(r.load_rec(&other, &other_root).is_some());

    let probe = r.probe(QueryProbe {
        overlap: true,
        page_size: Some(2),
        ..Default::default()
    });
    l.check(&path, Some("owner"), false, false, &tokens)
        .await
        .unwrap();
    {
        let state = probe.state.lock();
        assert!(state.continuations > 0);
        assert_eq!(state.prefixes.len() - state.continuations, 4);
        assert!((2..=store::MAX_PREFIX_FANOUT).contains(&state.peak));
    }
    assert!(expired.iter().all(|token| r.load_rec(&l, token).is_none()));
    let conflict = l
        .check(&path, Some("owner"), false, true, &tokens)
        .await
        .unwrap_err();
    assert_eq!(conflict.token, descendant);
    assert!(
        r.load_rec(&l, &sibling).is_some(),
        "strict descendant boundary"
    );
    g.quiesce(Duration::from_secs(3)).await.unwrap();
}

#[tokio::test]
async fn parallel_prefix_prune_is_atomic_when_an_observed_revision_changes() {
    let r = Arc::new(Records::default());
    let g = gw(&r);
    let l = bound(&g, "owner", "fanout-prune-race");
    let past = now().saturating_sub(10);
    let future = now() + 600;
    let root = seed(&r, &l, 1, "", past);
    let parent = seed(&r, &l, 2, "a", past);
    let target = seed(&r, &l, 3, "a/b", past);
    let mut renewed = r.load_rec(&l, &parent).unwrap();
    renewed.deep = true;
    r.save_rec(&l, &parent, &renewed);
    renewed.expires = future;
    let (r_hook, l_hook, parent_hook) = (r.clone(), l.clone(), parent.clone());
    *r.before_prune_delete.lock().unwrap() = Some(Box::new(move || {
        r_hook.save_rec(&l_hook, &parent_hook, &renewed);
    }));

    let path = DavPath::new("/a/b").unwrap();
    assert!(l.discover(&path).await.is_empty());
    assert_eq!(r.transact_write_calls.load(Ordering::Acquire), 1);
    // A stale revision anywhere in the combined transaction must prevent all
    // deletes, including the root row that precedes the renewed parent.
    assert!(r.load_rec(&l, &root).is_some());
    assert_eq!(r.load_rec(&l, &parent).unwrap().expires, future);
    assert!(r.load_rec(&l, &target).is_some());

    let locks = l.discover(&path).await;
    assert_eq!(locks.len(), 1);
    assert_eq!(locks[0].token, parent);
    assert!(r.load_rec(&l, &root).is_none());
    assert!(r.load_rec(&l, &target).is_none());
    assert_eq!(r.get_item_calls.load(Ordering::Acquire), 0);
    l.unlock(&DavPath::new("/a").unwrap(), &parent)
        .await
        .unwrap();
    assert_eq!(r.lock_count_in(Some(l.scope_key())), 0);
    g.quiesce(Duration::from_secs(3)).await.unwrap();
}

#[tokio::test]
async fn parallel_prefix_failure_never_returns_or_prunes_partial_results() {
    let r = Arc::new(Records::default());
    let g = gw(&r);
    let l = bound(&g, "owner", "fanout-error");
    let active = seed(&r, &l, 1, "a/b/c", now() + 600);
    let expired = seed(&r, &l, 2, "", now().saturating_sub(10));
    let probe = r.probe(QueryProbe {
        overlap: true,
        fail_prefix: Some(store::lock_sk("a/b", "")),
        ..Default::default()
    });
    let tables = r.client();
    let tid = store::table_id(&tables).unwrap();
    let ancestors = store::ancestor_paths("a/b/c").unwrap();
    let expected_error = Error::backend_message("injected prefix read failure");
    let err = store::query_path_chain(&tables, tid, l.scope_key(), &ancestors, false)
        .err()
        .expect("one failed prefix must fail the complete read");
    assert_eq!(err.to_string(), expected_error.to_string());

    let path = DavPath::new("/a/b/c").unwrap();
    assert!(l.discover(&path).await.is_empty());
    let rejected = l
        .check(
            &path,
            Some("owner"),
            false,
            false,
            std::slice::from_ref(&active),
        )
        .await
        .unwrap_err();
    assert!(rejected.token.is_empty(), "read failure must fail closed");
    assert_eq!(probe.state.lock().in_flight, 0);
    assert_eq!(r.transact_write_calls.load(Ordering::Acquire), 0);
    assert!(r.load_rec(&l, &expired).is_some());
    assert!(r.load_rec(&l, &active).is_some());
    g.quiesce(Duration::from_secs(3)).await.unwrap();
}

#[tokio::test]
async fn parallel_prefix_depth_root_and_aggregate_count_boundaries() {
    let r = Arc::new(Records::default());
    let g = gw(&r);
    let l = bound(&g, "owner", "fanout-bounds");
    let tables = r.client();
    let tid = store::table_id(&tables).unwrap();
    let path = vec!["a"; store::MAX_PATH_DEPTH - 1].join("/");
    let ancestors = store::ancestor_paths(&path).unwrap();
    assert_eq!(ancestors.len(), store::MAX_PATH_DEPTH);
    let probe = r.probe(QueryProbe {
        overlap: true,
        ..Default::default()
    });
    let slice = store::query_path_chain(&tables, tid, l.scope_key(), &ancestors, true).unwrap();
    assert!(slice.active.is_empty());
    assert!(slice.expired.is_empty());
    {
        let state = probe.state.lock();
        assert_eq!(state.prefixes.len(), store::MAX_PATH_DEPTH + 1);
        assert!((2..=store::MAX_PREFIX_FANOUT).contains(&state.peak));
        assert!(state.prefixes.contains(&format!("l/{path}/")));
    }
    let probe = r.probe(QueryProbe::default());
    let overdepth = DavPath::new(&format!("/{path}/a")).unwrap();
    assert!(l.discover(&overdepth).await.is_empty());
    assert!(l.check(&overdepth, None, false, false, &[]).await.is_err());
    assert!(probe.state.lock().prefixes.is_empty());

    let root = store::ancestor_paths("").unwrap();
    for (deep, expected_prefix) in [(false, "l/\0"), (true, "l/")] {
        let probe = r.probe(QueryProbe::default());
        store::query_path_chain(&tables, tid, l.scope_key(), &root, deep).unwrap();
        assert_eq!(probe.state.lock().prefixes, vec![expected_prefix]);
    }

    let future = now() + 600;
    for i in 0..MAX_LOCKS as usize {
        seed(&r, &l, i + 1, if i % 2 == 0 { "" } else { "a" }, future);
    }
    let ancestors = store::ancestor_paths("a").unwrap();
    let slice = store::query_path_chain(&tables, tid, l.scope_key(), &ancestors, false).unwrap();
    assert_eq!(slice.active.len(), MAX_LOCKS as usize);
    seed(&r, &l, MAX_LOCKS as usize + 1, "a", future);
    assert!(matches!(
        store::query_path_chain(&tables, tid, l.scope_key(), &ancestors, false),
        Err(Error::Corruption(_))
    ));
    g.quiesce(Duration::from_secs(3)).await.unwrap();
}

fn fence_item(scope_key: &str, path: &str, epoch: u64, rev: ChunkId, ttl_secs: u64) -> Item {
    BTreeMap::from([
        (
            "scope_key".to_owned(),
            AttributeValue::S(scope_key.to_owned()),
        ),
        (
            "path_token".to_owned(),
            AttributeValue::S(store::fence_sk(path)),
        ),
        ("epoch".to_owned(), AttributeValue::N(epoch.to_string())),
        ("rev".to_owned(), AttributeValue::B(rev.0.to_vec())),
        (
            "ttl_secs".to_owned(),
            AttributeValue::N(ttl_secs.to_string()),
        ),
    ])
}

fn put_raw_item(r: &Arc<Records>, tid: TableId, item: Item) {
    r.inner
        .put_item(&PutItemReq {
            table_id: tid,
            item,
            condition: None,
            return_values: contracts::table::ReturnValues::None,
        })
        .unwrap();
}

#[tokio::test]
async fn partial_ancestor_fence_batch_rejects_lock_and_complete_batch_uses_revisions() {
    let r = Arc::new(Records::default());
    let g = gw(&r);
    let l = bound(&g, "owner", "fence-partial");
    let tables = r.client();
    let tid = store::table_id(&tables).unwrap();
    let ttl = now() + 600;
    let rev_root = ChunkId::from_bytes(&2u64.to_be_bytes());
    let rev_dir = ChunkId::from_bytes(&5u64.to_be_bytes());
    put_raw_item(&r, tid, fence_item(l.scope_key(), "", 2, rev_root, ttl));
    put_raw_item(&r, tid, fence_item(l.scope_key(), "dir", 5, rev_dir, ttl));

    let ancestors = store::ancestor_paths("dir/sub").unwrap();
    assert_eq!(ancestors, vec!["", "dir", "dir/sub"]);

    let unprocessed_key = store::path_key(l.scope_key(), &store::fence_sk("dir"));
    let unprocessed_sk = store::fence_sk("dir");
    let expected_unprocessed = unprocessed_key.clone();
    r.set_batch_get_hook(Some(move |_req: &BatchGetReq, mut resp: BatchGetResp| {
        let table = &mut resp.tables[0];
        table.items.retain(|item| {
            !matches!(
                item.get("path_token"),
                Some(AttributeValue::S(sk)) if sk == &unprocessed_sk
            )
        });
        assert_eq!(
            table.items.len(),
            1,
            "partial batch must still contain the valid returned root fence"
        );
        table.unprocessed_keys.push(expected_unprocessed.clone());
        Ok(resp)
    }));

    // Direct fence load fails with the retryable busy error.
    let err = store::load_fences(&tables, tid, l.scope_key(), &ancestors)
        .expect_err("partial batch with unprocessed_keys must fail");
    assert!(
        matches!(err, Error::ResourceExhausted(_)) && err.is_backpressure(),
        "expected retryable busy error, got: {err:?}"
    );

    // Lock acquisition must fail closed and attempt zero conditional lock writes.
    r.transact_write_calls.store(0, Ordering::Release);
    r.take_recorded_transact_writes();
    let rejected = l
        .lock(
            &DavPath::new("/dir/sub").unwrap(),
            Some("owner"),
            None,
            Some(Duration::from_secs(60)),
            false,
            false,
        )
        .await
        .expect_err("partial ancestor fence batch must abort lock acquisition");
    assert!(rejected.token.is_empty(), "read failure must fail closed");
    assert_eq!(
        r.transact_write_calls.load(Ordering::Acquire),
        0,
        "no conditional lock write may be attempted after an incomplete fence read"
    );
    assert!(r.take_recorded_transact_writes().is_empty());
    assert_eq!(r.lock_count_in(Some(l.scope_key())), 0);

    // Clear the partial-batch hook and repeat with a complete response.
    r.set_batch_get_hook(None::<fn(&BatchGetReq, BatchGetResp) -> Result<BatchGetResp>>);
    let loaded = store::load_fences(&tables, tid, l.scope_key(), &ancestors).unwrap();
    assert_eq!(
        loaded,
        BTreeMap::from([
            (String::new(), (2, rev_root)),
            ("dir".to_owned(), (5, rev_dir)),
        ])
    );

    let created = acq(&l, "/dir/sub", "owner", Some(60), false).await;
    assert_eq!(r.transact_write_calls.load(Ordering::Acquire), 1);
    let writes = r.take_recorded_transact_writes();
    assert_eq!(writes.len(), 1);
    let actions = &writes[0].items;
    assert_eq!(actions.len(), 4);

    // Target fence ("dir/sub") was genuinely absent -> attribute_not_exists(scope_key), epoch 1.
    assert!(actions.iter().any(|action| matches!(
        action.as_ref(),
        TransactWriteAction::Put { item, condition, .. }
            if item.get("path_token") == Some(&AttributeValue::S(store::fence_sk("dir/sub")))
                && item.get("epoch") == Some(&AttributeValue::N("1".to_owned()))
                && condition.as_ref() == Some(&store::missing_condition())
    )));
    // Ancestor fences ("", "dir") must check the exact revisions returned by batch_get.
    for (anc, expected_rev) in [("", rev_root), ("dir", rev_dir)] {
        let expected_key = store::path_key(l.scope_key(), &store::fence_sk(anc));
        let expected_cond = store::rev_condition(expected_rev);
        assert!(
            actions.iter().any(|action| matches!(
                action.as_ref(),
                TransactWriteAction::ConditionCheck { key, condition, .. }
                    if *key == expected_key && *condition == expected_cond
            )),
            "expected rev condition for ancestor '{anc}'"
        );
    }

    // Subsequent lock on a child observes the newly created "dir/sub" fence revision as well.
    let rev_sub_1 = ChunkId::from_bytes(&1u64.to_be_bytes());
    r.transact_write_calls.store(0, Ordering::Release);
    let _child = acq(&l, "/dir/sub/leaf", "owner", Some(60), false).await;
    let writes = r.take_recorded_transact_writes();
    assert_eq!(writes.len(), 1);
    let sub_key = store::path_key(l.scope_key(), &store::fence_sk("dir/sub"));
    assert!(writes[0].items.iter().any(|action| matches!(
        action.as_ref(),
        TransactWriteAction::ConditionCheck { key, condition, .. }
            if *key == sub_key && *condition == store::rev_condition(rev_sub_1)
    )));
    assert!(r.load_rec(&l, &created.token).is_some());
    g.quiesce(Duration::from_secs(3)).await.unwrap();
}

#[tokio::test]
async fn malformed_ancestor_fence_rows_return_corruption_even_with_valid_rows() {
    let r = Arc::new(Records::default());
    let g = gw(&r);
    let l = bound(&g, "owner", "fence-corrupt");
    let tables = r.client();
    let tid = store::table_id(&tables).unwrap();
    let scope_key = l.scope_key().to_owned();
    let ttl = now() + 600;
    let valid_root = fence_item(
        &scope_key,
        "",
        3,
        ChunkId::from_bytes(&3u64.to_be_bytes()),
        ttl,
    );
    let valid_sub = fence_item(
        &scope_key,
        "dir/sub",
        7,
        ChunkId::from_bytes(&7u64.to_be_bytes()),
        ttl,
    );
    let base_dir = || {
        fence_item(
            &scope_key,
            "dir",
            4,
            ChunkId::from_bytes(&4u64.to_be_bytes()),
            ttl,
        )
    };
    let ancestors = store::ancestor_paths("dir/sub").unwrap();

    let mut cases: Vec<(&str, Item, Option<&str>)> = Vec::new();

    // Missing and malformed path_token.
    let mut item = base_dir();
    item.remove("path_token");
    cases.push(("missing path_token", item, None));

    let mut item = base_dir();
    item.insert("path_token".to_owned(), AttributeValue::N("42".to_owned()));
    cases.push(("wrong path_token type (N)", item, Some("42")));

    let mut item = base_dir();
    item.insert(
        "path_token".to_owned(),
        AttributeValue::B(b"f/dir".to_vec()),
    );
    cases.push(("wrong path_token type (B)", item, None));

    for (label, bad_sk) in [
        ("path_token without prefix", "dir"),
        ("path_token lock prefix", "l/dir\0secret-tok"),
        ("empty path_token", ""),
        ("truncated fence prefix", "f"),
        ("unexpected path_token not requested", "f/other-secret"),
    ] {
        let mut item = base_dir();
        item.insert(
            "path_token".to_owned(),
            AttributeValue::S(bad_sk.to_owned()),
        );
        let secret = bad_sk.contains("secret").then_some(bad_sk);
        cases.push((label, item, secret));
    }

    // Missing, wrong type, invalid text, and overflowing epoch.
    let mut item = base_dir();
    item.remove("epoch");
    cases.push(("missing epoch", item, None));

    for (label, bad_val) in [
        ("epoch wrong type (S)", AttributeValue::S("4".to_owned())),
        ("epoch wrong type (B)", AttributeValue::B(vec![4])),
        ("epoch wrong type (Bool)", AttributeValue::Bool(true)),
        ("epoch wrong type (Null)", AttributeValue::Null),
    ] {
        let mut item = base_dir();
        item.insert("epoch".to_owned(), bad_val);
        cases.push((label, item, None));
    }

    for (label, bad_num) in [
        ("epoch empty text", ""),
        ("epoch negative", "-1"),
        ("epoch leading plus", "+1"),
        ("epoch decimal", "1.5"),
        ("epoch scientific", "1e2"),
        ("epoch non-numeric text", "not-a-number-secret"),
        ("epoch whitespace", " 1 "),
        ("epoch u64 overflow", "18446744073709551616"),
    ] {
        let mut item = base_dir();
        item.insert("epoch".to_owned(), AttributeValue::N(bad_num.to_owned()));
        let secret =
            (bad_num.contains("secret") || bad_num == "18446744073709551616").then_some(bad_num);
        cases.push((label, item, secret));
    }

    // Missing, wrong type, and wrong length rev.
    let mut item = base_dir();
    item.remove("rev");
    cases.push(("missing rev", item, None));

    for (label, bad_rev) in [
        (
            "rev wrong type (S)",
            AttributeValue::S("secret-rev".to_owned()),
        ),
        ("rev wrong type (N)", AttributeValue::N("1".to_owned())),
        ("rev wrong type (Null)", AttributeValue::Null),
        ("rev empty bytes", AttributeValue::B(Vec::new())),
        (
            "rev too short (31 bytes)",
            AttributeValue::B(vec![0xab; 31]),
        ),
        ("rev too long (33 bytes)", AttributeValue::B(vec![0xab; 33])),
    ] {
        let mut item = base_dir();
        item.insert("rev".to_owned(), bad_rev);
        let secret = (label == "rev wrong type (S)").then_some("secret-rev");
        cases.push((label, item, secret));
    }

    // Mismatched scope_key.
    let mut item = base_dir();
    item.insert(
        "scope_key".to_owned(),
        AttributeValue::S("other-scope-secret".to_owned()),
    );
    cases.push(("mismatched scope_key", item, Some("other-scope-secret")));

    for (label, corrupt_item, secret) in cases {
        let items = vec![valid_root.clone(), corrupt_item, valid_sub.clone()];
        r.set_batch_get_hook(Some(move |_req: &BatchGetReq, _resp: BatchGetResp| {
            Ok(BatchGetResp {
                tables: vec![BatchGetTableItems {
                    table_id: tid,
                    items: items.clone(),
                    unprocessed_keys: Vec::new(),
                }],
            })
        }));

        let err = store::load_fences(&tables, tid, &scope_key, &ancestors)
            .expect_err(&format!("case '{label}' must fail with Corruption"));
        assert!(
            matches!(err, Error::Corruption(_)),
            "case '{label}' expected Error::Corruption, got: {err:?}"
        );
        if let Some(secret) = secret {
            assert!(
                !err.to_string().contains(secret),
                "case '{label}' must not leak raw payload in error: {err}"
            );
        }

        // Also verify lock() fails closed with zero transactional writes.
        r.transact_write_calls.store(0, Ordering::Release);
        let rejected = l
            .lock(
                &DavPath::new("/dir/sub").unwrap(),
                Some("owner"),
                None,
                Some(Duration::from_secs(60)),
                false,
                false,
            )
            .await
            .expect_err(&format!("case '{label}' must abort lock()"));
        assert!(rejected.token.is_empty(), "case '{label}' must fail closed");
        assert_eq!(
            r.transact_write_calls.load(Ordering::Acquire),
            0,
            "case '{label}' must not attempt transact_write"
        );
    }

    // Duplicate path_token in the same batch must also fail with Corruption.
    let dup_items = vec![valid_root.clone(), base_dir(), base_dir()];
    r.set_batch_get_hook(Some(move |_req: &BatchGetReq, _resp: BatchGetResp| {
        Ok(BatchGetResp {
            tables: vec![BatchGetTableItems {
                table_id: tid,
                items: dup_items.clone(),
                unprocessed_keys: Vec::new(),
            }],
        })
    }));
    assert!(matches!(
        store::load_fences(&tables, tid, &scope_key, &ancestors),
        Err(Error::Corruption(_))
    ));

    // Wrong table count and mismatched table_id must fail with Corruption.
    r.set_batch_get_hook(Some(move |_req: &BatchGetReq, _resp: BatchGetResp| {
        Ok(BatchGetResp { tables: Vec::new() })
    }));
    assert!(matches!(
        store::load_fences(&tables, tid, &scope_key, &ancestors),
        Err(Error::Corruption(_))
    ));

    r.set_batch_get_hook(Some(move |_req: &BatchGetReq, _resp: BatchGetResp| {
        Ok(BatchGetResp {
            tables: vec![BatchGetTableItems {
                table_id: TableId(tid.0.wrapping_add(1)),
                items: vec![valid_root.clone()],
                unprocessed_keys: Vec::new(),
            }],
        })
    }));
    assert!(matches!(
        store::load_fences(&tables, tid, &scope_key, &ancestors),
        Err(Error::Corruption(_))
    ));

    r.set_batch_get_hook(None::<fn(&BatchGetReq, BatchGetResp) -> Result<BatchGetResp>>);
    g.quiesce(Duration::from_secs(3)).await.unwrap();
}

#[tokio::test]
async fn fence_reads_preserve_empty_input_absent_fences_and_valid_zero_epoch() {
    let r = Arc::new(Records::default());
    let g = gw(&r);
    let l = bound(&g, "owner", "fence-valid-boundaries");
    let tables = r.client();
    let tid = store::table_id(&tables).unwrap();

    // 1. Empty input returns an empty map without issuing a batch_get.
    r.batch_get_calls.store(0, Ordering::Release);
    let empty = store::load_fences(&tables, tid, l.scope_key(), &[]).unwrap();
    assert!(empty.is_empty());
    assert_eq!(r.batch_get_calls.load(Ordering::Acquire), 0);

    // 2. Complete read where no fences exist returns an empty map (genuinely absent).
    let absent_paths = store::ancestor_paths("fresh/path").unwrap();
    let absent = store::load_fences(&tables, tid, l.scope_key(), &absent_paths).unwrap();
    assert!(absent.is_empty());
    assert_eq!(r.batch_get_calls.load(Ordering::Acquire), 1);

    // 3. Valid zero epoch (e.g., produced when u64::MAX wraps to 0) is accepted and preserved.
    let ttl = now() + 600;
    let rev_max = ChunkId::from_bytes(&u64::MAX.to_be_bytes());
    put_raw_item(
        &r,
        tid,
        fence_item(l.scope_key(), "wrap", u64::MAX, rev_max, ttl),
    );
    let wrap_ancestors = store::ancestor_paths("wrap").unwrap();
    let before_wrap = store::load_fences(&tables, tid, l.scope_key(), &wrap_ancestors).unwrap();
    assert_eq!(
        before_wrap,
        BTreeMap::from([("wrap".to_owned(), (u64::MAX, rev_max))])
    );

    // Acquiring a lock on "/wrap" wraps epoch u64::MAX -> 0 using rev_max.
    r.take_recorded_transact_writes();
    let wrap_lock = acq(&l, "/wrap", "owner", Some(60), false).await;
    let writes = r.take_recorded_transact_writes();
    assert_eq!(writes.len(), 1);
    assert!(writes[0].items.iter().any(|action| matches!(
        action.as_ref(),
        TransactWriteAction::Put { item, condition, .. }
            if item.get("path_token") == Some(&AttributeValue::S(store::fence_sk("wrap")))
                && item.get("epoch") == Some(&AttributeValue::N("0".to_owned()))
                && condition.as_ref() == Some(&store::rev_condition(rev_max))
    )));
    l.unlock(&DavPath::new("/wrap").unwrap(), &wrap_lock.token)
        .await
        .unwrap();

    // Reading the wrapped zero-epoch fence succeeds and returns (0, rev_zero).
    let rev_zero = ChunkId::from_bytes(&0u64.to_be_bytes());
    let after_wrap = store::load_fences(&tables, tid, l.scope_key(), &wrap_ancestors).unwrap();
    assert_eq!(
        after_wrap,
        BTreeMap::from([("wrap".to_owned(), (0, rev_zero))])
    );

    // Subsequent lock on "/wrap" advances 0 -> 1 conditioned on rev_zero (not missing_condition).
    r.take_recorded_transact_writes();
    let _re_locked = acq(&l, "/wrap", "owner", Some(60), false).await;
    let writes = r.take_recorded_transact_writes();
    assert_eq!(writes.len(), 1);
    assert!(writes[0].items.iter().any(|action| matches!(
        action.as_ref(),
        TransactWriteAction::Put { item, condition, .. }
            if item.get("path_token") == Some(&AttributeValue::S(store::fence_sk("wrap")))
                && item.get("epoch") == Some(&AttributeValue::N("1".to_owned()))
                && condition.as_ref() == Some(&store::rev_condition(rev_zero))
    )));

    // And an explicit zero-epoch ancestor fence is checked by revision (not missing) when locking a child.
    let zero_child_rev = ChunkId::from_bytes(&0u64.to_be_bytes());
    put_raw_item(
        &r,
        tid,
        fence_item(l.scope_key(), "zero-anc", 0, zero_child_rev, ttl),
    );
    r.take_recorded_transact_writes();
    let _child_lock = acq(&l, "/zero-anc/doc", "owner", Some(60), false).await;
    let writes = r.take_recorded_transact_writes();
    assert_eq!(writes.len(), 1);
    let zero_anc_key = store::path_key(l.scope_key(), &store::fence_sk("zero-anc"));
    assert!(writes[0].items.iter().any(|action| matches!(
        action.as_ref(),
        TransactWriteAction::ConditionCheck { key, condition, .. }
            if *key == zero_anc_key && *condition == store::rev_condition(zero_child_rev)
    )));
    // Root "" was genuinely absent -> checked with missing_condition().
    let root_key = store::path_key(l.scope_key(), &store::fence_sk(""));
    assert!(writes[0].items.iter().any(|action| matches!(
        action.as_ref(),
        TransactWriteAction::ConditionCheck { key, condition, .. }
            if *key == root_key && *condition == store::missing_condition()
    )));

    g.quiesce(Duration::from_secs(3)).await.unwrap();
}
