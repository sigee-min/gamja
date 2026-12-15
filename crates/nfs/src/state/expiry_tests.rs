use super::*;
use crate::filesystem::FileSystem;
use contracts::files::{DirPage, FileAttributes, FileKind, FileSetAttributes};

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

macro_rules! stubs {
    ($(fn $n:ident($($a:ty),*) -> $r:ty;)*) => {
        $(fn $n(&self, $(_: $a),*) -> $r { Err(NfsError(STALE)) })*
    };
}
#[derive(Default)]
struct Backend {
    close_attempts: AtomicUsize,
    fail_close: AtomicBool,
    writes: AtomicUsize,
}
impl FileSystem for Backend {
    fn export_id(&self) -> [u8; 16] {
        [7; 16]
    }
    fn root(&self) -> u64 {
        1
    }
    fn getattr(&self, inode: u64) -> Result<FileAttributes> {
        (inode == 1)
            .then_some(FileAttributes {
                inode,
                generation: 1,
                kind: FileKind::File,
                size: 65536,
                mode: 0o666,
                uid: 501,
                gid: 501,
                nlink: 1,
                change: 1,
                atime: Default::default(),
                mtime: Default::default(),
                ctime: Default::default(),
                exclusive_verifier: None,
            })
            .ok_or(NfsError(STALE))
    }
    fn write(&self, _: u64, _: u64, b: &[u8]) -> Result<usize> {
        self.writes.fetch_add(1, Ordering::Relaxed);
        Ok(b.len())
    }
    fn open(&self, _: u64) -> Result<()> {
        Ok(())
    }
    fn close(&self, _: u64) -> Result<()> {
        self.close_attempts.fetch_add(1, Ordering::Relaxed);
        if self.fail_close.load(Ordering::Acquire) {
            Err(NfsError(IO))
        } else {
            Ok(())
        }
    }
    stubs! {
        fn lookup(u64, &str) -> Result<u64>;
        fn parent(u64) -> Result<u64>;
        fn readdir(u64, u64, usize) -> Result<DirPage>;
        fn create(u64, &str, FileKind, &FileSetAttributes, Option<[u8; 8]>) -> Result<u64>;
        fn remove(u64, &str) -> Result<()>;
        fn rename(u64, &str, u64, &str) -> Result<()>;
        fn read(u64, u64, &mut [u8]) -> Result<usize>;
        fn setattr(u64, &FileSetAttributes) -> Result<()>;
        fn commit(u64, u64, u32) -> Result<()>;
        fn readlink(u64) -> Result<String>;
        fn link(u64, u64, &str) -> Result<()>;
    }
}

use crate::server::pair::tests::support::MemoryTableStore;
use std::sync::Arc;

fn state(store: Arc<MemoryTableStore>) -> State {
    State::load_tables(store.client(), [7; 16], 16, 32, Duration::from_secs(60)).unwrap()
}
fn add_client(s: &mut State, fs: &Backend, name: &[u8], verf: u8) -> u64 {
    let (id, c) = s.set_client(name, [verf; 8], 501).unwrap();
    s.confirm(id, c, 501, fs).unwrap();
    id
}
fn key(client: u64, kind: u8) -> OwnerKey {
    OwnerKey {
        kind,
        client,
        uid: 501,
        name: vec![kind + 1],
    }
}
fn mk_open(inode: u64, owner: OwnerKey, sequence: u32) -> Open {
    Open {
        inode,
        generation: 1,
        owner,
        access: 3,
        deny: 0,
        sequence,
        confirmed: true,
    }
}

#[test]
fn expiry_scan_amortization_grace_deadline_and_handoff_hint_invalidation() {
    use crate::{rpc::Principal, server::Config};

    let mut scans = Vec::new();
    for scheduled in [false, true] {
        let store = Arc::new(MemoryTableStore::default());
        let (fs, mut s) = (Backend::default(), state(store.clone()));
        let owner = key(add_client(&mut s, &fs, b"client", 1), 0);
        s.owners.insert(owner.clone(), Owner::default());
        s.opens.insert(10, mk_open(1, owner, 1));
        let principal = Principal {
            uid: 501,
            gid: 501,
            groups: vec![],
        };
        let mut cfg = Config::with_tables(store.client());
        cfg.lease = s.lease;
        let mut h = Encoder::default();
        h.u64(1);
        h.u64(1);
        let mut signed = fs.export_id().to_vec();
        signed.extend_from_slice(&h.bytes);
        h.fixed(&blake3::keyed_hash(&s.secret, &signed).as_bytes()[..16]);
        let mut req = Encoder::default();
        req.opaque(b"expiry-test");
        for w in [0, 3, 22] {
            req.u32(w);
        }
        req.opaque(&h.bytes);
        req.u32(38);
        s.stateid(10, 1).encode(&mut req);
        req.u64(0);
        req.u32(2);
        req.opaque(&[7; 4096]);
        req.u32(9);
        req.bitmap(0);
        for _ in 0..64 {
            if !scheduled {
                s.expire(&fs).unwrap();
            }
            let rep = crate::server::test_compound(&req.bytes, &principal, &mut s, &fs, &cfg);
            assert_eq!(u32::from_be_bytes(rep[..4].try_into().unwrap()), OK);
        }
        assert_eq!(fs.writes.load(Ordering::Relaxed), 64);
        scans.push(s.expiry_scans);
    }
    assert_eq!(scans, [64, 1]);

    // Hot renewals skip scans; freeze/cancel/restore invalidate advisory hint; grace & failed close retry.
    let store = Arc::new(MemoryTableStore::default());
    let (fs, mut s) = (Backend::default(), state(store.clone()));
    let id = add_client(&mut s, &fs, b"client", 1);
    s.expire_if_due(&fs).unwrap();
    let (h0, t0) = (s.next_expiry.unwrap(), s.clients[&id].touched);
    for _ in 0..64 {
        s.renew(id, 501).unwrap();
        s.expire_if_due(&fs).unwrap();
    }
    assert!(s.expiry_scans == 1 && s.next_expiry == Some(h0) && s.clients[&id].touched >= t0);
    assert!(!s.expiry_due(h0 - Duration::from_nanos(1)) && s.expiry_due(h0));
    let renewed = s.clients[&id].touched;
    s.next_expiry = Some(Instant::now());
    s.expire_if_due(&fs).unwrap();
    assert_eq!(
        (s.clients[&id].touched, s.next_expiry),
        (renewed, renewed.checked_add(s.lease))
    );

    let mut cfg = Config::with_tables(store.client());
    (cfg.lease, cfg.max_clients, cfg.max_states) = (s.lease, s.max_clients, s.max_states);
    let rlog = || crate::replay_log::ReplayLog::new(cfg.max_replay_bytes);
    let t1 = s.freeze_snapshot(&rlog(), &cfg).unwrap();
    assert!(s.next_expiry.is_none() && s.ensure_serving() == Err(NfsError(DELAY)));
    s.cancel_handoff().unwrap();
    assert!(s.next_expiry.is_none() && s.clients[&id].touched == renewed);
    let t2 = s.freeze_snapshot(&rlog(), &cfg).unwrap();
    assert_ne!(t1, t2);
    drop(s);

    let (mut rest, _) = State::restore(
        persistence::Persistence::native(store.client(), [7; 16]),
        &fs,
        &cfg,
        &t2,
    )
    .unwrap();
    assert!(rest.next_expiry.is_none());
    rest.expire_if_due(&fs).unwrap();
    assert!(rest.expiry_scans == 1 && rest.clients.contains_key(&id));
    rest.lease = Duration::MAX;
    rest.expire(&fs).unwrap();
    assert!(rest.next_expiry.is_none());
    rest.lease = Duration::from_secs(60);

    rest.recovery.insert([9; 32]);
    rest.recovery_incarnations.insert([9; 32], 9);
    rest.grace_until = Instant::now() + Duration::from_secs(10);
    rest.expire_if_due(&fs).unwrap();
    assert!(
        rest.next_expiry == Some(rest.grace_until)
            && !rest.expiry_due(rest.grace_until - Duration::from_nanos(1))
            && rest.expiry_due(rest.grace_until)
    );
    rest.grace_until = Instant::now() - Duration::from_secs(1);
    rest.next_expiry = Some(rest.grace_until);
    rest.expire_if_due(&fs).unwrap();
    assert!(rest.recovery.is_empty());

    rest.opens.insert(10, mk_open(99, key(id, 0), 1));
    rest.clients.get_mut(&id).unwrap().touched =
        Instant::now() - rest.lease - Duration::from_secs(1);
    rest.next_expiry = rest.clients[&id].touched.checked_add(rest.lease);
    fs.fail_close.store(true, Ordering::Release);
    assert!(rest.expire_if_due(&fs) == Err(NfsError(IO)) && rest.next_expiry.is_none());
    fs.fail_close.store(false, Ordering::Release);
    let before = rest.expiry_scans;
    rest.expire_if_due(&fs).unwrap();
    assert!(
        rest.expiry_scans == before + 1
            && !rest.clients.contains_key(&id)
            && fs.close_attempts.load(Ordering::Relaxed) == 1
    );
}

#[test]
fn write_pins_sequenced_close_and_refcounted_pins_beyond_four_clients() {
    // 1. Sequenced close invalidates expiry gate, reaps inactive lock owner, preserves close replay.
    let (fs, mut s) = (
        Backend::default(),
        state(Arc::new(MemoryTableStore::default())),
    );
    let id = add_client(&mut s, &fs, b"client", 1);
    let (oo, lo) = (key(id, 0), key(id, 1));
    let old = Instant::now() - s.lease - Duration::from_secs(1);
    for o in [&oo, &lo] {
        s.owners.insert(
            o.clone(),
            Owner {
                touched: old,
                ..Owner::default()
            },
        );
    }
    s.opens.insert(10, mk_open(99, oo.clone(), 1));
    s.locks.insert(
        20,
        Lock {
            inode: 99,
            owner: lo.clone(),
            open_token: 10,
            sequence: 1,
            ranges: vec![],
        },
    );
    s.expire_if_due(&fs).unwrap();
    assert!(s.next_expiry.unwrap() > Instant::now());
    for _ in 0..32 {
        s.client(id).unwrap();
        s.expire_if_due(&fs).unwrap();
    }
    assert_eq!(s.expiry_scans, 1);
    let dig = [3; 32];
    s.sequence(&oo, 1, dig).unwrap();
    assert!(s.next_expiry.is_none());
    fs.close(99).unwrap();
    s.opens.remove(&10);
    s.locks.retain(|_, l| l.open_token != 10);
    s.cache(
        &oo,
        Cached {
            sequence: 1,
            digest: dig,
            status: OK,
            payload: b"close reply".to_vec(),
            current: None,
            token: Some(10),
        },
    );
    s.expire_if_due(&fs).unwrap();
    assert!(
        s.expiry_scans == 2 && !s.owners.contains_key(&lo) && s.owner_for_token(10).unwrap() == oo
    );
    assert_eq!(
        s.sequence(&oo, 1, dig).unwrap().unwrap().payload,
        b"close reply"
    );

    // 2. Write pins protect active writers, block freeze with DELAY, scale >4 clients, and restore deadlines.
    let store = Arc::new(MemoryTableStore::default());
    let (fs, mut s) = (Backend::default(), state(store.clone()));
    let (mut cids, mut sids) = (Vec::new(), Vec::new());
    for i in 0..8u8 {
        let cid = add_client(&mut s, &fs, format!("writer-{i}").as_bytes(), i + 1);
        let tok = s.token().unwrap();
        fs.open(1).unwrap();
        s.opens.insert(tok, mk_open(1, key(cid, i), 0));
        cids.push(cid);
        sids.push(s.stateid(tok, 0));
    }
    let other = add_client(&mut s, &fs, b"idle", 99);
    let otok = s.token().unwrap();
    fs.open(1).unwrap();
    s.opens.insert(otok, mk_open(1, key(other, 9), 0));
    s.expire_if_due(&fs).unwrap();

    let singles: Vec<_> = sids
        .iter()
        .map(|&sid| s.pin_write_clients(std::iter::once(sid)).unwrap())
        .collect();
    let batch = s
        .pin_write_clients(sids.iter().chain(&sids).copied())
        .unwrap();
    let zero = StateId {
        sequence: 0,
        other: [0; 12],
    };
    assert!(
        s.io_pin_count() == 16
            && s.pin_write_clients([sids[0], zero].into_iter()).is_none()
            && s.io_pin_count() == 16
    );

    let expired = Instant::now() - s.lease - Duration::from_secs(1);
    for &c in cids.iter().chain(&[other]) {
        s.clients.get_mut(&c).unwrap().touched = expired;
    }
    s.expire(&fs).unwrap();
    assert!(
        s.clients.len() == 8
            && !s.clients.contains_key(&other)
            && fs.close_attempts.load(Ordering::Relaxed) == 1
    );

    let cfg = crate::server::Config::with_tables(store.client());
    assert_eq!(
        s.freeze_snapshot(
            &crate::replay_log::ReplayLog::new(cfg.max_replay_bytes),
            &cfg
        )
        .unwrap_err(),
        NfsError(DELAY)
    );
    for p in singles {
        s.unpin_write_clients(p, false);
    }
    assert_eq!(s.io_pin_count(), 8);
    s.expire(&fs).unwrap();
    assert_eq!(s.clients.len(), 8);

    s.unpin_write_clients(batch, false);
    assert!(s.io_pin_count() == 0 && s.expiry_due(Instant::now()));
    s.expire_if_due(&fs).unwrap();
    assert!(
        s.clients.is_empty()
            && fs.close_attempts.load(Ordering::Relaxed) == 9
            && s.pin_write_clients(std::iter::once(zero)).is_none()
    );
}

#[test]
fn reap_expired_in_memory_does_not_hold_state_lock_across_persistence() {
    let store = Arc::new(MemoryTableStore::default());
    let fs = Backend::default();
    let state = Arc::new(parking_lot::Mutex::new(
        State::load_tables(store.client(), [0x5a; 16], 16, 64, Duration::from_secs(10)).unwrap(),
    ));

    let (expired_id, live_id) = {
        let mut s = state.lock();
        let (c1, k1) = s.set_client(b"expired-client", [1; 8], 0).unwrap();
        s.confirm(c1, k1, 0, &fs).unwrap();
        let (c2, k2) = s.set_client(b"live-client", [2; 8], 0).unwrap();
        s.confirm(c2, k2, 0, &fs).unwrap();
        let past = Instant::now() - s.lease - Duration::from_secs(1);
        s.clients.get_mut(&c1).unwrap().touched = past;
        s.index_client_deadline(c1, past);
        s.next_expiry = None;
        (c1, c2)
    };

    // Phase 1: reap in memory under short lock — returns PendingExpiryPersist without persisting.
    let pending = {
        let mut s = state.lock();
        let p = s.reap_expired_in_memory(&fs).unwrap();
        assert!(!s.clients.contains_key(&expired_id));
        assert!(s.clients.contains_key(&live_id));
        p
    };
    let pending = pending.expect("expired confirmed client must produce deferred persistence");
    assert_eq!(pending.removed_count(), 1);

    // Phase 2: while persistence runs off-lock, concurrent RPCs can acquire State and renew.
    let state_for_rpc = Arc::clone(&state);
    let rpc_thread = std::thread::spawn(move || {
        for _ in 0..10 {
            let mut s = state_for_rpc.lock();
            s.renew(live_id, 0).unwrap();
        }
    });
    pending.persist().unwrap();
    rpc_thread.join().unwrap();

    // Reloading state from table confirms expired client was durably removed while live client remains.
    let reloaded =
        State::load_tables(store.client(), [0x5a; 16], 16, 64, Duration::from_secs(10)).unwrap();
    assert_eq!(reloaded.recovery.len(), 1);
}

#[test]
fn deferred_expiry_does_not_delete_reconfirmed_client_incarnation() {
    let store = Arc::new(MemoryTableStore::default());
    let fs = Backend::default();
    let export = [0x6b; 16];
    let mut state =
        State::load_tables(store.client(), export, 16, 64, Duration::from_secs(10)).unwrap();

    // 1. Register and confirm incarnation 1.
    let (c1, k1) = state.set_client(b"reconnecting-client", [7; 8], 0).unwrap();
    state.confirm(c1, k1, 0, &fs).unwrap();
    let identity = state.clients.get(&c1).unwrap().identity;
    assert!(state.persistence.has_client_lease(identity).unwrap());

    // 2. Expire incarnation 1 in memory; hold PendingExpiryPersist to simulate a paused worker.
    let past = Instant::now() - state.lease - Duration::from_secs(1);
    state.clients.get_mut(&c1).unwrap().touched = past;
    state.index_client_deadline(c1, past);
    state.next_expiry = None;
    let paused_worker_batch = state
        .reap_expired_in_memory(&fs)
        .unwrap()
        .expect("expired client must produce deferred persistence");
    assert_eq!(paused_worker_batch.removed_count(), 1);

    // 3. Before the worker runs, the same client re-registers with the same reusable identity
    //    and confirms under a new incarnation (c2).
    let (c2, k2) = state.set_client(b"reconnecting-client", [7; 8], 0).unwrap();
    assert_ne!(c1, c2);
    assert_eq!(state.clients.get(&c2).unwrap().identity, identity);
    state.confirm(c2, k2, 0, &fs).unwrap();
    assert!(state.persistence.has_client_lease(identity).unwrap());

    // 4. Paused worker finally runs stale expiry for c1: must NOT delete c2's record or lease.
    paused_worker_batch.persist().unwrap();
    assert!(
        state.persistence.has_client_lease(identity).unwrap(),
        "stale expiry must not delete newly confirmed client's lease"
    );
    let reloaded_after_stale =
        State::load_tables(store.client(), export, 16, 64, Duration::from_secs(10)).unwrap();
    assert!(
        reloaded_after_stale.recovery.contains(&identity),
        "stale expiry must not delete newly confirmed client's recovery record"
    );

    // 5. Expiring incarnation c2 itself removes both recovery record and lease cleanly.
    let past2 = Instant::now() - state.lease - Duration::from_secs(1);
    state.clients.get_mut(&c2).unwrap().touched = past2;
    state.index_client_deadline(c2, past2);
    state.next_expiry = None;
    let current_expiry = state
        .reap_expired_in_memory(&fs)
        .unwrap()
        .expect("expiring c2 must produce deferred persistence");
    current_expiry.persist().unwrap();
    assert!(!state.persistence.has_client_lease(identity).unwrap());
    let reloaded_after_current =
        State::load_tables(store.client(), export, 16, 64, Duration::from_secs(10)).unwrap();
    assert!(reloaded_after_current.recovery.is_empty());
}

#[test]
fn restart_fences_reconfirmation_and_rejects_missing_or_malformed_incarnation() {
    use contracts::table::{
        AttributeValue, GetItemReq, KeyScalar, PutItemReq, ReturnValues, TableKey,
        platform_specs::nfs_leases_spec,
    };

    let store = Arc::new(MemoryTableStore::default());
    let fs = Backend::default();
    let export = [0x6c; 16];
    let export_hex = model::hex::encode(&export);
    let mut initial =
        State::load_tables(store.client(), export, 16, 64, Duration::from_secs(10)).unwrap();

    // Confirm two clients so valid framed recovery and lease rows exist.
    let (c_exp, k_exp) = initial.set_client(b"restart-expire", [1; 8], 0).unwrap();
    initial.confirm(c_exp, k_exp, 0, &fs).unwrap();
    let id_expire = initial.clients.get(&c_exp).unwrap().identity;

    let (c_rec, k_rec) = initial.set_client(b"restart-reconfirm", [2; 8], 0).unwrap();
    initial.confirm(c_rec, k_rec, 0, &fs).unwrap();
    let id_reconfirm = initial.clients.get(&c_rec).unwrap().identity;

    let client = store.client();
    let tid = client.ensure_table(&nfs_leases_spec()).unwrap();
    let mutate_row = |pk: &str, sk: &str, f: &dyn Fn(&mut BTreeMap<String, AttributeValue>)| {
        let mut item = client
            .tables()
            .get_item(&GetItemReq {
                table_id: tid,
                key: TableKey {
                    pk: KeyScalar::String(pk.to_owned()),
                    sk: Some(KeyScalar::String(sk.to_owned())),
                },
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            })
            .unwrap()
            .item
            .expect("row must exist");
        f(&mut item);
        client
            .tables()
            .put_item(&PutItemReq {
                table_id: tid,
                item,
                condition: None,
                return_values: ReturnValues::None,
            })
            .unwrap();
    };
    let mut restarted =
        State::load_tables(store.client(), export, 16, 64, Duration::from_secs(10)).unwrap();
    assert!(restarted.recovery.contains(&id_expire));
    assert!(restarted.recovery.contains(&id_reconfirm));
    assert_eq!(
        restarted.recovery_incarnations.get(&id_expire),
        Some(&c_exp)
    );
    assert_eq!(
        restarted.recovery_incarnations.get(&id_reconfirm),
        Some(&c_rec)
    );

    // Hold the expired recovery records to simulate a paused worker.
    restarted.grace_until = Instant::now() - Duration::from_secs(1);
    restarted.next_expiry = None;
    let paused_expiry = restarted
        .reap_expired_in_memory(&fs)
        .unwrap()
        .expect("expired recovery clients must produce deferred persistence");
    assert_eq!(paused_expiry.removed_count(), 2);

    // Reconfirm one identity before the paused worker persists expiry.
    let (c_new, k_new) = restarted
        .set_client(b"restart-reconfirm", [2; 8], 0)
        .unwrap();
    restarted.confirm(c_new, k_new, 0, &fs).unwrap();

    paused_expiry.persist().unwrap();
    assert!(!restarted.persistence.has_client_lease(id_expire).unwrap());
    assert!(
        restarted
            .persistence
            .has_client_lease(id_reconfirm)
            .unwrap()
    );

    let reloaded =
        State::load_tables(store.client(), export, 16, 64, Duration::from_secs(10)).unwrap();
    assert!(!reloaded.recovery.contains(&id_expire));
    assert!(reloaded.recovery.contains(&id_reconfirm));

    // Neither a missing nor a short incarnation permits recovery.
    let sk = format!("client/{}", model::hex::encode(&id_reconfirm));
    mutate_row(&export_hex, &sk, &|item| {
        assert_eq!(
            item.remove("incarnation"),
            Some(AttributeValue::B(c_new.to_be_bytes().to_vec()))
        );
    });
    assert!(matches!(
        State::load_tables(store.client(), export, 16, 64, Duration::from_secs(10)),
        Err(NfsError(SERVERFAULT))
    ));
    assert!(
        restarted
            .persistence
            .has_client_lease(id_reconfirm)
            .unwrap()
    );
    mutate_row(&export_hex, &sk, &|item| {
        item.insert("incarnation".to_owned(), AttributeValue::B(vec![1, 2, 3]));
    });
    match State::load_tables(store.client(), export, 16, 64, Duration::from_secs(10)) {
        Err(err) => assert_eq!(err, NfsError(SERVERFAULT)),
        Ok(_) => panic!("malformed incarnation attribute must fail closed"),
    }
}
