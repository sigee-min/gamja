#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use crate::{Config, test_support::loopback_cfg};
use contracts::{
    table::{
        AttributeValue, DeleteItemReq, KeyScalar, MAX_QUERY_LIMIT, PlatformTableClient, PutItemReq,
        ReturnValues, ScanReq, TableId, TableKey, TablePort, TableScanPort, TransactWriteAction,
        platform_specs::auth_sessions_spec,
    },
    test_support::{HookedTable, MemTable},
};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

const EXPECTED_BASE_ROWS: usize = 1 + Kind::ALL.len() * COUNTER_STRIPES;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum InjectedTransactFault {
    #[default]
    None,
    OutcomeUnknownBeforeCommit,
    OutcomeUnknownAfterCommit,
    BackendErrorBeforeCommit,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct TestRecord {
    id: String,
    expires: u64,
}

fn rec(id: &str, expires: u64) -> TestRecord {
    TestRecord {
        id: id.to_owned(),
        expires,
    }
}

fn test_cfg_with_epoch(
    max_sessions: u64,
    max_credentials: u64,
    max_flows: u64,
    policy_epoch: u64,
) -> Config {
    let mut cfg = loopback_cfg();
    cfg.limits.max_sessions = max_sessions;
    cfg.limits.max_credentials = max_credentials;
    cfg.limits.max_flows = max_flows;
    cfg.limits.policy_epoch = policy_epoch;
    cfg
}

fn test_cfg(max_sessions: u64, max_credentials: u64, max_flows: u64) -> Config {
    test_cfg_with_epoch(
        max_sessions,
        max_credentials,
        max_flows,
        INITIAL_POLICY_GENERATION,
    )
}

#[derive(Default)]
struct RecordsTestTable {
    inner: Arc<MemTable>,
    counter_row_writes: Mutex<BTreeMap<String, usize>>,
    legacy_counter_touches: AtomicUsize,
    transact_calls: AtomicUsize,
    next_fault: Mutex<InjectedTransactFault>,
}

impl RecordsTestTable {
    fn into_client(self: &Arc<Self>) -> PlatformTableClient {
        let s = Arc::clone(self);
        HookedTable::new(self.inner.clone())
            .on_transact_write(move |port, req| {
                s.transact_calls.fetch_add(1, Ordering::AcqRel);
                let fault =
                    std::mem::replace(&mut *s.next_fault.lock(), InjectedTransactFault::None);
                match fault {
                    InjectedTransactFault::OutcomeUnknownBeforeCommit => {
                        return Err(Error::OutcomeUnknown("injected before commit".into()));
                    }
                    InjectedTransactFault::BackendErrorBeforeCommit => {
                        return Err(Error::backend_message("injected backend error"));
                    }
                    InjectedTransactFault::None
                    | InjectedTransactFault::OutcomeUnknownAfterCommit => {}
                }
                for action in &req.items {
                    match action.as_ref() {
                        TransactWriteAction::Put { item, .. } => {
                            if let Some(AttributeValue::S(pk)) = item.get("pk") {
                                s.record_touch(
                                    pk,
                                    match item.get("sk") {
                                        Some(AttributeValue::S(sk)) => Some(sk.as_str()),
                                        _ => None,
                                    },
                                );
                            }
                        }
                        TransactWriteAction::Update { key, .. }
                        | TransactWriteAction::Delete { key, .. } => {
                            if let KeyScalar::String(pk) = &key.pk {
                                s.record_touch(
                                    pk,
                                    match &key.sk {
                                        Some(KeyScalar::String(sk)) => Some(sk.as_str()),
                                        _ => None,
                                    },
                                );
                            }
                        }
                        TransactWriteAction::ConditionCheck { .. } => {}
                    }
                }
                let resp = port.transact_write(req)?;
                if fault == InjectedTransactFault::OutcomeUnknownAfterCommit {
                    return Err(Error::OutcomeUnknown("injected after commit".into()));
                }
                Ok(resp)
            })
            .platform_client(Arc::clone(&self.inner))
    }

    fn record_touch(&self, pk: &str, sk: Option<&str>) {
        if pk == "meta" && matches!(sk, Some("v1/counters" | "v1/static_counter")) {
            self.legacy_counter_touches.fetch_add(1, Ordering::AcqRel);
        }
        if pk.starts_with("cnt:") {
            *self
                .counter_row_writes
                .lock()
                .entry(pk.to_owned())
                .or_insert(0) += 1;
        }
    }

    fn set_next_fault(&self, fault: InjectedTransactFault) {
        *self.next_fault.lock() = fault;
    }

    fn session_table_id(&self) -> Result<TableId> {
        PlatformTableClient::from_unified(Arc::clone(&self.inner))
            .resolve_readonly(&auth_sessions_spec().name)?
            .ok_or(Error::NotFound)
    }

    fn row_count(&self) -> Result<usize> {
        let table_id = self.session_table_id()?;
        let mut count = 0;
        let mut cursor = None;
        loop {
            let resp = self.inner.scan(&ScanReq {
                table_id,
                index_name: None,
                exclusive_start_key: cursor,
                limit: MAX_QUERY_LIMIT,
                filter: None,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
                consistent_read: true,
                segment: 0,
                total_segments: 1,
            })?;
            count += resp.items.len();
            if resp.last_evaluated_key.is_none() {
                break;
            }
            cursor = resp.last_evaluated_key;
        }
        Ok(count)
    }
}

async fn total_stripe_count(auth: &Authority, kind: Kind) -> Result<u64> {
    sum_stripes(&auth.load_stripes(kind).await?)
}

async fn live_record_count(auth: &Authority, kind: Kind) -> Result<u64> {
    let prefix = format!("auth/v1/{}/", kind.stripe_tag());
    let mut cursor = None;
    let mut total = 0u64;
    loop {
        let page = auth.list(&prefix, cursor, 128).await?;
        total += page.keys.len() as u64;
        if page.next_cursor.is_none() {
            break;
        }
        cursor = page.next_cursor;
    }
    Ok(total)
}

fn find_key_for_stripe(kind: Kind, target_stripe: usize, active: usize, tag: &str) -> String {
    for n in 0..10_000usize {
        let candidate = format!("auth/v1/{}/{tag}_{n}", kind.stripe_tag());
        if stripe_for_key(kind, &candidate, active) == target_stripe {
            return candidate;
        }
    }
    panic!("failed to find key hashing to stripe {target_stripe}");
}

#[tokio::test]
async fn readonly_master_load_distinguishes_missing_from_corrupt() -> Result<()> {
    let table = Arc::new(RecordsTestTable::default());
    let store = AuthTable::new(
        table.into_client(),
        crate::table_store::AuthTableKind::Sessions,
    );
    let limits = AuthSessionLimits::default();

    assert!(matches!(
        load_readonly(store.clone(), limits).await,
        Err(LoadReadonlyError::NotInitialized)
    ));
    store.apply_with_counters(
        &[],
        &[AuthRecordMutation::put(
            MASTER,
            RecordCondition::Missing,
            vec![0; 40],
        )],
    )?;
    assert!(matches!(
        load_readonly(store, limits).await,
        Err(LoadReadonlyError::Other(Error::Corruption(_)))
    ));
    Ok(())
}

#[tokio::test]
async fn concurrent_mixed_lifecycle_eliminates_singleton_contention() -> Result<()> {
    let table = Arc::new(RecordsTestTable::default());
    let mut cfg = test_cfg(64, 64, 64);
    cfg.limits.max_static_keys = 64;
    let auth = Authority::new(table.into_client(), cfg).await?;
    let future = crate::now()? + 3600;

    let mut handles = Vec::new();
    for worker in 0..8usize {
        let auth = Arc::clone(&auth);
        let kind = Kind::ALL[worker % Kind::ALL.len()];
        let limit = kind.limit(&auth.config.limits);
        handles.push(tokio::spawn(async move {
            for seq in 0..16usize {
                let id = format!("w{worker:02}_s{seq:02}");
                let key = format!("auth/v1/{}/{id}", kind.stripe_tag());
                auth.create_counted(kind, key.clone(), &rec(&id, future), limit)
                    .await?;
                let (_, raw) = auth.json::<TestRecord>(key.clone()).await?.unwrap();
                auth.delete_counted(kind, &key, &raw).await?;
            }
            Ok::<(), Error>(())
        }));
    }
    for handle in handles {
        handle.await.unwrap()?;
    }

    assert_eq!(table.legacy_counter_touches.load(Ordering::Acquire), 0);
    let row_writes = table.counter_row_writes.lock().clone();
    let total_counter_writes: usize = row_writes.values().sum();
    let max_single_row = row_writes.values().copied().max().unwrap_or(0);
    assert!(row_writes.len() >= 16);
    assert!(max_single_row * 4 < total_counter_writes);
    for kind in Kind::ALL {
        assert_eq!(total_stripe_count(&auth, kind).await?, 0);
        assert_eq!(live_record_count(&auth, kind).await?, 0);
    }
    assert_eq!(table.row_count()?, EXPECTED_BASE_ROWS);
    Ok(())
}

#[tokio::test]
async fn exact_capacity_concurrent_expiry_drain_and_restart() -> Result<()> {
    let table = Arc::new(RecordsTestTable::default());
    let limit = 17u64;
    let auth = Authority::new(table.into_client(), test_cfg(limit, 5, 1)).await?;
    let future = crate::now()? + 3600;
    let past = crate::now()?.saturating_sub(60);

    // Zero limit fails closed immediately.
    assert!(matches!(
        auth.create_counted(
            Kind::Session,
            "auth/v1/session/zero".into(),
            &rec("zero", future),
            0
        )
        .await,
        Err(Error::ResourceExhausted(_))
    ));

    // 8 concurrent workers racing to create 40 sessions against non-multiple-of-16 limit 17.
    let mut handles = Vec::new();
    for worker in 0..8usize {
        let auth = Arc::clone(&auth);
        handles.push(tokio::spawn(async move {
            let mut created = Vec::new();
            let mut rejected = 0usize;
            for seq in 0..5usize {
                let id = format!("cap_w{worker:02}_s{seq:02}");
                let key = format!("auth/v1/session/{id}");
                match auth
                    .create_counted(Kind::Session, key.clone(), &rec(&id, future), limit)
                    .await
                {
                    Ok(()) => created.push(key),
                    Err(Error::ResourceExhausted(msg))
                        if msg.contains("authority record limit reached") =>
                    {
                        rejected += 1;
                    }
                    Err(other) => return Err(other),
                }
            }
            Ok::<(Vec<String>, usize), Error>((created, rejected))
        }));
    }
    let mut session_keys = Vec::new();
    let mut rejected_total = 0usize;
    for handle in handles {
        let (keys, rejected) = handle.await.unwrap()?;
        session_keys.extend(keys);
        rejected_total += rejected;
    }
    assert_eq!(session_keys.len() as u64, limit);
    assert_eq!(rejected_total, 40 - limit as usize);
    assert_eq!(total_stripe_count(&auth, Kind::Session).await?, limit);
    assert_eq!(live_record_count(&auth, Kind::Session).await?, limit);

    // Expired Flow (limit=1) is pruned deterministically at capacity.
    auth.create_counted(
        Kind::Flow,
        "auth/v1/flow/expired".into(),
        &rec("expired", past),
        1,
    )
    .await?;
    auth.create_counted(
        Kind::Flow,
        "auth/v1/flow/fresh".into(),
        &rec("fresh", future),
        1,
    )
    .await?;
    assert_eq!(total_stripe_count(&auth, Kind::Flow).await?, 1);
    assert_eq!(live_record_count(&auth, Kind::Flow).await?, 1);

    // Restart with LOWERED max_sessions (17 -> 10, epoch=2): enters durable draining state.
    drop(auth);
    let restarted = Authority::new(table.into_client(), test_cfg_with_epoch(10, 5, 1, 2)).await?;
    assert_eq!(total_stripe_count(&restarted, Kind::Session).await?, 17);
    assert!(
        restarted
            .load_stripes(Kind::Session)
            .await?
            .iter()
            .all(|s| s.draining && s.limit == 10)
    );
    assert!(matches!(
        restarted
            .create_counted(
                Kind::Session,
                "auth/v1/session/blocked_after_lower".into(),
                &rec("blocked", future),
                10
            )
            .await,
        Err(Error::ResourceExhausted(_))
    ));

    // Drain 7 sessions (17 -> 10): every create targeting the decremented stripe stays fail-closed.
    let active_10 = active_stripes(10);
    for (step, key) in session_keys.drain(..7).enumerate() {
        let target_stripe = stripe_for_key(Kind::Session, &key, active_10);
        let (_, raw) = restarted.json::<TestRecord>(key.clone()).await?.unwrap();
        restarted.delete_counted(Kind::Session, &key, &raw).await?;
        let same_stripe_key = find_key_for_stripe(
            Kind::Session,
            target_stripe,
            active_10,
            &format!("blk_{step}"),
        );
        assert!(matches!(
            restarted
                .create_counted(
                    Kind::Session,
                    same_stripe_key,
                    &rec("blocked_drain", future),
                    10
                )
                .await,
            Err(Error::ResourceExhausted(_))
        ));
    }

    // Delete the 8th session (10 -> 9): exits draining, admits 1 replacement (9 -> 10), then rejects.
    let eighth = session_keys.remove(0);
    let (_, raw) = restarted.json::<TestRecord>(eighth.clone()).await?.unwrap();
    restarted
        .delete_counted(Kind::Session, &eighth, &raw)
        .await?;
    let replacement = "auth/v1/session/replacement".to_owned();
    restarted
        .create_counted(
            Kind::Session,
            replacement.clone(),
            &rec("replacement", future),
            10,
        )
        .await?;
    session_keys.push(replacement);
    assert!(
        restarted
            .load_stripes(Kind::Session)
            .await?
            .iter()
            .all(|s| !s.draining && s.limit == 10)
    );
    assert!(matches!(
        restarted
            .create_counted(
                Kind::Session,
                "auth/v1/session/blocked_at_10".into(),
                &rec("blocked10", future),
                10
            )
            .await,
        Err(Error::ResourceExhausted(_))
    ));

    // Restart and concurrently drain every session to zero residual.
    drop(restarted);
    let recovered = Authority::new(table.into_client(), test_cfg_with_epoch(10, 5, 1, 2)).await?;
    for key in session_keys {
        let (_, raw) = recovered.json::<TestRecord>(key.clone()).await?.unwrap();
        recovered.delete_counted(Kind::Session, &key, &raw).await?;
    }
    assert_eq!(total_stripe_count(&recovered, Kind::Session).await?, 0);
    assert_eq!(live_record_count(&recovered, Kind::Session).await?, 0);
    assert_eq!(table.row_count()?, EXPECTED_BASE_ROWS + 1);
    Ok(())
}

#[tokio::test]
async fn concurrent_reconciliation_overlapping_startups_and_readonly_fencing() -> Result<()> {
    let table = Arc::new(RecordsTestTable::default());
    let old_auth = Authority::new(table.into_client(), test_cfg(17, 4, 4)).await?;
    assert_eq!(old_auth.policy_generation(), 1);
    let future = crate::now()? + 3600;

    // Stateless open_readonly learns durable policy with zero writes and admits writes.
    let tx_before = table.transact_calls.load(Ordering::Acquire);
    let ro_v1 = Authority::open_readonly(table.into_client(), loopback_cfg()).await?;
    assert_eq!(table.transact_calls.load(Ordering::Acquire), tx_before);
    assert_eq!(ro_v1.policy_generation(), 1);
    assert_eq!(ro_v1.config.limits.max_sessions, 17);

    let mut keys = Vec::new();
    for i in 0..17usize {
        let id = format!("cr_{i:02}");
        let key = format!("auth/v1/session/{id}");
        old_auth
            .create_counted(Kind::Session, key.clone(), &rec(&id, future), 17)
            .await?;
        keys.push(key);
    }

    // Overlap 4 startups lowering limit 17 -> 10 (epoch=2) with concurrent deletes (17 -> 12).
    let mut boot_handles = Vec::new();
    for _ in 0..4usize {
        let client = table.into_client();
        boot_handles.push(tokio::spawn(async move {
            Authority::new(client, test_cfg_with_epoch(10, 4, 4, 2)).await
        }));
    }
    let drain_keys: Vec<String> = keys.drain(..5).collect();
    let delete_auth = Arc::clone(&old_auth);
    let delete_handle = tokio::spawn(async move {
        for key in drain_keys {
            let (_, raw) = delete_auth.json::<TestRecord>(key.clone()).await?.unwrap();
            delete_auth
                .delete_counted(Kind::Session, &key, &raw)
                .await?;
        }
        Ok::<(), Error>(())
    });

    let mut booted_new = Vec::new();
    for handle in boot_handles {
        let booted = handle.await.unwrap()?;
        assert_eq!(booted.policy_generation(), 2);
        assert!(matches!(
            booted
                .create_counted(
                    Kind::Session,
                    "auth/v1/session/probe_over_limit".into(),
                    &rec("probe", future),
                    10
                )
                .await,
            Err(Error::ResourceExhausted(_))
        ));
        booted_new.push(booted);
    }
    delete_handle.await.unwrap()?;

    // Both stale writer (old_auth) and stale readonly gateway (ro_v1) are fenced fail-closed.
    for stale in [&old_auth, &ro_v1] {
        assert!(matches!(
            stale
                .create_counted(
                    Kind::Session,
                    "auth/v1/session/stale_during_drain".into(),
                    &rec("stale", future),
                    17
                )
                .await,
            Err(Error::Conflict(_))
        ));
    }

    let current_new = Arc::clone(&booted_new[0]);
    assert_eq!(total_stripe_count(&current_new, Kind::Session).await?, 12);
    for key in keys.drain(..3) {
        let (_, raw) = current_new.json::<TestRecord>(key.clone()).await?.unwrap();
        current_new
            .delete_counted(Kind::Session, &key, &raw)
            .await?;
    }
    // Stale writer cannot trigger drain-exit.
    assert!(matches!(
        old_auth
            .create_counted(
                Kind::Session,
                "auth/v1/session/stale_before_exit".into(),
                &rec("stale_before_exit", future),
                17
            )
            .await,
        Err(Error::Conflict(_))
    ));
    current_new
        .create_counted(
            Kind::Session,
            "auth/v1/session/drain_exit_replacement".into(),
            &rec("drain_exit_replacement", future),
            10,
        )
        .await?;

    // Raise limit back to 17 (epoch=3): stale gen=1 with same numeric limit 17 is still fenced.
    let raised = Authority::new(table.into_client(), test_cfg_with_epoch(17, 4, 4, 3)).await?;
    assert!(matches!(
        old_auth
            .create_counted(
                Kind::Session,
                "auth/v1/session/stale_gen1_same_limit".into(),
                &rec("stale_gen1", future),
                17
            )
            .await,
        Err(Error::Conflict(_))
    ));
    raised
        .create_counted(
            Kind::Session,
            "auth/v1/session/gen3_eleventh".into(),
            &rec("gen3_eleventh", future),
            17,
        )
        .await?;

    // Overlapping obsolete (epoch=2), conflicting (epoch=3), and authoritative (epoch=4) boots.
    let boot_specs = [
        (10, 4, 4, 2, false),
        (17, 6, 3, 3, false),
        (12, 7, 5, 4, true),
        (10, 2, 2, 2, false),
        (12, 7, 5, 4, true),
        (15, 4, 4, 3, false),
    ];
    let mut mixed_handles = Vec::new();
    for (s_lim, c_lim, f_lim, epoch, should_succeed) in boot_specs {
        let client = table.into_client();
        mixed_handles.push(tokio::spawn(async move {
            (
                should_succeed,
                Authority::new(client, test_cfg_with_epoch(s_lim, c_lim, f_lim, epoch)).await,
            )
        }));
    }
    let mut authoritative_boots = Vec::new();
    for handle in mixed_handles {
        let (should_succeed, res) = handle.await.unwrap();
        if should_succeed {
            let auth = res?;
            assert_eq!(auth.policy_generation(), 4);
            authoritative_boots.push(auth);
        } else {
            assert!(matches!(res, Err(Error::Conflict(_))));
        }
    }
    assert_eq!(authoritative_boots.len(), 2);

    // Fresh open_readonly adopts gen=4 with zero writes and admits Credential + DavCredential.
    let tx_before_ro = table.transact_calls.load(Ordering::Acquire);
    let ro_v4 = Authority::open_readonly(table.into_client(), loopback_cfg()).await?;
    assert_eq!(table.transact_calls.load(Ordering::Acquire), tx_before_ro);
    assert_eq!(ro_v4.policy_generation(), 4);
    assert_eq!(ro_v4.config.limits.max_credentials, 7);
    for (kind, key) in [
        (Kind::Credential, "auth/v1/credential/ro_gen4_cred"),
        (Kind::DavCredential, "auth/v1/davcredential/ro_gen4_dav"),
    ] {
        ro_v4
            .create_counted(kind, key.into(), &rec("ro_gen4", future), 7)
            .await?;
    }
    assert_eq!(total_stripe_count(&raised, Kind::Session).await?, 11);
    assert_eq!(total_stripe_count(&raised, Kind::Credential).await?, 1);
    assert_eq!(total_stripe_count(&raised, Kind::DavCredential).await?, 1);
    assert_eq!(table.row_count()?, EXPECTED_BASE_ROWS + 13);
    Ok(())
}

#[tokio::test]
async fn incompatible_existing_state_is_refused_at_initialization() -> Result<()> {
    let future = crate::now()? + 3600;

    // 1. Legacy MASTER + singleton counters without stripes.
    {
        let table = Arc::new(RecordsTestTable::default());
        let auth_table = AuthTable::new(
            table.into_client(),
            crate::table_store::AuthTableKind::Sessions,
        );
        let mut master = model::binary::Magic::AuthMasterKey.as_bytes().to_vec();
        master.extend_from_slice(&[7u8; 32]);
        auth_table.save(MASTER, &master)?;
        auth_table.save("auth/v1/counters", br#"{"sessions":1}"#)?;
        auth_table.save(
            "auth/v1/session/legacy_1",
            &encode(&rec("legacy_1", future))?,
        )?;
        assert!(matches!(
            Authority::new(table.into_client(), test_cfg(10, 4, 4)).await,
            Err(Error::Corruption(_))
        ));
    }

    // 2. Missing one stripe row.
    {
        let table = Arc::new(RecordsTestTable::default());
        let _auth = Authority::new(table.into_client(), test_cfg(10, 4, 4)).await?;
        let table_id = table.session_table_id()?;
        table.inner.delete_item(&DeleteItemReq {
            table_id,
            key: TableKey {
                pk: KeyScalar::String(stripe_pk(Kind::Session, 0)),
                sk: Some(KeyScalar::String("v1".to_owned())),
            },
            condition: None,
            return_values: ReturnValues::None,
        })?;
        assert!(matches!(
            Authority::new(table.into_client(), test_cfg(10, 4, 4)).await,
            Err(Error::Corruption(_))
        ));
    }

    // 3. Stripe missing `lim`/`draining` or `policy_gen`.
    for include_lim in [false, true] {
        let table = Arc::new(RecordsTestTable::default());
        let _auth = Authority::new(table.into_client(), test_cfg(10, 4, 4)).await?;
        let table_id = table.session_table_id()?;
        let mut item = BTreeMap::from([
            (
                "pk".to_owned(),
                AttributeValue::S(stripe_pk(Kind::Session, 0)),
            ),
            ("sk".to_owned(), AttributeValue::S("v1".to_owned())),
            ("cnt".to_owned(), AttributeValue::N("0".to_owned())),
        ]);
        if include_lim {
            item.insert("lim".to_owned(), AttributeValue::N("10".to_owned()));
            item.insert("draining".to_owned(), AttributeValue::N("0".to_owned()));
        }
        table.inner.put_item(&PutItemReq {
            table_id,
            item,
            condition: None,
            return_values: ReturnValues::None,
        })?;
        assert!(matches!(
            Authority::new(table.into_client(), test_cfg(10, 4, 4)).await,
            Err(Error::Corruption(_))
        ));
    }

    // 4. Divergent Credential vs DavCredential limits at the same generation.
    {
        let table = Arc::new(RecordsTestTable::default());
        let _auth = Authority::new(table.into_client(), test_cfg(10, 4, 4)).await?;
        let table_id = table.session_table_id()?;
        for s in 0..COUNTER_STRIPES {
            table.inner.put_item(&PutItemReq {
                table_id,
                item: BTreeMap::from([
                    (
                        "pk".to_owned(),
                        AttributeValue::S(stripe_pk(Kind::DavCredential, s)),
                    ),
                    ("sk".to_owned(), AttributeValue::S("v1".to_owned())),
                    ("cnt".to_owned(), AttributeValue::N("0".to_owned())),
                    ("lim".to_owned(), AttributeValue::N("9".to_owned())),
                    ("draining".to_owned(), AttributeValue::N("0".to_owned())),
                    (
                        "policy_gen".to_owned(),
                        AttributeValue::N(INITIAL_POLICY_GENERATION.to_string()),
                    ),
                ]),
                condition: None,
                return_values: ReturnValues::None,
            })?;
        }
        assert!(matches!(
            Authority::new(table.into_client(), test_cfg(10, 4, 4)).await,
            Err(Error::Corruption(_))
        ));
        assert!(matches!(
            Authority::open_readonly(table.into_client(), loopback_cfg()).await,
            Err(Error::Corruption(_))
        ));
    }

    // 5. Orphaned counter stripe without MASTER.
    {
        let table = Arc::new(RecordsTestTable::default());
        let auth_table = AuthTable::new(
            table.into_client(),
            crate::table_store::AuthTableKind::Sessions,
        );
        auth_table.apply_with_counters(
            &[CounterStripeUpdate::init(
                stripe_pk(Kind::Session, 0),
                10,
                INITIAL_POLICY_GENERATION,
            )],
            &[],
        )?;
        assert!(matches!(
            Authority::new(table.into_client(), test_cfg(10, 4, 4)).await,
            Err(Error::Corruption(_))
        ));
    }
    Ok(())
}

#[tokio::test]
async fn outcome_unknown_and_errors_leave_zero_orphaned_or_unaccounted_records() -> Result<()> {
    let table = Arc::new(RecordsTestTable::default());
    let auth = Authority::new(table.into_client(), test_cfg(4, 4, 4)).await?;
    let future = crate::now()? + 3600;

    let k1 = "auth/v1/credential/c1".to_owned();
    let r1 = rec("c1", future);
    table.set_next_fault(InjectedTransactFault::OutcomeUnknownAfterCommit);
    auth.create_counted(Kind::Credential, k1.clone(), &r1, 4)
        .await?;
    assert_eq!(total_stripe_count(&auth, Kind::Credential).await?, 1);
    assert_eq!(live_record_count(&auth, Kind::Credential).await?, 1);

    let k2 = "auth/v1/credential/c2".to_owned();
    let r2 = rec("c2", future);
    table.set_next_fault(InjectedTransactFault::OutcomeUnknownBeforeCommit);
    assert!(matches!(
        auth.create_counted(Kind::Credential, k2.clone(), &r2, 4)
            .await,
        Err(Error::OutcomeUnknown(_))
    ));
    assert!(auth.json::<TestRecord>(k2.clone()).await?.is_none());
    assert_eq!(total_stripe_count(&auth, Kind::Credential).await?, 1);

    table.set_next_fault(InjectedTransactFault::BackendErrorBeforeCommit);
    assert!(
        auth.create_counted(Kind::Credential, k2.clone(), &r2, 4)
            .await
            .is_err()
    );
    assert!(matches!(
        auth.create_counted(Kind::Credential, k1.clone(), &r1, 4)
            .await,
        Err(Error::Conflict(_))
    ));
    assert_eq!(total_stripe_count(&auth, Kind::Credential).await?, 1);

    let (_, raw1) = auth.json::<TestRecord>(k1.clone()).await?.unwrap();
    table.set_next_fault(InjectedTransactFault::OutcomeUnknownBeforeCommit);
    assert!(matches!(
        auth.delete_counted(Kind::Credential, &k1, &raw1).await,
        Err(Error::OutcomeUnknown(_))
    ));
    assert_eq!(total_stripe_count(&auth, Kind::Credential).await?, 1);

    table.set_next_fault(InjectedTransactFault::OutcomeUnknownAfterCommit);
    assert!(matches!(
        auth.delete_counted(Kind::Credential, &k1, &raw1).await,
        Err(Error::OutcomeUnknown(_))
    ));
    assert_eq!(total_stripe_count(&auth, Kind::Credential).await?, 0);
    assert_eq!(live_record_count(&auth, Kind::Credential).await?, 0);

    assert!(matches!(
        auth.delete_counted(Kind::Credential, &k1, &raw1).await,
        Err(Error::Conflict(_))
    ));
    assert_eq!(table.row_count()?, EXPECTED_BASE_ROWS);
    Ok(())
}

#[tokio::test]
async fn static_key_counted_lifecycle_quota_restart_and_cleanup() -> Result<()> {
    let static_key_cfg = |max_static_keys, policy_epoch| {
        let mut cfg = test_cfg_with_epoch(16, 16, 16, policy_epoch);
        cfg.limits.max_static_keys = max_static_keys;
        cfg
    };
    let req = |name: &str| {
        crate::static_key::CreateStaticKeyRequest {
        name: name.to_owned(),
        description: "counter test".to_owned(),
        namespace: None,
        role_arn: None,
        policy_json: Some(
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::bench/*"}]}"#
                .to_owned(),
        ),
        expires_at: None,
    }
    };

    let table = Arc::new(RecordsTestTable::default());
    let auth = Authority::new(
        table.into_client(),
        static_key_cfg(8, INITIAL_POLICY_GENERATION),
    )
    .await?;

    let mut created_keys = Vec::new();
    for idx in 0..8 {
        created_keys.push(
            auth.create_static_key_as_root(req(&format!("key-{idx}")))
                .await?
                .access_key,
        );
    }
    assert!(matches!(
        auth.create_static_key_as_root(req("over-limit")).await,
        Err(Error::ResourceExhausted(_))
    ));
    assert_eq!(total_stripe_count(&auth, Kind::StaticKey).await?, 8);

    // Restart + raise (8 -> 10, epoch=2) + open_readonly + lower (10 -> 4, epoch=3).
    let raised = Authority::new(table.into_client(), static_key_cfg(10, 2)).await?;
    let ro = Authority::open_readonly(table.into_client(), loopback_cfg()).await?;
    assert_eq!(ro.config.limits.max_static_keys, 10);
    for idx in 0..2 {
        created_keys.push(
            raised
                .create_static_key_as_root(req(&format!("post-raise-{idx}")))
                .await?
                .access_key,
        );
    }
    assert!(matches!(
        raised.create_static_key_as_root(req("over-10")).await,
        Err(Error::ResourceExhausted(_))
    ));

    let lowered = Authority::new(table.into_client(), static_key_cfg(4, 3)).await?;
    assert!(matches!(
        lowered.create_static_key_as_root(req("draining")).await,
        Err(Error::ResourceExhausted(_))
    ));
    assert!(matches!(
        ro.create_static_key_as_root(req("stale-ro")).await,
        Err(Error::Conflict(_))
    ));

    for ak in &created_keys {
        let storage_key = crate::static_key::static_storage_key(ak)?;
        let raw = lowered
            .load(storage_key.clone(), MAX_RECORD)
            .await?
            .unwrap();
        lowered
            .delete_counted(Kind::StaticKey, &storage_key, &raw)
            .await?;
    }
    assert_eq!(total_stripe_count(&lowered, Kind::StaticKey).await?, 0);
    assert_eq!(live_record_count(&lowered, Kind::StaticKey).await?, 0);
    assert_eq!(table.legacy_counter_touches.load(Ordering::Acquire), 0);
    assert_eq!(table.row_count()?, EXPECTED_BASE_ROWS);
    Ok(())
}
