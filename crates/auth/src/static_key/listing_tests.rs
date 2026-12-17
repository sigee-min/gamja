#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use crate::{
    Authority, Config,
    authz::{ActorAuthority, UpsertNamespaceInput, UpsertRoleInput},
    identity::{Identity, IdentityProvider},
    records,
    session::Principal,
    test_support::{CountingMemTable, MockOidcIdp, loopback_cfg},
};
use contracts::{
    table::{AttributeValue, PutItemReq, ReturnValues, platform_specs::auth_sessions_spec},
    test_support::MemTable,
};
use model::{Error, Result};
use std::{
    collections::BTreeMap,
    sync::{Arc, atomic::Ordering},
};

fn test_cfg(max_static_keys: u64) -> Config {
    let mut cfg = loopback_cfg();
    cfg.providers.bootstrap_admin_password =
        Some(zeroize::Zeroizing::new("Admin-Test-Pass-1234!".into()));
    cfg.limits.max_static_keys = max_static_keys;
    cfg
}

fn seed_reader_role(auth: &Authority) -> Result<()> {
    let actor = ActorAuthority::root();
    auth.authz_store().upsert_namespace(
        &actor,
        UpsertNamespaceInput {
            namespace: "root".into(),
            display_name: None,
            description: None,
            boundary_policy_json: None,
        },
    )?;
    auth.authz_store().upsert_role(
        &actor,
        UpsertRoleInput {
            namespace: "root".into(),
            name: "reader".into(),
            description: None,
            trust_policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRole"}]}"#.into(),
            attached_policies: vec![],
            inline_policy_json: Some(
                r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::finance/*"}]}"#
                    .into(),
            ),
            permission_boundary: None,
            max_session_secs: 3600,
            allow_console_admin: false,
            enabled: true,
        },
    )?;
    Ok(())
}

fn test_access_key(index: usize) -> String {
    // 20-char AWS-style AKIA + 16 uppercase base32/hex-valid chars (`A-Z0-9` excluding `I/L/O/U`).
    format!("AKIA0000000000{:06X}", index)
}

fn seed_static_key_record(
    auth: &Authority,
    index: usize,
    owner: &Identity,
    created_at: u64,
    disabled: bool,
    revoked: bool,
) -> Result<StaticKeyRecord> {
    let access_key = test_access_key(index);
    let record = StaticKeyRecord {
        access_key: access_key.clone(),
        name: format!("key-{index:03}"),
        description: format!("desc-{index:03}"),
        namespace: "root".into(),
        owner_subject: owner.subject.clone(),
        owner_identity: owner.clone(),
        role_arn: None,
        policy_json: Some(
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::finance/*"}]}"#
                .into(),
        ),
        secret_salt: [index as u8; 16],
        created_at,
        expires_at: Some(created_at + 3600),
        disabled,
        revoked,
    };
    let storage_key = static_storage_key(&access_key)?;
    auth.records
        .save(&storage_key, &records::encode(&record)?)?;
    Ok(record)
}

#[tokio::test]
async fn list_static_keys_scales_with_pages_not_records_and_preserves_visibility_and_order()
-> Result<()> {
    let idp = MockOidcIdp::start().await;
    let counting = Arc::new(CountingMemTable::default());
    let mut cfg = test_cfg(512);
    cfg.providers.oidc = Some(idp.oidc_config());
    let auth = Authority::new(counting.into_client(), cfg).await?;
    seed_reader_role(&auth)?;

    let admin_sess = auth.create_session(Principal::LocalAdmin).await?;
    let alice_id = Identity {
        provider: IdentityProvider::Oidc,
        issuer: idp.issuer.clone(),
        subject: "alice".into(),
        ..Identity::default()
    };
    let bob_id = Identity {
        provider: IdentityProvider::Oidc,
        issuer: idp.issuer.clone(),
        subject: "bob".into(),
        ..Identity::default()
    };
    let admin_id = Identity {
        provider: IdentityProvider::Local,
        issuer: String::new(),
        subject: "admin".into(),
        ..Identity::default()
    };
    let alice_sess = auth
        .create_session(Principal::External {
            identity: Box::new(alice_id.clone()),
            role_arn: "arn:gamja:iam::root:role/reader".into(),
        })
        .await?;

    // Seed 260 static keys across 3 pages (128 + 128 + 4) with reverse timestamps and ties.
    const TOTAL: usize = 260;
    let mut expected_all = Vec::with_capacity(TOTAL);
    for i in 0..TOTAL {
        let owner = match i % 3 {
            0 => &alice_id,
            1 => &bob_id,
            _ => &admin_id,
        };
        // Deliberately non-monotonic timestamps with duplicate buckets to exercise tie-breaking.
        let created_at = 2_000_000_000 + ((TOTAL - i) / 4) as u64;
        let rec = seed_static_key_record(&auth, i, owner, created_at, i % 7 == 0, i % 11 == 0)?;
        expected_all.push(rec.to_summary());
    }
    expected_all.sort_by(|a, b| {
        a.created_at
            .cmp(&b.created_at)
            .then_with(|| a.access_key.cmp(&b.access_key))
    });
    let expected_alice: Vec<StaticKeySummary> = expected_all
        .iter()
        .filter(|s| s.owner_subject == "alice")
        .cloned()
        .collect();

    // Admin listing: sees all 260 keys in 3 paged queries with zero per-record static GetItem loads.
    counting.reset_read_counts();
    counting.query_calls.store(0, Ordering::Release);
    counting.scan_calls.store(0, Ordering::Release);
    let admin_listed = auth.list_static_keys(&admin_sess.cookie).await?;
    assert_eq!(admin_listed.len(), TOTAL);
    assert_eq!(
        counting.query_calls.load(Ordering::Acquire),
        TOTAL.div_ceil(128)
    );
    assert_eq!(counting.scan_calls.load(Ordering::Acquire), 0);
    assert_eq!(counting.get_calls_matching("static"), 0);
    assert_eq!(
        counting.last_query_projection().as_deref(),
        Some("full_key, val")
    );
    assert_eq!(
        admin_listed
            .iter()
            .map(|s| (
                s.access_key.as_str(),
                s.name.as_str(),
                s.created_at,
                s.owner_subject.as_str(),
                s.disabled,
                s.revoked
            ))
            .collect::<Vec<_>>(),
        expected_all
            .iter()
            .map(|s| (
                s.access_key.as_str(),
                s.name.as_str(),
                s.created_at,
                s.owner_subject.as_str(),
                s.disabled,
                s.revoked
            ))
            .collect::<Vec<_>>()
    );

    // Owner listing: sees only Alice's keys, still 3 paged queries and zero static GetItem loads.
    counting.reset_read_counts();
    counting.query_calls.store(0, Ordering::Release);
    counting.scan_calls.store(0, Ordering::Release);
    let alice_listed = auth.list_static_keys(&alice_sess.cookie).await?;
    assert_eq!(alice_listed.len(), expected_alice.len());
    assert_eq!(
        counting.query_calls.load(Ordering::Acquire),
        TOTAL.div_ceil(128)
    );
    assert_eq!(counting.scan_calls.load(Ordering::Acquire), 0);
    assert_eq!(counting.get_calls_matching("static"), 0);
    assert_eq!(
        alice_listed
            .iter()
            .map(|s| (&s.access_key, s.created_at, &s.owner_subject))
            .collect::<Vec<_>>(),
        expected_alice
            .iter()
            .map(|s| (&s.access_key, s.created_at, &s.owner_subject))
            .collect::<Vec<_>>()
    );

    // Bounded max_static_keys cap stops after exact page budget (128 + 2 = 130 across 2 queries).
    let mut capped_cfg = test_cfg(130);
    capped_cfg.limits.policy_epoch = 2;
    let capped_auth = Authority::new(counting.into_client(), capped_cfg).await?;
    counting.reset_read_counts();
    counting.query_calls.store(0, Ordering::Release);
    counting.scan_calls.store(0, Ordering::Release);
    let capped_listed = capped_auth.list_static_keys(&admin_sess.cookie).await?;
    assert_eq!(capped_listed.len(), 130);
    assert_eq!(counting.query_calls.load(Ordering::Acquire), 2);
    assert_eq!(counting.scan_calls.load(Ordering::Acquire), 0);
    assert_eq!(counting.get_calls_matching("static"), 0);
    Ok(())
}

#[tokio::test]
async fn list_static_keys_preserves_corrupt_record_error_classification() -> Result<()> {
    // 1. Invalid JSON payload under static key prefix -> Error::Corruption.
    {
        let counting = Arc::new(CountingMemTable::default());
        let auth = Authority::new(counting.into_client(), test_cfg(64)).await?;
        let admin = auth.create_session(Principal::LocalAdmin).await?;
        let bad_key = static_storage_key(&test_access_key(1))?;
        auth.records.save(&bad_key, b"{not-valid-json")?;
        let err = auth.list_static_keys(&admin.cookie).await.unwrap_err();
        assert!(
            matches!(err, Error::Corruption(_)),
            "expected Corruption for invalid JSON, got {err:?}"
        );
    }

    // 2. Oversized record (> 60 KiB) under static key prefix -> Error::Corruption.
    {
        let counting = Arc::new(CountingMemTable::default());
        let auth = Authority::new(counting.into_client(), test_cfg(64)).await?;
        let admin = auth.create_session(Principal::LocalAdmin).await?;
        let big_key = static_storage_key(&test_access_key(2))?;
        let oversized = vec![b' '; 64 * 1024];
        auth.records.save(&big_key, &oversized)?;
        let err = auth.list_static_keys(&admin.cookie).await.unwrap_err();
        assert!(
            matches!(err, Error::Corruption(_)),
            "expected Corruption for oversized record, got {err:?}"
        );
    }

    // 3. Malformed item (non-binary `val` attribute) in primary partition -> Error::Corruption.
    {
        let counting = Arc::new(CountingMemTable::default());
        let client = counting.into_client();
        let auth = Authority::new(client.clone(), test_cfg(64)).await?;
        let admin = auth.create_session(Principal::LocalAdmin).await?;
        let table_id = client.ensure_table(&auth_sessions_spec())?;
        let access_key = test_access_key(3);
        let full_key = static_storage_key(&access_key)?;
        client.tables().put_item(&PutItemReq {
            table_id,
            item: BTreeMap::from([
                ("pk".to_owned(), AttributeValue::S("static".to_owned())),
                ("sk".to_owned(), AttributeValue::S(access_key)),
                ("full_key".to_owned(), AttributeValue::S(full_key)),
                ("val".to_owned(), AttributeValue::S("not-binary".to_owned())),
            ]),
            condition: None,
            return_values: ReturnValues::None,
        })?;
        let err = auth.list_static_keys(&admin.cookie).await.unwrap_err();
        assert!(
            matches!(err, Error::Corruption(_)),
            "expected Corruption for non-binary val, got {err:?}"
        );
    }

    Ok(())
}

#[tokio::test]
async fn list_static_keys_preserves_backend_error_classification() -> Result<()> {
    let mem = Arc::new(MemTable::default());
    let next_query_error: Arc<parking_lot::Mutex<Option<Error>>> =
        Arc::new(parking_lot::Mutex::new(None));
    let slot = Arc::clone(&next_query_error);
    let client = contracts::test_support::HookedTable::new(mem.clone())
        .on_query(move |port, req| {
            if let Some(err) = slot.lock().take() {
                return Err(err);
            }
            port.query(req)
        })
        .platform_client(mem);
    let auth = Authority::new(client, test_cfg(64)).await?;
    let admin = auth.create_session(Principal::LocalAdmin).await?;

    *next_query_error.lock() = Some(Error::backend_message("injected query backend failure"));
    let err = auth.list_static_keys(&admin.cookie).await.unwrap_err();
    assert!(
        matches!(err, Error::Backend(_)),
        "expected Backend error, got {err:?}"
    );

    *next_query_error.lock() = Some(Error::ResourceExhausted(
        "injected query resource exhausted".into(),
    ));
    let err = auth.list_static_keys(&admin.cookie).await.unwrap_err();
    assert!(
        matches!(err, Error::ResourceExhausted(_)),
        "expected ResourceExhausted error, got {err:?}"
    );

    *next_query_error.lock() = Some(Error::OutcomeUnknown("injected query timeout".into()));
    let err = auth.list_static_keys(&admin.cookie).await.unwrap_err();
    assert!(
        matches!(err, Error::OutcomeUnknown(_)),
        "expected OutcomeUnknown error, got {err:?}"
    );
    Ok(())
}
