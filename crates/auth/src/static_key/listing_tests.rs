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

fn test_access_key(index: usize) -> String {
    format!("AKIA0000000000{:06X}", index)
}

fn seed_static_key(
    auth: &Authority,
    index: usize,
    owner: &Identity,
    created_at: u64,
) -> Result<StaticKeySummary> {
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
        disabled: index.is_multiple_of(7),
        revoked: index.is_multiple_of(11),
    };
    auth.records.save(
        &static_storage_key(&access_key)?,
        &records::encode(&record)?,
    )?;
    Ok(record.to_summary())
}

#[tokio::test]
async fn list_static_keys_scales_with_pages_not_records_and_preserves_visibility_and_order()
-> Result<()> {
    let idp = MockOidcIdp::start().await;
    let counting = Arc::new(CountingMemTable::default());
    let mut cfg = test_cfg(512);
    cfg.providers.oidc = Some(idp.oidc_config());
    let auth = Authority::new(counting.into_client(), cfg).await?;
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
            inline_policy_json: None,
            permission_boundary: None,
            max_session_secs: 3600,
            allow_console_admin: false,
            enabled: true,
        },
    )?;

    let admin_sess = auth.create_session(Principal::LocalAdmin).await?;
    let mk_id = |provider, issuer: String, subject: &str| Identity {
        provider,
        issuer,
        subject: subject.into(),
        ..Identity::default()
    };
    let alice_id = mk_id(IdentityProvider::Oidc, idp.issuer.clone(), "alice");
    let bob_id = mk_id(IdentityProvider::Oidc, idp.issuer.clone(), "bob");
    let admin_id = mk_id(IdentityProvider::Local, String::new(), "admin");
    let alice_sess = auth
        .create_session(Principal::External {
            identity: Box::new(alice_id.clone()),
            role_arn: "arn:gamja:iam::root:role/reader".into(),
        })
        .await?;

    const TOTAL: usize = 260;
    let mut expected_all: Vec<_> = (0..TOTAL)
        .map(|i| {
            let owner = [&alice_id, &bob_id, &admin_id][i % 3];
            seed_static_key(&auth, i, owner, 2_000_000_000 + ((TOTAL - i) / 4) as u64)
        })
        .collect::<Result<_>>()?;
    expected_all.sort_by(|a, b| {
        a.created_at
            .cmp(&b.created_at)
            .then_with(|| a.access_key.cmp(&b.access_key))
    });
    let expected_alice: Vec<_> = expected_all
        .iter()
        .filter(|s| s.owner_subject == "alice")
        .cloned()
        .collect();

    let reset = || {
        counting.reset_read_counts();
        counting.query_calls.store(0, Ordering::Release);
        counting.scan_calls.store(0, Ordering::Release);
    };
    fn key_tuple(s: &StaticKeySummary) -> (&str, u64, &str, bool, bool) {
        (
            s.access_key.as_str(),
            s.created_at,
            s.owner_subject.as_str(),
            s.disabled,
            s.revoked,
        )
    }

    reset();
    let admin_listed = auth.list_static_keys(&admin_sess.cookie).await?;
    assert_eq!(
        counting.query_calls.load(Ordering::Acquire),
        TOTAL.div_ceil(128)
    );
    assert_eq!(
        (
            counting.scan_calls.load(Ordering::Acquire),
            counting.get_calls_matching("static")
        ),
        (0, 0)
    );
    assert_eq!(
        counting.last_query_projection().as_deref(),
        Some("full_key, val")
    );
    assert_eq!(
        admin_listed.iter().map(key_tuple).collect::<Vec<_>>(),
        expected_all.iter().map(key_tuple).collect::<Vec<_>>()
    );

    reset();
    let alice_listed = auth.list_static_keys(&alice_sess.cookie).await?;
    assert_eq!(
        counting.query_calls.load(Ordering::Acquire),
        TOTAL.div_ceil(128)
    );
    assert_eq!(
        (
            counting.scan_calls.load(Ordering::Acquire),
            counting.get_calls_matching("static")
        ),
        (0, 0)
    );
    assert_eq!(
        alice_listed.iter().map(key_tuple).collect::<Vec<_>>(),
        expected_alice.iter().map(key_tuple).collect::<Vec<_>>()
    );

    let mut capped_cfg = test_cfg(130);
    capped_cfg.limits.policy_epoch = 2;
    let capped_auth = Authority::new(counting.into_client(), capped_cfg).await?;
    reset();
    assert_eq!(
        capped_auth
            .list_static_keys(&admin_sess.cookie)
            .await?
            .len(),
        130
    );
    assert_eq!(
        (
            counting.query_calls.load(Ordering::Acquire),
            counting.scan_calls.load(Ordering::Acquire),
            counting.get_calls_matching("static")
        ),
        (2, 0, 0)
    );
    Ok(())
}

#[tokio::test]
async fn list_static_keys_preserves_corrupt_and_backend_error_classifications() -> Result<()> {
    // 1. Corrupt records (invalid JSON, >60 KiB payload, non-binary `val`) -> Error::Corruption.
    for (idx, payload) in [
        (1, b"{not-valid-json".as_slice()),
        (2, &vec![b' '; 64 * 1024]),
    ] {
        let auth = Authority::new(
            Arc::new(CountingMemTable::default()).into_client(),
            test_cfg(64),
        )
        .await?;
        let admin = auth.create_session(Principal::LocalAdmin).await?;
        auth.records
            .save(&static_storage_key(&test_access_key(idx))?, payload)?;
        assert!(matches!(
            auth.list_static_keys(&admin.cookie).await,
            Err(Error::Corruption(_))
        ));
    }
    {
        let client = Arc::new(CountingMemTable::default()).into_client();
        let auth = Authority::new(client.clone(), test_cfg(64)).await?;
        let admin = auth.create_session(Principal::LocalAdmin).await?;
        let access_key = test_access_key(3);
        client.tables().put_item(&PutItemReq {
            table_id: client.ensure_table(&auth_sessions_spec())?,
            item: BTreeMap::from([
                ("pk".to_owned(), AttributeValue::S("static".to_owned())),
                ("sk".to_owned(), AttributeValue::S(access_key.clone())),
                (
                    "full_key".to_owned(),
                    AttributeValue::S(static_storage_key(&access_key)?),
                ),
                ("val".to_owned(), AttributeValue::S("not-binary".to_owned())),
            ]),
            condition: None,
            return_values: ReturnValues::None,
        })?;
        assert!(matches!(
            auth.list_static_keys(&admin.cookie).await,
            Err(Error::Corruption(_))
        ));
    }

    // 2. Backend/transient query errors preserve classification.
    let mem = Arc::new(MemTable::default());
    let next_err: Arc<parking_lot::Mutex<Option<Error>>> = Arc::new(parking_lot::Mutex::new(None));
    let slot = Arc::clone(&next_err);
    let client = contracts::test_support::HookedTable::new(mem.clone())
        .on_query(move |port, req| slot.lock().take().map_or_else(|| port.query(req), Err))
        .platform_client(mem);
    let auth = Authority::new(client, test_cfg(64)).await?;
    let admin = auth.create_session(Principal::LocalAdmin).await?;

    for (injected, check) in [
        (
            Error::backend_message("backend"),
            (|e: &Error| matches!(e, Error::Backend(_))) as fn(&Error) -> bool,
        ),
        (Error::ResourceExhausted("exhausted".into()), |e| {
            matches!(e, Error::ResourceExhausted(_))
        }),
        (Error::OutcomeUnknown("timeout".into()), |e| {
            matches!(e, Error::OutcomeUnknown(_))
        }),
    ] {
        *next_err.lock() = Some(injected);
        let err = auth.list_static_keys(&admin.cookie).await.unwrap_err();
        assert!(check(&err), "unexpected classification: {err:?}");
    }
    Ok(())
}
