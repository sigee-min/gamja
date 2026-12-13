//! Failures injected through the same deterministic port as the verification races.
use super::*;
use crate::idp::{
    device,
    oauth::{IssueAuthCodeReq, OidcIdp},
    types::TokenResponse,
};

async fn fixture() -> Result<crate::tests::TestVaultHandle> {
    let h = open_test_vault(Arc::new(StaticAutoUnseal::from_bytes([0x46; 32]))).await?;
    h.svc.bootstrap_auto_unseal()?;
    h.svc.dir.create_user(&CreateUserReq {
        tenant: "root".into(),
        user_id: "alice".into(),
        email: "alice@example.org".into(),
        password: None,
        email_verified: false,
        principal_tags: BTreeMap::new(),
        transitive_tag_keys: vec![],
    })?;
    Ok(h)
}

fn registration() -> OAuthClientRecord {
    OAuthClientRecord {
        tenant: "root".into(),
        client_id: "web".into(),
        confidential: false,
        client_secret_hash: None,
        redirect_uris: vec!["https://app.example/cb".into()],
        allowed_scopes: vec!["openid".into()],
        principal_tags: BTreeMap::new(),
        transitive_tag_keys: vec![],
        revocation_webhook_url: None,
        enabled: true,
        created_at_ms: 1,
    }
}

fn issue(idp: &OidcIdp) -> Result<String> {
    idp.issue_auth_code(&IssueAuthCodeReq {
        tenant: "root".into(),
        client_id: "web".into(),
        user_id: "alice".into(),
        redirect_uri: "https://app.example/cb".into(),
        scope: Some("openid".into()),
        code_challenge: URL_SAFE_NO_PAD.encode(Sha256::digest(b"verifier")),
        code_challenge_method: "S256".into(),
        nonce: None,
        session_tags: BTreeMap::new(),
    })
}

fn redeem(idp: &OidcIdp, code: &str) -> Result<TokenResponse> {
    idp.exchange_auth_code(code, "web", "https://app.example/cb", "verifier")
}

fn intercepted(h: &crate::tests::TestVaultHandle) -> (OidcIdp, Arc<BarrierTablePort>) {
    let mut idp = (*h.svc.idp).clone();
    let port = Arc::new(BarrierTablePort::new(
        h.engine.clone(),
        h.svc.store.ids.idp_directory,
    ));
    idp.store.table = port.clone();
    idp.dir.store = idp.store.clone();
    (idp, port)
}

fn race<T: Send>(
    port: &BarrierTablePort,
    write: impl FnOnce() -> Result<T> + Send,
    intervene: impl FnOnce() -> Result<()>,
) -> Result<Result<T>> {
    let (ready, paused) = mpsc::channel();
    let (resume, release) = mpsc::channel();
    *port.before_write.lock() = Some((ready, release));
    std::thread::scope(|scope| {
        let worker = scope.spawn(write);
        paused
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("write reached");
        let result = intervene();
        resume.send(()).expect("release write");
        result?;
        Ok(worker.join().expect("worker"))
    })
}

#[tokio::test]
async fn disablement_fences_consumption_and_successor_publication() -> Result<()> {
    let h = fixture().await?;
    let dir = &h.svc.dir;
    dir.upsert_client(registration(), None)?;
    let (idp, port) = intercepted(&h);
    let initial = redeem(&idp, &issue(&idp)?)?;
    let refresh = initial.refresh_token.unwrap();
    let device = idp.start_device_authorization("root", "web", None)?;
    let preview = device::preview(&idp.store, &device.user_code, "root", "alice")?;
    let session = idp.verify_interactive_session_token(&initial.access_token, None)?;
    idp.approve_device_code(&preview.confirmation, &session, true)?;
    let code = issue(&idp)?;
    let set = |enabled| {
        dir.upsert_client(
            OAuthClientRecord {
                enabled,
                ..registration()
            },
            None,
        )
        .map(|_| ())
    };
    for kind in 0..4 {
        let exchange = || match kind {
            0 => redeem(&idp, &code),
            1 => idp.exchange_device_code(&device.device_code, "web"),
            2 => idp.refresh_token(&refresh, "web", None),
            _ => idp.token_exchange(&initial.access_token, "web", None),
        };
        set(false)?;
        assert!(matches!(exchange(), Err(Error::Unauthorized)));
        set(true)?;
        assert!(matches!(
            race(&port, exchange, || set(false))?,
            Err(Error::Unauthorized)
        ));
        set(true)?;
        // Even an identical registration after a second update is a different revision.
        assert!(matches!(
            race(&port, exchange, || {
                set(false)?;
                set(true)
            })?,
            Err(Error::Unauthorized)
        ));
        assert!(exchange()?.refresh_token.is_some());
    }
    Ok(())
}

#[tokio::test]
async fn metadata_cannot_erase_or_restore_a_rotated_verifier() -> Result<()> {
    let h = fixture().await?;
    let dir = &h.svc.dir;
    let client = OAuthClientRecord {
        confidential: true,
        ..registration()
    };
    assert!(dir.upsert_client(client.clone(), None).is_err());
    assert!(dir.upsert_client(client.clone(), Some("")).is_err());
    let old = dir.upsert_client(client.clone(), Some("first-credential"))?;
    assert!(dir.upsert_client(registration(), None).is_err());
    dir.upsert_client(client.clone(), None)?;
    h.svc
        .idp
        .client_credentials("root", "web", "first-credential", "")?;
    let (idp, port) = intercepted(&h);
    assert!(matches!(
        race(
            &port,
            || idp.dir.upsert_client(client.clone(), None),
            || dir
                .upsert_client(client.clone(), Some("second-credential"))
                .map(|_| ())
        )?,
        Err(Error::Conflict(_))
    ));
    dir.upsert_client(old, None)?;
    assert!(
        idp.client_credentials("root", "web", "first-credential", "")
            .is_err()
    );
    idp.client_credentials("root", "web", "second-credential", "")?;
    Ok(())
}

#[tokio::test]
async fn membership_requires_live_matching_incarnations() -> Result<()> {
    let h = fixture().await?;
    let (idp, port) = intercepted(&h);
    let dir = &h.svc.dir;
    let add = || idp.dir.add_group_membership("root", "alice", "ops", None);
    dir.create_group("other", "ops", BTreeMap::new())?;
    assert!(add().is_err());
    let create = || dir.create_group("root", "ops", BTreeMap::new());
    create()?;
    assert!(
        dir.add_group_membership("root", "bob", "ops", None)
            .is_err()
    );
    let delete = || {
        dir.store
            .delete_item(dir.store.ids.idp_directory, "GROUP#root#ops", "META")
    };
    assert!(matches!(race(&port, add, delete)?, Err(Error::Conflict(_))));
    create()?;
    add()?;
    dir.upsert_client(registration(), None)?;
    let code = issue(&idp)?;
    delete()?;
    assert!(matches!(redeem(&idp, &code), Err(Error::Unauthorized)));
    create()?;
    assert!(matches!(redeem(&idp, &code), Err(Error::Unauthorized)));
    add()?;
    redeem(&idp, &code)?;
    Ok(())
}

#[tokio::test]
async fn failed_delivery_and_failed_confirmation_preserve_delivered_proof() -> Result<()> {
    let mut h = fixture().await?;
    let proof = issue_email(&h, Some("next@example.org")).await?;
    let unavailable = EmailVerifier::new(
        h.svc.store.clone(),
        h.svc.dir.clone(),
        h.svc.audit.clone(),
        "https://id.gamja.test".into(),
        None,
    );
    assert!(
        unavailable
            .send_verification(
                &h.svc.keys,
                &SendVerificationReq {
                    tenant: "root".into(),
                    user_id: "alice".into(),
                    email: Some("other@example.org".into())
                },
                std::net::Ipv4Addr::LOCALHOST.into()
            )
            .await
            .is_err()
    );
    restart_directory(&mut h)?;
    let (idp, port) = intercepted(&h);
    let verifier = EmailVerifier::new(
        idp.store,
        idp.dir,
        h.svc.audit.clone(),
        "https://id.gamja.test".into(),
        None,
    );
    let store = &h.svc.store;
    let table = store.ids.idp_directory;
    let pk = "USER#root#alice";
    let user = h.svc.dir.get_user("root", "alice")?.unwrap();
    assert!(
        race(
            &port,
            || verifier.verify_code(&proof),
            || store.delete_item(table, pk, "META")
        )?
        .is_err()
    );
    store.put_json(table, pk, "META", &user, |_| {})?;
    restart_directory(&mut h)?;
    assert_eq!(
        h.svc.email_verifier.verify_code(&proof)?.email,
        "next@example.org"
    );
    assert!(matches!(
        h.svc.email_verifier.verify_code(&proof),
        Err(Error::Unauthorized)
    ));
    Ok(())
}

#[tokio::test]
async fn competing_confirmations_commit_once() -> Result<()> {
    let h = fixture().await?;
    let proof = issue_email(&h, None).await?;
    let port = Arc::new(BarrierTablePort::new(
        h.engine.clone(),
        h.svc.store.ids.idp_tokens,
    ));
    let store = VaultStore::new(port.clone(), h.svc.store.ids);
    let verifier = EmailVerifier::new(
        store,
        h.svc.dir.clone(),
        h.svc.audit.clone(),
        "https://id.gamja.test".into(),
        None,
    );
    port.arm_get_barrier(2);
    let confirm = || verifier.verify_code(&proof);
    let results = std::thread::scope(|scope| {
        let first = scope.spawn(confirm);
        let second = confirm();
        [first.join().expect("confirmation"), second]
    });
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    assert_eq!(
        results
            .iter()
            .filter(|r| matches!(r, Err(Error::Unauthorized)))
            .count(),
        1
    );
    Ok(())
}
