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
    idp.store.table = port.table_port();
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
        let worker = scope.spawn(|| {
            let result = write();
            // Disconnect immediately if issuance skipped the transaction.
            port.before_write.lock().take();
            result
        });
        paused
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("write barrier was never reached");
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
    let store = VaultStore::new(port.table_port(), h.svc.store.ids);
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

fn deny_after_change(
    h: &crate::tests::TestVaultHandle,
    port: &BarrierTablePort,
    client: &OAuthClientRecord,
    mint: impl Fn() -> Result<TokenResponse> + Sync,
) -> Result<()> {
    let count = || {
        h.engine
            .table_metrics(h.svc.store.ids.idp_tokens)
            .map(|m| m.item_count)
    };
    // First use writes the signing key and ACTIVE pointer to this same table.
    h.svc.idp.ensure_signing_key()?;
    let before = count()?;
    let denied = race(port, &mint, || {
        h.svc.dir.upsert_client(
            OAuthClientRecord {
                enabled: false,
                ..client.clone()
            },
            None,
        )?;
        Ok(())
    })?;
    assert!(matches!(denied, Err(Error::Unauthorized)));
    assert_eq!(count()?, before, "denied grant published a successor");
    h.svc.dir.upsert_client(client.clone(), None)?;
    let response = mint()?;
    assert!(!response.access_token.is_empty());
    assert_eq!(
        count()?,
        before + u64::from(response.refresh_token.is_some())
    );
    Ok(())
}

#[tokio::test]
async fn exchange_fences_source_and_audience_independently() -> Result<()> {
    let h = fixture().await?;
    let source = registration();
    let audience = OAuthClientRecord {
        client_id: "api".into(),
        ..registration()
    };
    h.svc.dir.upsert_client(source.clone(), None)?;
    h.svc.dir.upsert_client(audience.clone(), None)?;
    let (idp, port) = intercepted(&h);
    let subject = redeem(&idp, &issue(&idp)?)?.access_token;
    for client in [&source, &audience] {
        deny_after_change(&h, &port, client, || {
            idp.token_exchange(&subject, "api", None)
        })?;
    }
    Ok(())
}

#[tokio::test]
async fn machine_token_fences_client_after_signing() -> Result<()> {
    let h = fixture().await?;
    let client = OAuthClientRecord {
        confidential: true,
        ..registration()
    };
    h.svc
        .dir
        .upsert_client(client.clone(), Some("machine-secret"))?;
    let (idp, port) = intercepted(&h);
    deny_after_change(&h, &port, &client, || {
        idp.client_credentials("root", "web", "machine-secret", "")
    })
}

#[tokio::test]
async fn vault_role_token_fences_source_after_signing() -> Result<()> {
    use auth::authz::{ActorAuthority, UpsertNamespaceInput, UpsertRoleInput};
    let h = fixture().await?;
    let root = ActorAuthority::root();
    let store = h.svc.authority.authz_store();
    store.upsert_namespace(
        &root,
        UpsertNamespaceInput {
            namespace: "root".into(),
            display_name: None,
            description: None,
            boundary_policy_json: None,
        },
    )?;
    store.upsert_role(
        &root,
        UpsertRoleInput {
            namespace: "root".into(),
            name: "Reader".into(),
            description: None,
            trust_policy_json: json!({
                "Version":"2012-10-17",
                "Statement":[{
                    "Effect":"Allow",
                    "Principal":{"Federated":"https://id.gamja.test"},
                    "Action":contracts::iam_actions::sts::ASSUME_ROLE_WITH_WEB_IDENTITY,
                    "Condition":{"StringEquals":{"gamja:aud":"web"}}
                }]
            })
            .to_string(),
            attached_policies: vec![],
            inline_policy_json: None,
            permission_boundary: None,
            max_session_secs: 3600,
            allow_console_admin: false,
            enabled: true,
        },
    )?;
    h.svc.authority.sync_authz_epoch()?;
    h.svc.dir.upsert_client(registration(), None)?;
    let (idp, port) = intercepted(&h);
    let subject = redeem(&idp, &issue(&idp)?)?.access_token;
    deny_after_change(&h, &port, &registration(), || {
        idp.mint_vault_role_token(&h.svc.iam, &subject, "Reader", Some("openid"))
    })
}

fn promotion_verifier(h: &crate::tests::TestVaultHandle) -> (EmailVerifier, Arc<BarrierTablePort>) {
    // Reservation goes directly to the store. Only the directory's promotion
    // transaction passes through the barrier, after the sender has returned.
    let (idp, port) = intercepted(h);
    (
        EmailVerifier::new(
            h.svc.store.clone(),
            idp.dir,
            h.svc.audit.clone(),
            "https://id.gamja.test".into(),
            Some(h.mail.clone()),
        ),
        port,
    )
}

async fn resend(
    h: &crate::tests::TestVaultHandle,
    verifier: &EmailVerifier,
    email: &str,
) -> Result<()> {
    verifier
        .send_verification(
            &h.svc.keys,
            &SendVerificationReq {
                tenant: "root".into(),
                user_id: "alice".into(),
                email: Some(email.into()),
            },
            std::net::Ipv4Addr::LOCALHOST.into(),
        )
        .await
        .map(|_| ())
}

fn delivered_link(h: &crate::tests::TestVaultHandle) -> VerifyEmailReq {
    let mail = h
        .mail
        .sent
        .lock()
        .pop()
        .expect("delivered before promotion");
    let magic = mail
        .text_body
        .split_once("magic_token=")
        .unwrap()
        .1
        .split_whitespace()
        .next()
        .unwrap();
    VerifyEmailReq {
        tenant: "root".into(),
        user_id: "alice".into(),
        otp: None,
        magic_token: Some(magic.into()),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_delivery_of_newer_reservation_fences_delivered_candidate() -> Result<()> {
    use crate::idp::mail::{MailMessage, MailSender};
    struct FailedDelivery;
    #[async_trait::async_trait]
    impl MailSender for FailedDelivery {
        async fn send(&self, message: &MailMessage) -> Result<()> {
            assert_eq!(message.to, "second@example.org");
            Err(Error::backend_message("delivery failed"))
        }
    }
    let mut h = fixture().await?;
    let active = issue_email(&h, Some("active@example.org")).await?;
    let (first, port) = promotion_verifier(&h);
    let unavailable = EmailVerifier::new(
        h.svc.store.clone(),
        h.svc.dir.clone(),
        h.svc.audit.clone(),
        "https://id.gamja.test".into(),
        Some(Arc::new(FailedDelivery)),
    );
    let runtime = tokio::runtime::Handle::current();
    let user = || {
        h.svc
            .store
            .get_json::<Value>(h.svc.store.ids.idp_directory, "USER#root#alice", "META")
    };
    let before = user()?;
    let result = race(
        &port,
        || runtime.block_on(resend(&h, &first, "first@example.org")),
        || {
            assert!(matches!(
                tokio::task::block_in_place(|| runtime.block_on(resend(
                    &h,
                    &unavailable,
                    "second@example.org"
                ))),
                Err(Error::Backend(_))
            ));
            assert_eq!(user()?, before);
            Ok(())
        },
    )?;
    assert!(matches!(result, Err(Error::Conflict(_))));
    let stale = delivered_link(&h);
    restart_directory(&mut h)?;
    assert!(matches!(
        h.svc.email_verifier.verify_code(&stale),
        Err(Error::Unauthorized)
    ));
    assert_eq!(
        h.svc.email_verifier.verify_code(&active)?.email,
        "active@example.org"
    );
    Ok(())
}

#[tokio::test]
async fn recovery_distinguishes_delivery_promotion_and_consumption() -> Result<()> {
    let mut h = fixture().await?;
    let active = issue_email(&h, Some("active@example.org")).await?;
    let (verifier, port) = promotion_verifier(&h);
    *port.transaction_failure.lock() = Some(Error::backend_message("promotion failed"));
    assert!(resend(&h, &verifier, "failed@example.org").await.is_err());
    assert!(port.transaction_failure.lock().is_none());
    let failed = delivered_link(&h);
    restart_directory(&mut h)?;
    assert!(matches!(
        h.svc.email_verifier.verify_code(&failed),
        Err(Error::Unauthorized)
    ));
    assert_eq!(
        h.svc.email_verifier.verify_code(&active)?.email,
        "active@example.org"
    );
    resend(&h, &h.svc.email_verifier, "promoted@example.org").await?;
    let promoted = delivered_link(&h);
    restart_directory(&mut h)?;
    assert!(matches!(
        h.svc.email_verifier.verify_code(&failed),
        Err(Error::Unauthorized)
    ));
    assert_eq!(
        h.svc.email_verifier.verify_code(&promoted)?.email,
        "promoted@example.org"
    );
    restart_directory(&mut h)?;
    assert!(matches!(
        h.svc.email_verifier.verify_code(&promoted),
        Err(Error::Unauthorized)
    ));
    let user = h.svc.dir.get_user("root", "alice")?.unwrap();
    assert!(user.email_verified);
    assert_eq!(user.email, "promoted@example.org");
    Ok(())
}
