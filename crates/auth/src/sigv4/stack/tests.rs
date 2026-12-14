#![allow(clippy::unwrap_used, clippy::expect_used)]
use super::*;
use crate::{
    authz::{ActorAuthority, UpsertNamespaceInput},
    sigv4::sign_request,
    static_key::CreateStaticKeyRequest,
    test_support::{loopback_cfg, mem_tables},
};
use contracts::{
    stack_rpc::{Lease, StackTarget, mutation::Action},
    table::{AttributeValue, TransactWriteAction as Write, TransactWriteReq, platform_specs::*},
};
use transport::public_client::credentials::Credentials;

fn context() -> MutationContext {
    MutationContext {
        target: StackTarget::new("root", "catalog", "branch/test"),
        lease: Lease {
            holder: "one".into(),
            token: "attempt".into(),
            expires_at_ms: u64::MAX,
        },
        kind: Kind::Bucket,
        logical: "orders".into(),
        name: "orders".into(),
        action: Action::Create,
        expected_revision: None,
        operation_id: "ab".repeat(32),
        dependencies: Default::default(),
        payload: model::ChunkId::from_bytes(b"").0,
    }
}

#[test]
fn replay_excludes_lease_but_binds_body_and_dependencies() -> Result<()> {
    let mut c = context();
    let raw = c.encode(b"")?;
    assert!(MutationContext::decode(&raw, b"changed").is_err());
    let digest = c.intent_digest()?;
    c.lease.token = "next".into();
    c.action = Action::Recover;
    assert_eq!(digest, c.intent_digest()?);
    c.dependencies.insert("bucket".into(), "9:1".into());
    assert_ne!(digest, c.intent_digest()?);
    c.target.target = "invalid".into();
    assert!(c.encode(b"").is_err());
    Ok(())
}

#[test]
fn existing_epoch_cas_must_match_even_for_zero() -> Result<()> {
    let tables = mem_tables();
    let id = tables.ensure_table(&auth_resource_policies_spec())?;
    let resolve = |spec| tables.ensure_table(&spec);
    let absent = EpochGuards::new(None, None, None, None, 100)?;
    let present = EpochGuards::new(None, Some(0), None, None, 100)?;
    let (actions, deadline) = absent.guard(vec![], 90, resolve)?;
    assert_eq!(deadline, 90);
    let Write::ConditionCheck { condition, .. } = &actions[1] else {
        panic!("missing resource guard")
    };
    let put = Write::Put {
        table_id: id,
        item: [
            ("pk".into(), AttributeValue::S("meta".into())),
            ("sk".into(), AttributeValue::S("epoch".into())),
        ]
        .into(),
        condition: Some(condition.clone()),
    };
    let (plan, deadline) = absent.guard(vec![put.clone()], 120, resolve)?;
    assert_eq!(plan.len(), 4);
    assert_eq!(plan[0], put);
    assert_eq!(deadline, 100);
    assert!(present.guard(vec![put.clone()], 120, resolve).is_err());
    assert!(absent.guard(vec![put.clone(), put], 120, resolve).is_err());
    Ok(())
}

#[tokio::test]
async fn live_allow_is_fenced_by_each_epoch_and_key_revocation() -> Result<()> {
    let tables = mem_tables();
    tables.ensure_tables(&[
        auth_resource_policies_spec(),
        auth_policies_spec(),
        shield_quarantine_spec(),
    ])?;
    let auth = Authority::new(tables.clone(), loopback_cfg()).await?;
    let creds = credentials(&auth).await?;
    let c = context();
    let mut req = http::Request::put("/orders")
        .header("host", "s3.example.test")
        .header(STACK_MUTATION, c.encode(b"")?)
        .body(bytes::Bytes::new())
        .unwrap();
    let region = "us-east-1";
    let verifier = StackVerifier {
        region,
        services: &["s3"],
        max_clock_skew_secs: 300,
        sync_deadline_ms: u64::MAX,
    };
    sign_request(&mut req, &creds, region, "s3", model::time::now_secs())?;
    let request = SigV4Request {
        method: "PUT",
        path: "/orders",
        query: "",
        headers: req.headers(),
        body: b"",
    };
    let check = AuthzRequest::new(c.permission()?, "arn:aws:s3:::orders");
    let allow =
        || auth.authorize_stack(request, &verifier, check.clone(), |_, _| async { Ok(None) });
    let commit = |proof: StackAllow| {
        let (actions, _) = proof
            .guards
            .guard(vec![], u64::MAX, |s| tables.ensure_table(&s))?;
        tables
            .tables()
            .transact_write(&TransactWriteReq::untokenized(actions))
    };
    let mut tampered = req.headers().clone();
    let mut swapped = context();
    swapped.logical = "different".into();
    tampered.insert(STACK_MUTATION, swapped.encode(b"")?.parse().unwrap());
    assert!(
        auth.authorize_stack(
            SigV4Request {
                headers: &tampered,
                ..request
            },
            &verifier,
            check.clone(),
            |_, _| async { Ok(None) }
        )
        .await
        .is_err()
    );
    tampered.append(STACK_MUTATION, c.encode(b"")?.parse().unwrap());
    assert!(
        signed_context(SigV4Request {
            headers: &tampered,
            ..request
        })
        .is_err()
    );
    assert!(
        auth.authorize_stack(
            request,
            &verifier,
            AuthzRequest::new(check.action, "arn:aws:s3:::other"),
            |_, _| async { Ok(None) }
        )
        .await
        .is_err()
    );
    assert!(
        auth.authorize_stack(
            request,
            &StackVerifier {
                region: "other",
                ..verifier
            },
            check.clone(),
            |_, _| async { Ok(None) }
        )
        .await
        .is_err()
    );
    let tags = std::collections::BTreeMap::from([("project".into(), "other".into())]);
    for request_check in [
        AuthzRequest {
            resource_tags: &tags,
            ..check.clone()
        },
        AuthzRequest {
            existing_object_tags: &tags,
            ..check.clone()
        },
        AuthzRequest {
            resource_policy_json: Some("{}"),
            ..check.clone()
        },
    ] {
        assert!(matches!(
            auth.authorize_stack(request, &verifier, request_check, |_, _| async { Ok(None) })
                .await,
            Err(Error::Unauthorized)
        ));
    }
    let first = allow().await?;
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
    assert!(commit(first).is_err());
    commit(allow().await?)?;
    let second = allow().await?;
    let instance = auth
        .authz_store()
        .record_bucket_owner("other", "root", "8:1")?
        .active_instance("other")?;
    let deny = serde_json::json!({
        "Version":"2012-10-17",
        "Statement":[{"Effect":"Deny","Principal":"*","Action":contracts::iam_actions::s3::GET_OBJECT,"Resource":"arn:aws:s3:::other/*"}]
    });
    auth.authz_store().write_bucket_policy(
        &actor,
        "other",
        instance,
        None,
        Some(deny.to_string()),
    )?;
    assert!(commit(second).is_err());
    commit(allow().await?)?;
    let before_quarantine = allow().await?;
    let access = &creds.access_key_id;
    let table = tables.ensure_table(&shield_quarantine_spec())?;
    let quarantine = contracts::shield::QuarantinedPrincipal {
        target: contracts::shield::QuarantineTarget {
            principal_id: access.clone(),
            reason: "test".into(),
            worm_lock_id: None,
        },
        incident_id: "deployment".into(),
        quarantined_at_ms: model::time::now_ms(),
        quarantined_by: "controller".into(),
    };
    tables
        .tables()
        .transact_write(&contracts::shield::put_quarantine_record_transact(
            table,
            &quarantine,
            None,
        )?)?;
    assert!(commit(before_quarantine).is_err());
    assert!(allow().await.is_err());
    tables
        .tables()
        .transact_write(&contracts::shield::delete_quarantine_record_transact(
            table, access,
        ))?;
    commit(allow().await?)?;
    let third = allow().await?;
    auth.commit_static_key_revocation(
        &crate::static_key::static_storage_key(access)?,
        access,
        |_| Ok(()),
    )
    .await?;
    assert!(commit(third).is_err());
    assert!(allow().await.is_err());
    Ok(())
}

async fn credentials(auth: &Authority) -> Result<Credentials> {
    let policy = serde_json::json!({
        "Version":"2012-10-17",
        "Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]
    });
    let key = auth
        .create_static_key_as_root(CreateStaticKeyRequest {
            name: "deployment".into(),
            description: String::new(),
            namespace: None,
            role_arn: None,
            policy_json: Some(policy.to_string()),
            expires_at: None,
        })
        .await?;
    let creds = Credentials {
        access_key_id: key.access_key,
        secret_access_key: key.secret_access_key,
        session_token: None,
        expires_at: None,
    };

    Ok(creds)
}

#[tokio::test]
async fn signed_authorization_covers_bucket_policy_table_stream_and_queue() -> Result<()> {
    let tables = mem_tables();
    tables.ensure_tables(&[
        auth_policies_spec(),
        auth_resource_policies_spec(),
        shield_quarantine_spec(),
    ])?;
    let auth = Authority::new(tables.clone(), loopback_cfg()).await?;
    let creds = credentials(&auth).await?;
    let actor = ActorAuthority::root();
    let parent = auth
        .authz_store()
        .record_bucket_owner("orders", "root", "8:1")?
        .active_instance("orders")?;
    let region = "us-east-1";
    for (kind, action, arn) in [
        (
            Kind::Bucket,
            Action::Delete(parent.id()),
            Arn::s3_bucket("orders"),
        ),
        (Kind::BucketPolicy, Action::Create, Arn::s3_bucket("orders")),
        (
            Kind::Table,
            Action::Create,
            Arn::table(region, "root", "orders"),
        ),
        (
            Kind::Table,
            Action::Update("42/fingerprint".into()),
            Arn::table(region, "root", "orders"),
        ),
        (
            Kind::Queue,
            Action::Create,
            Arn::sqs_queue(region, "root", "orders"),
        ),
    ] {
        let mut c = MutationContext {
            kind,
            expected_revision: (kind != Kind::Bucket
                && matches!(action, Action::Update(_) | Action::Delete(_)))
            .then_some(1),
            action,
            ..context()
        };
        if kind == Kind::BucketPolicy {
            c.dependencies.insert("bucket".into(), parent.id());
        }
        let service = c.service().sigv4_name();
        let verifier = StackVerifier {
            region,
            services: &[service],
            max_clock_skew_secs: 300,
            sync_deadline_ms: u64::MAX,
        };
        let (method, path, query) = match kind {
            Kind::Bucket => ("DELETE", "/orders", ""),
            Kind::BucketPolicy => ("PUT", "/orders", "policy"),
            _ => ("POST", "/", ""),
        };
        let mut req = http::Request::builder()
            .method(method)
            .uri(if query.is_empty() {
                path.to_owned()
            } else {
                format!("{path}?{query}")
            })
            .header("host", "gateway.example.test")
            .header(STACK_MUTATION, c.encode(b"")?)
            .body(bytes::Bytes::new())
            .unwrap();
        sign_request(&mut req, &creds, region, service, model::time::now_secs())?;
        let request = SigV4Request {
            method,
            path,
            query,
            headers: req.headers(),
            body: b"",
        };
        let resource = arn.to_gamja_arn();
        let check = AuthzRequest::new(c.permission()?, &resource);
        let instance = matches!(kind, Kind::Bucket | Kind::BucketPolicy).then_some(parent);
        let allow = || {
            auth.authorize_stack(request, &verifier, check.clone(), |_, _| async {
                Ok(instance)
            })
        };
        let commit = |proof: StackAllow| {
            let (actions, _) = proof
                .guards
                .guard(vec![], u64::MAX, |s| tables.ensure_table(&s))?;
            tables
                .tables()
                .transact_write(&TransactWriteReq::untokenized(actions))
        };
        let proof = allow().await?;
        let boundary = |policy| {
            auth.authz_store().upsert_namespace(
                &actor,
                UpsertNamespaceInput {
                    namespace: "root".into(),
                    display_name: None,
                    description: None,
                    boundary_policy_json: policy,
                },
            )
        };
        let deny = serde_json::json!({
            "Version":"2012-10-17",
            "Statement":[{"Effect":"Deny","Action":"*","Resource":"*"}]
        });
        boundary(Some(deny.to_string()))?;
        assert!(commit(proof).is_err());
        assert!(allow().await.is_err());
        // A missing tag source cannot silently turn this conditional deny into an allow.
        let tagged = serde_json::json!({
            "Version":"2012-10-17",
            "Statement":[{"Effect":"Allow","Action":"*","Resource":"*"},
            {"Effect":"Deny","Action":"*","Resource":"*","Condition":{"StringEquals":{"aws:ResourceTag/env":"prod"}}}]
        });
        boundary(Some(tagged.to_string()))?;
        assert!(allow().await.is_err());
        boundary(None)?;
        commit(allow().await?)?;
    }
    Ok(())
}

#[tokio::test]
async fn external_directory_sessions_cannot_supply_stack_evidence() -> Result<()> {
    use crate::{
        identity::{Identity, IdentityProvider::*},
        sts::{CachedSigningSession, CachedStaticKeyInput},
    };
    let auth = Authority::new(mem_tables(), loopback_cfg()).await?;
    for provider in [Local, Oidc, Saml, Scim] {
        let cached = CachedSigningSession::from_static_key(CachedStaticKeyInput {
            access_key: "caller".into(),
            secret_key: contracts::SecretString::new("unused"),
            expires_at: None,
            principal: "caller".into(),
            role_arn: String::new(),
            identity: Identity {
                provider,
                ..Identity::default()
            },
            inline_policy_json: None,
            session_policy_json: None,
            authz_principal: None,
            user_revocation_gen: None,
        });
        assert_eq!(
            auth.signing_session_from_cached(&cached)
                .local_stack_identity(),
            provider == Local
        );
    }
    Ok(())
}
