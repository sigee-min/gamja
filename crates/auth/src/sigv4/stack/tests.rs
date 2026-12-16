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

#[test]
fn operator_predicates_reserve_only_their_own_capacity() -> Result<()> {
    use contracts::stack_rpc::mutation::PUBLICATION_REGISTRY_ITEMS;
    let tables = mem_tables();
    let resolve = |spec| tables.ensure_table(&spec);
    let local = || EpochGuards::new(None, None, None, None, 100);
    let operator = || {
        local()?.with_operator(
            r#"{"id":"generation","pending":false}"#.into(),
            "a".repeat(32),
        )
    };
    assert!(!local()?.same_authority(&operator()?));
    let id = tables.ensure_table(&auth_policies_spec())?;
    for (guards, extra) in [(local()?, 0), (operator()?, 3)] {
        let max = contracts::table::MAX_TRANSACT_WRITE_ITEMS
            - PUBLICATION_REGISTRY_ITEMS
            - EpochGuards::MAX_CHECKS
            - extra;
        let mut items = (0..=max)
            .map(|n| Write::Put {
                table_id: id,
                item: [
                    ("pk".into(), AttributeValue::S(format!("item-{n}"))),
                    ("sk".into(), AttributeValue::S("test".into())),
                ]
                .into(),
                condition: None,
            })
            .collect::<Vec<_>>();
        assert!(matches!(
            guards.guard(items.clone(), 100, resolve),
            Err(Error::ResourceExhausted(_))
        ));
        items.pop();
        assert_eq!(
            guards.guard(items, 100, resolve)?.0.len() + PUBLICATION_REGISTRY_ITEMS,
            contracts::table::MAX_TRANSACT_WRITE_ITEMS
        );
    }
    Ok(())
}

#[tokio::test]
async fn operator_workload_session_is_revision_bound_on_cache_hits_and_reload() -> Result<()> {
    for race in ["session", "directory", "role", "issuer", "primary"] {
        operator_publication_race(race).await?;
    }
    Ok(())
}

async fn operator_publication_race(race: &str) -> Result<()> {
    use crate::{authz::UpsertRoleInput, sts::VerifiedWebIdentityInput, test_support::MockOidcIdp};
    use contracts::ops::{WorkloadOidcIssuerConfig, auth::OperatorBinding};
    use contracts::table::{KeyScalar, TableKey};
    let idp = MockOidcIdp::start().await;
    let tables = mem_tables();
    tables.ensure_tables(&[
        auth_policies_spec(),
        auth_resource_policies_spec(),
        shield_quarantine_spec(),
    ])?;
    let directory = tables.ensure_table(&idp_directory_spec())?;
    crate::scim::ensure_scim_lookup_index_ready(tables.tables().as_ref(), directory)?;
    let auth = Authority::new(tables.clone(), loopback_cfg()).await?;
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
    let role = "arn:gamja:iam::root:role/stack";
    let role_input = || {
        UpsertRoleInput{
namespace:"root".into(),name:"stack".into(),description:None,
trust_policy_json:r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity"}]}"#.into(),
attached_policies:vec![],inline_policy_json:Some(r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:CreateBucket","Resource":"arn:aws:s3:::orders"}]}"#.into()),permission_boundary:None,max_session_secs:3600,allow_console_admin:false,enabled:true}
    };
    auth.authz_store().upsert_role(&actor, role_input())?;
    let binding = OperatorBinding {
        cluster_uid: "cluster-a".into(),
        namespace: "tenant".into(),
        service_account: "gamja-stack".into(),
        audience: "sts".into(),
        account: "root".into(),
        role_arn: role.into(),
    };
    let mut config = WorkloadOidcIssuerConfig {
        name: "cluster".into(),
        issuer_url: idp.issuer.clone(),
        audiences: vec!["sts".into()],
        allowed_algorithms: vec!["EdDSA".into()],
        enabled: true,
        operator_bindings: vec![binding.clone()],
        ..Default::default()
    };
    assert!(
        auth.idp_oidc
            .replace_all(std::slice::from_ref(&config), true)
            .is_err()
    );
    let controller = || async {
        let mut runtime = contracts::ops::ExternalAuthRuntimeConfig::default();
        runtime.config.revision = 1;
        Ok(runtime)
    };
    assert!(
        auth.replace_workload_oidc_issuers(vec![config.clone()])
            .await
            .is_err()
    );
    config.operator_bindings.push(binding.clone());
    assert!(
        auth.replace_admin_issuers(vec![config.clone()], controller)
            .await
            .is_err()
    );
    config.operator_bindings.pop();
    auth.replace_admin_issuers(vec![config.clone()], controller)
        .await?;
    let now = idp.now_secs();
    let jwt = |ns: &str| {
        idp.sign_claims(&serde_json::json!({"iss":idp.issuer,"sub":format!("system:serviceaccount:{ns}:gamja-stack"),"aud":"sts","iat":now-1,"exp":now+600,"kubernetes.io":{"namespace":ns,"serviceaccount":{"name":"gamja-stack"}}}))
    };
    assert!(
        auth.verify_workload_for_issuance(&jwt("other"))
            .await?
            .2
            .is_none()
    );
    if race == "issuer" {
        let mut cfg = loopback_cfg();
        cfg.providers.oidc = Some(idp.oidc_config());
        let ambiguous = Authority::new(tables.clone(), cfg).await?;
        assert!(
            ambiguous
                .verify_workload_for_issuance(&jwt("tenant"))
                .await?
                .2
                .is_none()
        );
    }
    let (identity, token_exp, proof) = auth.verify_workload_for_issuance(&jwt("tenant")).await?;
    assert!(proof.is_some());
    let input = || VerifiedWebIdentityInput {
        identity: identity.clone(),
        token_exp,
        email_verified: None,
        role_arn: role,
        session_name: "operator",
        duration_seconds: None,
        session_policy_json: None,
        tags: &[],
        transitive_tag_keys: &[],
        source_identity: None,
    };
    let ordinary = auth.issue_verified_web_identity(input()).await?.credentials;
    assert!(
        auth.signing_session(&ordinary.access_key_id)
            .await?
            .unwrap()
            .operator_identity()
            .is_err()
    );
    let issued = auth
        .issue_verified_workload(input(), proof)
        .await?
        .credentials;
    let access = &issued.access_key_id;
    let revision = auth
        .signing_session(access)
        .await?
        .unwrap()
        .operator_identity()?
        .1
        .to_owned();
    for cold in [false, true] {
        if cold {
            auth.sts_cache.invalidate_access(access);
        }
        assert_eq!(
            auth.signing_session(access)
                .await?
                .unwrap()
                .operator_identity()?
                .1,
            revision
        );
    }
    let creds = Credentials {
        access_key_id: access.clone(),
        secret_access_key: issued.secret_access_key,
        session_token: Some(issued.session_token.into()),
        expires_at: Some(issued.expiration),
    };
    let c = context();
    let mut req = http::Request::put("/orders")
        .header("host", "s3.example.test")
        .header(STACK_MUTATION, c.encode(b"")?)
        .body(bytes::Bytes::new())
        .unwrap();
    let verifier = StackVerifier {
        region: "us-east-1",
        services: &["s3"],
        max_clock_skew_secs: 300,
        sync_deadline_ms: u64::MAX,
    };
    sign_request(
        &mut req,
        &creds,
        verifier.region,
        "s3",
        model::time::now_secs(),
    )?;
    let request = SigV4Request {
        method: "PUT",
        path: "/orders",
        query: "",
        headers: req.headers(),
        body: b"",
    };
    let check = AuthzRequest::new(c.permission()?, "arn:aws:s3:::orders");
    let admit =
        || auth.authorize_stack(request, &verifier, check.clone(), |_, _| async { Ok(None) });
    let (checks, _) = admit()
        .await?
        .guards
        .guard(vec![], u64::MAX, |spec| tables.ensure_table(&spec))?;
    tables
        .tables()
        .transact_write(&TransactWriteReq::untokenized(checks))?;
    let before = admit().await?;
    let table_id = tables.ensure_table(&auth_sessions_spec())?;
    let outcomes = ["effect", "receipt"];
    let writes = outcomes.map(|key| Write::Put {
        table_id,
        item: [
            ("pk".into(), AttributeValue::S("test".into())),
            ("sk".into(), AttributeValue::S(key.into())),
        ]
        .into(),
        condition: None,
    });
    let (actions, _) = before
        .guards
        .guard(writes.into(), u64::MAX, |spec| tables.ensure_table(&spec))?;
    let pending = TransactWriteReq::untokenized(actions);
    // Only the invalidation below separates admission from the decision.
    match race {
        "session" => auth.commit_sts_session_revocation(access).await?,
        "directory" => {
            let directory = tables.ensure_table(&idp_directory_spec())?;
            let mut items = Vec::new();
            crate::scim::append_scim_lookup_actions(
                directory,
                "new-user",
                &[contracts::directory::lookup_name(&binding.subject())].into(),
                &Default::default(),
                &mut items,
            )?;
            tables.tables().transact_write(&TransactWriteReq {
                items,
                client_request_token: None,
            })?;
        }
        "role" => {
            let mut changed = role_input();
            changed.enabled = false;
            auth.authz_store().upsert_role(&actor, changed)?;
        }
        "primary" => {
            use contracts::ops::{
                ControllerExternalAuthUpsertReq, ExternalAuthRuntimeConfig, ExternalAuthSection,
                auth::PrimaryDecision,
            };
            let (_, _, old_proof) = auth.verify_workload_for_issuance(&jwt("tenant")).await?;
            let mut runtime: ExternalAuthRuntimeConfig = controller().await?;
            let original = auth.idp_oidc.current()?.unwrap();
            for enabled in [true, false] {
                let mut change = ControllerExternalAuthUpsertReq {
                    expected_revision: runtime.config.revision,
                    change: ExternalAuthSection::Oidc(contracts::ops::OidcExternalAuthUpsertReq {
                        enabled,
                        issuer_url: if enabled {
                            idp.issuer.clone()
                        } else {
                            String::new()
                        },
                        client_id: if enabled {
                            "primary".into()
                        } else {
                            String::new()
                        },
                        ..Default::default()
                    }),
                    primary_decision: None,
                    bootstrap_secrets: None,
                };
                let next = change.clone().merge(runtime.clone(), 1)?;
                let intended = runtime.primary_change(&next)?.unwrap();
                let t = auth
                    .begin_primary_transition(runtime.config.revision, intended)
                    .await?;
                assert!(
                    auth.replace_admin_issuers(vec![config.clone()], controller)
                        .await
                        .is_err()
                );
                assert!(admit().await.is_err());
                let writer = Authority::new(tables.clone(), loopback_cfg()).await?;
                writer.recover_workload_registry().await?;
                assert_eq!(writer.pending_primary().await?, Some(t.clone()));
                assert!(writer.finish_primary(&runtime).await.is_err());
                change.primary_decision = Some(PrimaryDecision::Commit(t));
                runtime = change.merge_at_writer(runtime, 1, true)?;
                // Lose the reply and resolve from durable evidence on a fresh process.
                let recovery = Authority::new(tables.clone(), loopback_cfg()).await?;
                recovery.finish_primary(&runtime).await?;
                assert!(writer.finish_primary(&runtime).await.is_err());
                let ready = recovery.idp_oidc.current()?.unwrap();
                assert_ne!(ready.id, original.id);
                assert!(!ready.pending);
                assert!(serde_json::to_string(&ready).unwrap().len() <= 128);
                assert!(admit().await.is_err());
                let (_, _, proof) = auth.verify_workload_for_issuance(&jwt("tenant")).await?;
                if enabled {
                    assert!(proof.is_none(), "lagging projection");
                } else {
                    assert!(proof.is_some());
                    auth.issue_verified_workload(input(), proof).await?;
                }
            }
            assert!(
                auth.issue_verified_workload(input(), old_proof)
                    .await
                    .is_err()
            );
        }
        "issuer" => {
            let (_, _, stale) = auth.verify_workload_for_issuance(&jwt("tenant")).await?;
            assert!(stale.is_some());
            let snapshot = auth
                .idp_oidc
                .replace_fenced(
                    &[config],
                    false,
                    Some((auth.idp_oidc.current()?, controller().await?)),
                )?
                .unwrap();
            assert!(admit().await.is_err());
            auth.idp_oidc
                .acknowledge(snapshot.revision.as_ref().unwrap())?;
            assert!(auth.issue_verified_workload(input(), stale).await.is_err());
            assert!(admit().await.is_err());
        }
        _ => unreachable!(),
    }
    assert!(tables.tables().transact_write(&pending).is_err(), "{race}");
    for key in outcomes {
        assert!(
            tables
                .tables()
                .get_item(&GetItemReq {
                    table_id,
                    key: TableKey {
                        pk: KeyScalar::String("test".into()),
                        sk: Some(KeyScalar::String(key.into()))
                    },
                    consistent_read: true,
                    projection_expr: None,
                    expr_attr_names: Default::default(),
                })?
                .item
                .is_none(),
            "{race} committed {key}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn signed_esm_authorization_binds_actions_routes_and_arns() -> Result<()> {
    let tables = mem_tables();
    tables.ensure_tables(&[
        auth_resource_policies_spec(),
        auth_policies_spec(),
        shield_quarantine_spec(),
    ])?;
    let auth = Authority::new(tables.clone(), loopback_cfg()).await?;
    let creds = credentials(&auth).await?;
    let region = "us-east-1";
    let verifier = StackVerifier {
        region,
        services: &["lambda"],
        max_clock_skew_secs: 300,
        sync_deadline_ms: u64::MAX,
    };
    let uuid = "11111111-2222-4333-8444-555555555555";
    let fn_arn = Arn::function(region, "root", "worker", None).to_gamja_arn();
    let esm_arn = Arn::function_event_source_mapping(region, "root", uuid).to_gamja_arn();
    let source_arn = "arn:gamja:sqs:us-east-1:root:jobs";
    let run = |method: &str,
               path: &str,
               body: &'static [u8],
               c: &MutationContext,
               action: &str,
               resource: &str| {
        let auth = auth.clone();
        let creds = creds.clone();
        let verifier_ref = &verifier;
        let method = method.to_owned();
        let path = path.to_owned();
        let action = action.to_owned();
        let resource = resource.to_owned();
        let encoded = c.encode(body).unwrap();
        async move {
            let mut req = http::Request::builder()
                .method(method.as_str())
                .uri(path.as_str())
                .header("host", "lambda.example.test")
                .header(STACK_MUTATION, encoded)
                .body(bytes::Bytes::from_static(body))
                .unwrap();
            sign_request(&mut req, &creds, region, "lambda", model::time::now_secs())?;
            let sig = SigV4Request {
                method: method.as_str(),
                path: path.as_str(),
                query: "",
                headers: req.headers(),
                body,
            };
            auth.authorize_stack(
                sig,
                verifier_ref,
                AuthzRequest::new(&action, &resource),
                |_, _| async { Ok(None) },
            )
            .await
        }
    };

    let base_deps = |with_fn: bool| {
        let mut d = std::collections::BTreeMap::new();
        d.insert("sourceArn".into(), source_arn.into());
        if with_fn {
            d.insert("functionId".into(), "fn-inst-1".into());
        }
        d
    };
    let mk = |action: Action, body: &[u8], with_fn: bool| MutationContext {
        target: StackTarget::new("root", "shop", "main"),
        lease: Lease {
            holder: "worker".into(),
            token: "attempt".into(),
            expires_at_ms: u64::MAX,
        },
        kind: Kind::EventSourceMapping,
        logical: "on-job".into(),
        name: "worker".into(),
        action,
        expected_revision: None,
        operation_id: "ab".repeat(32),
        dependencies: base_deps(with_fn),
        payload: model::ChunkId::from_bytes(body).0,
    };

    let create_body =
        br#"{"EventSourceArn":"arn:gamja:sqs:us-east-1:root:jobs","FunctionName":"worker"}"#;
    let create_ctx = mk(Action::Create, create_body, true);
    run(
        "POST",
        "/2015-03-31/event-source-mappings",
        create_body,
        &create_ctx,
        contracts::iam_actions::lambda::CREATE_EVENT_SOURCE_MAPPING,
        &fn_arn,
    )
    .await?;

    let update_body = br#"{"Enabled":false}"#;
    let update_ctx = mk(Action::Update(uuid.into()), update_body, true);
    let item_path = format!("/2015-03-31/event-source-mappings/{uuid}");
    run(
        "PUT",
        &item_path,
        update_body,
        &update_ctx,
        contracts::iam_actions::lambda::UPDATE_EVENT_SOURCE_MAPPING,
        &esm_arn,
    )
    .await?;

    let delete_ctx = mk(Action::Delete(uuid.into()), b"", false);
    run(
        "DELETE",
        &item_path,
        b"",
        &delete_ctx,
        contracts::iam_actions::lambda::DELETE_EVENT_SOURCE_MAPPING,
        &esm_arn,
    )
    .await?;

    let mut recover_ctx = create_ctx.clone();
    recover_ctx.action = Action::Recover;
    assert_eq!(create_ctx.intent_digest()?, recover_ctx.intent_digest()?);
    run(
        "GET",
        &item_path,
        b"",
        &recover_ctx,
        contracts::iam_actions::lambda::GET_EVENT_SOURCE_MAPPING,
        &esm_arn,
    )
    .await?;

    // Reject collection GET (list) under Recover.
    assert!(
        run(
            "GET",
            "/2015-03-31/event-source-mappings",
            b"",
            &recover_ctx,
            contracts::iam_actions::lambda::GET_EVENT_SOURCE_MAPPING,
            &esm_arn,
        )
        .await
        .is_err()
    );
    // Reject wrong UUID in path on Update and Delete.
    let other_path = "/2015-03-31/event-source-mappings/other-uuid";
    let other_arn = Arn::function_event_source_mapping(region, "root", "other-uuid").to_gamja_arn();
    assert!(
        run(
            "PUT",
            other_path,
            update_body,
            &update_ctx,
            contracts::iam_actions::lambda::UPDATE_EVENT_SOURCE_MAPPING,
            &other_arn,
        )
        .await
        .is_err()
    );
    assert!(
        run(
            "DELETE",
            other_path,
            b"",
            &delete_ctx,
            contracts::iam_actions::lambda::DELETE_EVENT_SOURCE_MAPPING,
            &other_arn,
        )
        .await
        .is_err()
    );
    // Reject wrong resource ARN on Create and Recover.
    assert!(
        run(
            "POST",
            "/2015-03-31/event-source-mappings",
            create_body,
            &create_ctx,
            contracts::iam_actions::lambda::CREATE_EVENT_SOURCE_MAPPING,
            &Arn::function(region, "root", "other", None).to_gamja_arn(),
        )
        .await
        .is_err()
    );
    assert!(
        run(
            "GET",
            &item_path,
            b"",
            &recover_ctx,
            contracts::iam_actions::lambda::GET_EVENT_SOURCE_MAPPING,
            &other_arn,
        )
        .await
        .is_err()
    );
    // Reject non-empty body on Recover.
    assert!(
        run(
            "GET",
            &item_path,
            b"{}",
            &recover_ctx,
            contracts::iam_actions::lambda::GET_EVENT_SOURCE_MAPPING,
            &esm_arn,
        )
        .await
        .is_err()
    );
    Ok(())
}
