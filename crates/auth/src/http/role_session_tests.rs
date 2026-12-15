use super::*;

fn legacy_concatenated_digest(role_arn: &str, jwt: &str) -> ChunkId {
    let mut buf = Vec::with_capacity(role_arn.len() + 1 + jwt.len());
    buf.extend_from_slice(role_arn.as_bytes());
    buf.push(0);
    buf.extend_from_slice(jwt.as_bytes());
    ChunkId::from_bytes(&buf)
}

#[test]
fn session_cache_digest_matches_concatenated_bytes() {
    let large_jwt = format!(
        "eyJhbGciOiJSUzI1NiJ9.{}.sig",
        "A".repeat(MAX_JWT_BYTES - 25)
    );
    let cases = [
        ("", ""),
        ("arn:gamja:iam::root:role/reader", ""),
        ("", "hdr.pay.sig"),
        (
            "arn:gamja:iam::tenant-a:role/analytics",
            "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ1c2VyLTEifQ.signature",
        ),
        ("arn:gamja:iam::root:role/감자", "hdr.payload-utf8-감자.sig"),
        ("arn:gamja:iam::root:role/max-jwt", large_jwt.as_str()),
    ];

    for (role_arn, jwt) in cases {
        assert_eq!(
            session_cache_digest(role_arn, jwt),
            legacy_concatenated_digest(role_arn, jwt),
            "digest mismatch for role_arn={role_arn:?} jwt_len={}",
            jwt.len()
        );
    }
}

#[test]
fn session_cache_digest_domain_separator_prevents_boundary_collisions() {
    assert_ne!(
        session_cache_digest("ab", "c"),
        session_cache_digest("a", "bc")
    );
    assert_ne!(
        session_cache_digest("role", "jwt"),
        session_cache_digest("role\0", "jwt")
    );
    assert_ne!(
        session_cache_digest("role", "jwt"),
        session_cache_digest("role", "\0jwt")
    );
}

pub(super) async fn setup_resolver_fixture_with_tables(
    tables: contracts::table::PlatformTableClient,
) -> (
    crate::test_support::MockOidcIdp,
    RoleSessionResolver<TestVault>,
) {
    use crate::{
        Config,
        authz::{ActorAuthority, UpsertNamespaceInput, UpsertRoleInput},
    };

    let idp = crate::test_support::MockOidcIdp::start().await;
    let mut cfg = Config::new("https://auth.example.test").unwrap();
    cfg.network.allow_insecure_loopback = true;
    cfg.providers.oidc = Some(idp.oidc_config());
    let authority = Authority::new(tables, cfg).await.unwrap();

    let actor = ActorAuthority::root();
    authority
        .authz_store()
        .upsert_namespace(
            &actor,
            UpsertNamespaceInput {
                namespace: "tenant-a".into(),
                display_name: None,
                description: None,
                boundary_policy_json: None,
            },
        )
        .unwrap();
    authority
        .authz_store()
        .upsert_role(
            &actor,
            UpsertRoleInput {
                namespace: "tenant-a".into(),
                name: "reader".into(),
                description: None,
                trust_policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"gamja:sub":["alice"]}}}]}"#.into(),
                attached_policies: vec![],
                inline_policy_json: Some(r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["webdav:Read","registry:Pull"],"Resource":"*"}]}"#.into()),
                permission_boundary: None,
                max_session_secs: 3600,
                allow_console_admin: false,
                enabled: true,
            },
        )
        .unwrap();

    let resolver = RoleSessionResolver::new(
        authority.clone(),
        "gamja_role".into(),
        "test-gw",
        TestVault(authority),
    );
    (idp, resolver)
}

async fn setup_resolver_fixture() -> (
    crate::test_support::MockOidcIdp,
    RoleSessionResolver<TestVault>,
) {
    setup_resolver_fixture_with_tables(crate::test_support::mem_tables()).await
}

pub(super) fn basic_role_headers(role_alias: &str, jwt: &str) -> HeaderMap {
    use base64::engine::general_purpose::STANDARD;
    let encoded = STANDARD.encode(format!("{role_alias}:{jwt}"));
    let mut headers = HeaderMap::new();
    headers.insert(
        ::http::header::AUTHORIZATION,
        ::http::HeaderValue::from_str(&format!("Basic {encoded}")).unwrap(),
    );
    headers
}

#[test]
fn jwt_extraction_reserves_vault_request_headroom() {
    let jwt = "a".repeat(transport::id_vault_rpc::MAX_REQUEST_BYTES - 1);
    let mut headers = basic_role_headers("reader", &jwt);
    assert!(extract_role_jwt_credentials(&headers).is_none());
    headers.insert(
        ::http::header::AUTHORIZATION,
        format!("Bearer {jwt}").parse().unwrap(),
    );
    assert!(extract_role_jwt_credentials(&headers).is_none());

    let request = AssumeRoleWithWebIdentityRequest {
        token: jwt[..MAX_JWT_BYTES].into(),
        role_arn: format!(
            "arn:gamja:iam::root:role/{}",
            "a".repeat(MAX_ROLE_ALIAS_BYTES)
        ),
        role_session_name: "gw-registry".into(),
        duration_seconds: None,
    };
    assert!(
        serde_json::to_vec(&request).unwrap().len() <= transport::id_vault_rpc::MAX_REQUEST_BYTES
    );
}

#[tokio::test]
async fn warm_cache_hits_share_immutable_arc_session_without_deep_cloning() {
    let (idp, resolver) = setup_resolver_fixture().await;
    let role_arn = "arn:gamja:iam::tenant-a:role/reader";
    let jwt = idp.sign_jwt("alice", &["eng", "platform", "readers"]);

    let first = resolver
        .resolve_role_session(role_arn, &jwt)
        .await
        .unwrap()
        .expect("initial resolve should succeed");
    assert_eq!(first.subject.as_deref(), Some("alice"));
    assert_eq!(first.principal.sub(), Some("alice"));

    let second = resolver
        .resolve_role_session(role_arn, &jwt)
        .await
        .unwrap()
        .expect("warm cache hit should succeed");
    assert!(
        Arc::ptr_eq(&first, &second),
        "warm resolve_role_session hit must return the same Arc<CachedRoleSession> allocation"
    );

    let headers = basic_role_headers("tenant-a/reader", &jwt);
    let via_auth = resolver
        .authenticate(&headers, false)
        .await
        .unwrap()
        .expect("warm authenticate hit should succeed");
    assert!(
        Arc::ptr_eq(&first, &via_auth),
        "warm authenticate hit must share the exact cached Arc<CachedRoleSession>"
    );
}

#[tokio::test]
async fn cache_invalidation_enforces_authz_epoch_revocation_epoch_and_expiry_boundaries() {
    use crate::authz::{ActorAuthority, UpsertRoleInput};

    let (idp, resolver) = setup_resolver_fixture().await;
    let role_arn = "arn:gamja:iam::tenant-a:role/reader";
    let jwt = idp.sign_jwt("alice", &["eng"]);

    let initial = resolver
        .resolve_role_session(role_arn, &jwt)
        .await
        .unwrap()
        .expect("initial resolve");

    // 1. Authz epoch bump invalidates warm cache entry.
    resolver
        .authority()
        .authz_store()
        .upsert_role(
            &ActorAuthority::root(),
            UpsertRoleInput {
                namespace: "tenant-a".into(),
                name: "reader".into(),
                description: Some("updated policy".into()),
                trust_policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"gamja:sub":["alice"]}}}]}"#.into(),
                attached_policies: vec![],
                inline_policy_json: Some(r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["webdav:Read"],"Resource":"*"}]}"#.into()),
                permission_boundary: None,
                max_session_secs: 3600,
                allow_console_admin: false,
                enabled: true,
            },
        )
        .unwrap();
    let after_authz = resolver
        .resolve_role_session(role_arn, &jwt)
        .await
        .unwrap()
        .expect("re-resolve after authz epoch bump");
    assert!(!Arc::ptr_eq(&initial, &after_authz));
    assert!(after_authz.authz_epoch > initial.authz_epoch);

    // 2. Revocation epoch bump invalidates warm cache entry.
    resolver.authority().bump_revocation_epoch().unwrap();
    let after_revocation = resolver
        .resolve_role_session(role_arn, &jwt)
        .await
        .unwrap()
        .expect("re-resolve after revocation epoch bump");
    assert!(!Arc::ptr_eq(&after_authz, &after_revocation));
    assert!(after_revocation.revocation_epoch > after_authz.revocation_epoch);

    // 3. Exact expiry boundary (expires_at == now) must not be served from cache.
    let cache_key = session_cache_digest(role_arn, &jwt);
    let expired = Arc::new(CachedRoleSession {
        principal: after_revocation.principal.clone(),
        principal_id: after_revocation.principal_id.clone(),
        subject: after_revocation.subject.clone(),
        expires_at: now_secs(),
        authz_epoch: after_revocation.authz_epoch,
        revocation_epoch: after_revocation.revocation_epoch,
    });
    resolver
        .session_cache
        .insert(cache_key, Arc::clone(&expired));

    let refreshed = resolver
        .resolve_role_session(role_arn, &jwt)
        .await
        .unwrap()
        .expect("re-resolve after expiry boundary");
    assert!(
        !Arc::ptr_eq(&expired, &refreshed),
        "expired cached entry must not be returned"
    );
    assert!(refreshed.expires_at > now_secs());
}

#[tokio::test]
async fn quarantine_checks_execute_on_warm_cached_sessions() {
    use contracts::security_shield::{QuarantineTarget, QuarantinedPrincipal};

    let (idp, resolver) = setup_resolver_fixture().await;
    let jwt = idp.sign_jwt("alice", &["eng"]);
    let headers = basic_role_headers("tenant-a/reader", &jwt);

    let warm = resolver
        .authenticate(&headers, true)
        .await
        .unwrap()
        .expect("initial write authenticate should succeed");

    resolver
        .authority()
        .quarantine_principal(QuarantinedPrincipal {
            target: QuarantineTarget {
                principal_id: "alice".into(),
                reason: "test quarantine".into(),
                worm_lock_id: None,
            },
            incident_id: "inc-role-session".into(),
            quarantined_at_ms: 1,
            quarantined_by: "test".into(),
        })
        .unwrap();

    let write_err = resolver
        .authenticate(&headers, true)
        .await
        .err()
        .expect("quarantined principal must be denied writes even on warm cache hit");
    assert!(
        crate::http::quarantine_denial(&write_err).is_some(),
        "expected quarantine denial error, got {write_err:?}"
    );

    // Reads remain allowed until quarantine_block_reads is enabled, still sharing the Arc.
    let read_while_unblocked = resolver
        .authenticate(&headers, false)
        .await
        .unwrap()
        .expect("reads allowed when quarantine_block_reads is false");
    assert!(Arc::ptr_eq(&warm, &read_while_unblocked));

    resolver.authority().set_quarantine_block_reads(true);
    let read_err = resolver
        .authenticate(&headers, false)
        .await
        .err()
        .expect("quarantined principal must be denied reads when read blocking is enabled");
    assert!(
        crate::http::quarantine_denial(&read_err).is_some(),
        "expected quarantine denial error on read, got {read_err:?}"
    );

    resolver.authority().unquarantine_principal("alice");
    let after_unquarantine = resolver
        .authenticate(&headers, true)
        .await
        .unwrap()
        .expect("unquarantined principal should resume warm cache hit");
    assert!(Arc::ptr_eq(&warm, &after_unquarantine));
}

pub(super) struct TestVault(Arc<Authority>);

impl WebIdentityPort for TestVault {
    async fn assume_role_with_web_identity(
        &self,
        request: &AssumeRoleWithWebIdentityRequest,
    ) -> Result<transport::id_vault_rpc::ServiceStsCredentials> {
        let (identity, token_exp) = self
            .0
            .verify_external_workload_token(request.token.expose_secret())
            .await?;
        let email_verified = identity
            .claims
            .get("email_verified")
            .and_then(|v| v.first())
            .and_then(|s| s.parse().ok());
        Ok(self
            .0
            .issue_verified_web_identity(crate::sts::VerifiedWebIdentityInput {
                identity,
                token_exp,
                email_verified,
                role_arn: &request.role_arn,
                session_name: &request.role_session_name,
                duration_seconds: request.duration_seconds,
                session_policy_json: None,
                tags: &[],
                transitive_tag_keys: &[],
                source_identity: None,
            })
            .await?
            .into())
    }
}
