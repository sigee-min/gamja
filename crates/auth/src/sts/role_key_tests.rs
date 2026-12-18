//! Regression: STS sessions are keyed by the canonical `arn:gamja:iam::{ns}:role/{name}` role ARN,
//! so a role update/deletion invalidates sessions issued from every partition/account spelling.

use super::{
    AssumeRoleRequest, build_assumed_role_arn, build_caller_identity_arn, caller_user_arn,
    canonical_session_role_arn, parse_role_account_and_name,
};
use crate::{
    Authority,
    authz::{ActorAuthority, UpsertNamespaceInput, UpsertRoleInput},
    sts::{SigningCredential, SigningSession, SigningSessionPayload},
    test_support::{loopback_cfg, mem_tables, signed_sts_headers},
};
use std::sync::Arc;

const CANONICAL_ROLE: &str = "arn:gamja:iam::root:role/lambda-exec";
const ROLE_SPELLINGS: [&str; 4] = [
    "arn:aws:iam::000000000000:role/lambda-exec",
    "arn:aws:iam::root:role/lambda-exec",
    "arn:gamja:iam::000000000000:role/lambda-exec",
    "arn:gamja:iam::root:role/lambda-exec",
];

fn seed_lambda_role(auth: &Authority) {
    let actor = ActorAuthority::root();
    if auth.authz_store().get_namespace("root").unwrap().is_none() {
        auth.authz_store()
            .upsert_namespace(
                &actor,
                UpsertNamespaceInput {
                    namespace: "root".into(),
                    display_name: None,
                    description: None,
                    boundary_policy_json: None,
                },
            )
            .unwrap();
    }
    auth.authz_store()
        .upsert_role(
            &actor,
            UpsertRoleInput {
                namespace: "root".into(),
                name: "lambda-exec".into(),
                description: None,
                trust_policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}]}"#.into(),
                attached_policies: vec![],
                inline_policy_json: Some(r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::allowed-bucket/*"}]}"#.into()),
                permission_boundary: None,
                max_session_secs: 3600,
                allow_console_admin: false,
                enabled: true,
            },
        )
        .unwrap();
}

#[test]
fn canonical_session_role_arn_normalizes_every_partition_and_account_spelling() {
    for spelling in ROLE_SPELLINGS {
        assert_eq!(
            canonical_session_role_arn(spelling).unwrap(),
            CANONICAL_ROLE,
            "{spelling}"
        );
    }
    assert_eq!(
        canonical_session_role_arn("arn:aws:iam::tenant-a:role/reader").unwrap(),
        "arn:gamja:iam::tenant-a:role/reader"
    );
    for invalid in [
        "",
        "not-a-role",
        "arn:gamja:s3:::bucket",
        "arn:aws:iam::root:user/alice",
        "arn:other:iam::root:role/x",
    ] {
        assert!(canonical_session_role_arn(invalid).is_err(), "{invalid}");
    }
    assert_eq!(
        build_assumed_role_arn("arn:aws:iam::000000000000:role/lambda-exec", "s1").unwrap(),
        "arn:gamja:sts::root:assumed-role/lambda-exec/s1"
    );
}

#[test]
fn assumed_role_and_caller_identity_arns_are_canonical_internally_and_fail_closed() {
    for spelling in ROLE_SPELLINGS {
        assert_eq!(
            build_assumed_role_arn(spelling, "s1").unwrap(),
            "arn:gamja:sts::root:assumed-role/lambda-exec/s1",
            "{spelling}"
        );
        assert_eq!(
            build_caller_identity_arn("", spelling, Some("s1"), "u").unwrap(),
            "arn:gamja:sts::root:assumed-role/lambda-exec/s1",
            "{spelling}"
        );
        assert_eq!(
            build_caller_identity_arn("", spelling, None, "u").unwrap(),
            CANONICAL_ROLE,
            "{spelling}"
        );
    }
    // Malformed, wrong-service, and foreign-partition role ARNs never fall back to the raw input.
    for invalid in [
        "not-an-arn",
        "arn:aws:s3:::bucket/role/x",
        "arn:aws:iam::root:user/alice",
        "arn:other:iam::root:role/x",
        "arn:aws:iam::root:role/../x",
    ] {
        assert!(build_assumed_role_arn(invalid, "s1").is_err(), "{invalid}");
        assert!(
            build_caller_identity_arn("", invalid, Some("s1"), "u").is_err(),
            "{invalid}"
        );
        assert!(
            build_caller_identity_arn("", invalid, None, "u").is_err(),
            "{invalid}"
        );
        assert_eq!(
            parse_role_account_and_name(invalid),
            (None, None),
            "{invalid}"
        );
    }
    // Static-key / user callers: canonical internally, AWS partition only on the STS wire.
    assert_eq!(
        build_caller_identity_arn("000000000000", "", None, "AKIA1").unwrap(),
        "arn:gamja:iam::root:user/AKIA1"
    );
    assert_eq!(
        build_caller_identity_arn("", "", None, "AKIA1").unwrap(),
        "arn:gamja:iam::root:user/AKIA1"
    );
    assert_eq!(
        caller_user_arn("tenant-a", "AKIA2").to_gamja_arn(),
        "arn:gamja:iam::tenant-a:user/AKIA2"
    );
    assert_eq!(
        caller_user_arn("", "AKIA1").to_aws_arn(),
        "arn:aws:iam::000000000000:user/AKIA1"
    );
    // Role account/name extraction preserves the requested account spelling in either partition.
    assert_eq!(
        parse_role_account_and_name("arn:gamja:iam::tenant-a:role/path/reader"),
        (Some("tenant-a".to_owned()), Some("reader".to_owned()))
    );
    assert_eq!(
        parse_role_account_and_name("arn:aws:iam::000000000000:role/reader"),
        (Some("000000000000".to_owned()), Some("reader".to_owned()))
    );
}

fn signing_session(role: &str, session: Option<&str>, wire: Option<&str>) -> SigningSession {
    SigningSession {
        credential: SigningCredential {
            secret_key: contracts::SecretString::new("test"),
            session_token: None,
            expires_at: None,
            principal: "test".into(),
        },
        payload: Arc::new(SigningSessionPayload {
            operator_revision: None,
            inline_policy_json: None,
            session_policy_json: None,
            identity: None,
            authz_principal: None,
            user_revocation_gen: None,
            chain_depth: 0,
            role_arn: role.into(),
            wire_caller_arn: wire.map(str::to_owned),
            account_id: "000000000000".into(),
            user_id: "test-user".into(),
            session_name: session.map(str::to_owned),
            email_verified: None,
        }),
        authorizer: None,
        quarantine: Arc::new(contracts::QuarantineSet::default()),
    }
}

#[test]
fn signing_identity_is_independent_of_validated_wire_presentation() {
    let canonical = "arn:gamja:sts::root:assumed-role/lambda-exec/s1";
    let wire = "arn:aws:sts::000000000000:assumed-role/lambda-exec/s1";
    let cached = signing_session(CANONICAL_ROLE, Some("s1"), Some(wire));
    assert_eq!(cached.caller_arn().unwrap(), canonical);
    assert_eq!(cached.caller_identity_wire_arn().unwrap(), wire);

    for role in ROLE_SPELLINGS {
        let no_session = signing_session(role, None, None);
        assert_eq!(no_session.caller_arn().unwrap(), CANONICAL_ROLE);
        assert_eq!(no_session.caller_identity_wire_arn().unwrap(), role);
    }
    for session in [
        signing_session("not-a-role", None, None),
        signing_session("not-a-role", Some("s1"), Some(wire)),
        signing_session("", Some("s1"), Some(wire)),
        signing_session(CANONICAL_ROLE, Some(""), Some(wire)),
    ] {
        assert!(session.caller_arn().is_err());
        assert!(session.caller_identity_wire_arn().is_err());
    }
    for invalid_wire in [
        "not-an-arn",
        "arn:aws:sts::acme:assumed-role/lambda-exec/s1",
    ] {
        let session = signing_session(CANONICAL_ROLE, Some("s1"), Some(invalid_wire));
        assert_eq!(session.caller_arn().unwrap(), canonical);
        assert!(session.caller_identity_wire_arn().is_err());
    }
    let missing_wire = signing_session(CANONICAL_ROLE, Some("s1"), None);
    assert_eq!(missing_wire.caller_arn().unwrap(), canonical);
    assert!(missing_wire.caller_identity_wire_arn().is_err());
}

#[tokio::test]
async fn issuance_and_both_caller_identity_accessors_share_sts_validation() {
    use crate::{
        identity::{Identity, IdentityProvider},
        sts::{Issued, token::CREDENTIAL_PREFIX},
    };
    use contracts::authz::parse_arn;

    let auth = Authority::new(mem_tables(), loopback_cfg()).await.unwrap();
    seed_lambda_role(&auth);
    let max_name = "s".repeat(64);
    let oversized_name = "s".repeat(65);
    let role = ROLE_SPELLINGS[0];
    let direct_issued = |role: &str, name: &str| {
        Issued::new(
            Identity {
                provider: IdentityProvider::Local,
                issuer: "lambda.amazonaws.com".into(),
                subject: "test-subject".into(),
                ..Identity::default()
            },
            role,
            name,
            crate::now().unwrap() + 900,
        )
        .unwrap()
    };
    for (name, valid) in [
        ("ab", true),
        ("a_+=,.@-9", true),
        ("a..b", true),
        (max_name.as_str(), true),
        ("", false),
        (".", false),
        ("..", false),
        ("a/../b", false),
        ("a//b", false),
        ("a/.", false),
        ("a/b", false),
        ("a", false),
        ("bad name", false),
        ("bad\nname", false),
        (oversized_name.as_str(), false),
    ] {
        let canonical = format!("arn:gamja:sts::root:assumed-role/lambda-exec/{name}");
        let wire = format!("arn:aws:sts::000000000000:assumed-role/lambda-exec/{name}");
        let cached = signing_session(CANONICAL_ROLE, Some(name), Some(&wire));
        assert_eq!(cached.caller_arn().is_ok(), valid, "{name:?}");
        assert_eq!(cached.caller_identity_wire_arn().is_ok(), valid, "{name:?}");

        let before = auth
            .records
            .list(CREDENTIAL_PREFIX, None, 128)
            .unwrap()
            .keys;
        let issued = auth
            .assume_role_as_service(
                "lambda.amazonaws.com",
                AssumeRoleRequest {
                    role_arn: role,
                    role_session_name: name,
                    duration_seconds: Some(900),
                    ..AssumeRoleRequest::default()
                },
            )
            .await;
        if valid {
            let issued = issued.unwrap();
            assert_eq!(issued.assumed_role_arn, wire);
            let session = auth
                .signing_session(&issued.credentials.access_key_id)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(session.caller_arn().unwrap(), canonical);
            assert_eq!(session.caller_identity_wire_arn().unwrap(), wire);
            assert_eq!(parse_arn(&wire).unwrap().to_gamja_arn(), canonical);
        } else {
            assert!(
                matches!(issued, Err(model::Error::InvalidArgument(_))),
                "{name:?}"
            );
            // The shared persistence boundary must independently reject invalid identity
            // inputs, even if a caller bypasses its entry point preflight.
            let direct = auth
                .persist_issued_credentials(direct_issued(role, name))
                .await;
            assert!(
                matches!(direct, Err(model::Error::InvalidArgument(_))),
                "{name:?}"
            );
            assert_eq!(
                auth.records
                    .list(CREDENTIAL_PREFIX, None, 128)
                    .unwrap()
                    .keys,
                before
            );
        }
    }

    // Name and IAM role validate individually, but the complete session ARN exceeds
    // the canonical parser limit. Neither accessor nor persistence may accept it.
    let huge_role_name = "r".repeat(4050);
    let huge_role = format!("arn:gamja:iam::root:role/{huge_role_name}");
    let huge_session = format!("arn:gamja:sts::root:assumed-role/{huge_role_name}/{max_name}");
    assert!(parse_arn(&huge_role).is_ok());
    assert!(contracts::authz::validate_sts_session_name(&max_name).is_ok());
    assert!(parse_arn(&huge_session).is_err());
    let cached = signing_session(&huge_role, Some(&max_name), Some(&huge_session));
    assert!(cached.caller_arn().is_err());
    assert!(cached.caller_identity_wire_arn().is_err());
    let before = auth
        .records
        .list(CREDENTIAL_PREFIX, None, 128)
        .unwrap()
        .keys;
    let direct = auth
        .persist_issued_credentials(direct_issued(&huge_role, &max_name))
        .await;
    assert!(matches!(direct, Err(model::Error::InvalidArgument(_))));
    assert_eq!(
        auth.records
            .list(CREDENTIAL_PREFIX, None, 128)
            .unwrap()
            .keys,
        before
    );
}

#[tokio::test]
async fn role_invalidation_evicts_sessions_issued_from_all_four_role_arn_spellings() {
    let auth = Authority::new(mem_tables(), loopback_cfg()).await.unwrap();
    seed_lambda_role(&auth);

    let mut access_keys = Vec::with_capacity(ROLE_SPELLINGS.len());
    for spelling in ROLE_SPELLINGS {
        let assumed = auth
            .assume_role_as_service(
                "lambda.amazonaws.com",
                AssumeRoleRequest {
                    role_arn: spelling,
                    role_session_name: "inv-1",
                    duration_seconds: Some(900),
                    ..AssumeRoleRequest::default()
                },
            )
            .await
            .unwrap();
        // The AWS STS wire response still echoes the caller's requested partition.
        let partition = &spelling[..spelling.find(":iam::").unwrap()];
        assert!(
            assumed
                .assumed_role_arn
                .starts_with(&format!("{partition}:sts::")),
            "{spelling} -> {}",
            assumed.assumed_role_arn
        );
        check_wire_identity(&auth, &assumed.credentials, spelling).await;
        let access = assumed.credentials.access_key_id;
        let session = auth
            .signing_session(&access)
            .await
            .unwrap()
            .expect("issued session must resolve");
        assert_eq!(session.role_arn(), CANONICAL_ROLE, "{spelling}");
        assert_eq!(
            session.caller_arn().unwrap(),
            "arn:gamja:sts::root:assumed-role/lambda-exec/inv-1"
        );
        assert_eq!(
            session.caller_identity_wire_arn().unwrap(),
            assumed.assumed_role_arn
        );
        assert!(
            session
                .allows("s3:GetObject", "arn:gamja:s3:::allowed-bucket/a.txt")
                .unwrap(),
            "{spelling}"
        );
        assert!(
            auth.sts_cache.get(&access).is_some(),
            "{spelling} session must be cached before invalidation"
        );
        access_keys.push(access);
    }

    // Role update/deletion invalidates by the single canonical `RoleRecord::arn()` key.
    let record = auth
        .authz_store()
        .get_role("root", "lambda-exec")
        .unwrap()
        .unwrap();
    assert_eq!(record.arn(), CANONICAL_ROLE);
    auth.sts_cache.invalidate_role(&record.arn());

    for (spelling, access) in ROLE_SPELLINGS.iter().zip(&access_keys) {
        assert!(
            auth.sts_cache.get(access).is_none(),
            "{spelling} session survived canonical role invalidation"
        );
    }
}

async fn check_wire_identity(
    auth: &Authority,
    credentials: &crate::sts::TemporaryCredentials,
    requested: &str,
) {
    let body = b"Action=GetCallerIdentity&Version=2011-06-15";
    let headers = signed_sts_headers(
        &credentials.access_key_id,
        credentials.secret_access_key.expose_secret(),
        Some(&credentials.session_token),
        body,
    );
    let caller = auth
        .get_caller_identity_sigv4(crate::sigv4::SigV4Request {
            method: "POST",
            path: "/sts",
            query: "",
            headers: &headers,
            body,
        })
        .await
        .unwrap();
    let parsed = contracts::authz::parse_arn(requested).unwrap();
    assert_eq!(caller.account_id, parsed.account);
    assert_eq!(
        caller.arn,
        format!(
            "arn:{}:sts::{}:assumed-role/lambda-exec/inv-1",
            parsed.partition.as_str(),
            parsed.account
        )
    );
    assert_eq!(
        caller.user_id,
        format!("{}:inv-1", credentials.access_key_id)
    );
}

#[tokio::test]
async fn persisted_aws_and_gamja_sessions_retain_identity_and_restrictions() {
    let tables = mem_tables();
    let authority = Authority::new(tables.clone(), loopback_cfg())
        .await
        .unwrap();
    seed_lambda_role(&authority);
    let mut credentials = Vec::new();
    for spelling in ROLE_SPELLINGS {
        let assumed = authority
            .assume_role_as_service(
                "lambda.amazonaws.com",
                AssumeRoleRequest {
                    role_arn: spelling,
                    role_session_name: "inv-1",
                    duration_seconds: Some(900),
                    policy_json: Some(r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::allowed-bucket/one"}]}"#),
                    ..AssumeRoleRequest::default()
                },
            )
            .await
            .unwrap();
        let key = crate::sts::key(&assumed.credentials.access_key_id).unwrap();
        let raw = authority.records.load(&key).unwrap().unwrap();
        credentials.push((assumed.credentials, raw));
    }
    drop(authority);

    for auth in [
        Authority::open_readonly(tables.clone(), loopback_cfg())
            .await
            .unwrap(),
        Authority::new(tables.clone(), loopback_cfg())
            .await
            .unwrap(),
    ] {
        for (spelling, (creds, original)) in ROLE_SPELLINGS.iter().zip(&credentials) {
            check_wire_identity(&auth, creds, spelling).await;
            let session = auth
                .signing_session(&creds.access_key_id)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(session.role_arn(), CANONICAL_ROLE);
            assert_eq!(session.credential.principal, creds.principal);
            assert!(
                session
                    .allows("s3:GetObject", "arn:aws:s3:::allowed-bucket/one")
                    .unwrap()
            );
            assert!(
                !session
                    .allows("s3:GetObject", "arn:aws:s3:::allowed-bucket/two")
                    .unwrap()
            );
            let key = crate::sts::key(&creds.access_key_id).unwrap();
            assert_eq!(&auth.records.load(&key).unwrap().unwrap(), original);
            assert!(auth.sts_cache.get(&creds.access_key_id).is_some());
        }
        auth.sts_cache.invalidate_role(CANONICAL_ROLE);
        for (creds, _) in &credentials {
            assert!(auth.sts_cache.get(&creds.access_key_id).is_none());
        }
    }

    let access = &credentials[0].0.access_key_id;
    let writer = Authority::new(tables.clone(), loopback_cfg())
        .await
        .unwrap();
    writer.commit_sts_session_revocation(access).await.unwrap();
    drop(writer);
    let reopened = Authority::new(tables, loopback_cfg()).await.unwrap();
    assert!(reopened.signing_session(access).await.unwrap().is_none());
    assert!(reopened.lookup(access).await.unwrap().is_none());
}

#[tokio::test]
async fn malformed_sts_identity_fails_closed_without_writeback() {
    let tables = mem_tables();
    let auth = Authority::new(tables.clone(), loopback_cfg())
        .await
        .unwrap();
    seed_lambda_role(&auth);
    let creds = auth
        .assume_role_as_service(
            "lambda.amazonaws.com",
            AssumeRoleRequest {
                role_arn: ROLE_SPELLINGS[0],
                role_session_name: "inv-1",
                duration_seconds: Some(900),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .credentials;
    let access = &creds.access_key_id;
    let key = crate::sts::key(access).unwrap();
    let original = auth.records.load(&key).unwrap().unwrap();
    drop(auth);
    let scim_user = crate::scim::ScimUserRecord {
        id: "alice".into(),
        external_id: None,
        user_name: "alice".into(),
        display_name: None,
        email: None,
        active: false,
        groups: Vec::new(),
        roles: Vec::new(),
        revocation_gen: 0,
        updated_at: 1,
    };
    for field in [
        "wire_role",
        "principal_id",
        "account",
        "partition",
        "principal",
        "role_arn",
    ] {
        let mut row: serde_json::Value = serde_json::from_slice(&original).unwrap();
        match field {
            "account" => row["wire_role"]["account"] = "other".into(),
            "partition" => row["wire_role"]["partition"] = "unknown".into(),
            "principal" => row["principal_id"] = "wrong".into(),
            "role_arn" => row["role_arn"] = ROLE_SPELLINGS[0].into(),
            _ => {
                row.as_object_mut().unwrap().remove(field).unwrap();
            }
        }
        let bytes = serde_json::to_vec(&row).unwrap();
        let writer = Authority::new(tables.clone(), loopback_cfg())
            .await
            .unwrap();
        writer.records.save(&key, &bytes).unwrap();
        drop(writer);
        let auth = Authority::new(tables.clone(), loopback_cfg())
            .await
            .unwrap();
        assert!(
            matches!(
                auth.signing_session(access).await,
                Err(model::Error::Corruption(_))
            ),
            "{field}"
        );
        assert!(
            matches!(auth.issued(access).await, Err(model::Error::Corruption(_))),
            "{field}"
        );
        assert!(
            matches!(
                auth.revoke_service_sts_credential("lambda.amazonaws.com", access)
                    .await,
                Err(model::Error::Corruption(_))
            ),
            "{field}"
        );
        assert!(matches!(
            auth.commit_sts_session_revocation(access).await,
            Err(model::Error::Corruption(_))
        ));
        assert!(matches!(
            auth.revoke_sts_access_key_internal(access).await,
            Err(model::Error::Corruption(_))
        ));
        assert!(matches!(
            auth.revoke_sts_sessions_for_user("issuer", "root", "alice"),
            Err(model::Error::Corruption(_))
        ));
        assert!(matches!(
            auth.revoke_sts_for_scim_user(&scim_user).await,
            Err(model::Error::Corruption(_))
        ));
        assert_eq!(auth.records.load(&key).unwrap().unwrap(), bytes);
    }
}

#[tokio::test]
async fn persisted_sts_record_at_previous_size_ceiling_survives_restart() {
    const PREVIOUS_MAX_RECORD: usize = 60 * 1024;
    let tables = mem_tables();
    let authority = Authority::new(tables.clone(), loopback_cfg())
        .await
        .unwrap();
    seed_lambda_role(&authority);
    let assumed = authority
        .assume_role_as_service(
            "lambda.amazonaws.com",
            AssumeRoleRequest {
                role_arn: ROLE_SPELLINGS[0],
                role_session_name: "inv-1",
                duration_seconds: Some(900),
                ..AssumeRoleRequest::default()
            },
        )
        .await
        .unwrap();
    let key = crate::sts::key(&assumed.credentials.access_key_id).unwrap();
    let raw = authority.records.load(&key).unwrap().unwrap();
    let mut row: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    // Fill the historical record budget using valid bounded individual claims.
    'fill: for group in 0..8 {
        for count in 0..8 {
            let name = format!("claim-{group}");
            let entry = row["identity"]["claims"]
                .as_object_mut()
                .unwrap()
                .entry(name.clone())
                .or_insert_with(|| serde_json::json!([]));
            entry
                .as_array_mut()
                .unwrap()
                .push(serde_json::Value::String("x".repeat(1024)));
            let len = serde_json::to_vec(&row).unwrap().len();
            if len >= PREVIOUS_MAX_RECORD {
                let excess = len - PREVIOUS_MAX_RECORD;
                assert!(excess < 1024);
                row["identity"]["claims"][name][count] =
                    serde_json::Value::String("x".repeat(1024 - excess));
                break 'fill;
            }
        }
    }
    let raw = serde_json::to_vec(&row).unwrap();
    assert_eq!(raw.len(), PREVIOUS_MAX_RECORD);
    let issued: crate::sts::Issued = serde_json::from_slice(&raw).unwrap();
    issued.identity.validate().unwrap();
    authority.records.save(&key, &raw).unwrap();
    drop(authority);
    let reopened = Authority::new(tables, loopback_cfg()).await.unwrap();
    let new_raw = reopened.records.load(&key).unwrap().unwrap();
    assert_eq!(new_raw, raw);
    check_wire_identity(&reopened, &assumed.credentials, ROLE_SPELLINGS[0]).await;
    let session = reopened
        .signing_session(&assumed.credentials.access_key_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(session.role_arn(), CANONICAL_ROLE);
}
