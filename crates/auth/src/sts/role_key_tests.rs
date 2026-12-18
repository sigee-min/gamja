//! Observable STS role-key canonicalization, validation, invalidation, persistence, and
//! fail-closed corruption contracts.

use super::AssumeRoleRequest;
use crate::{
    Authority,
    authz::{ActorAuthority, UpsertNamespaceInput, UpsertRoleInput},
    identity::{Identity, IdentityProvider},
    sts::{Issued, token::CREDENTIAL_PREFIX},
    test_support::{loopback_cfg, mem_tables, signed_sts_headers},
};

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
async fn sts_issuance_and_persistence_enforce_session_name_and_arn_limits() {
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
        (max_name.as_str(), true),
        ("", false),
        ("..", false),
        ("a/../b", false),
        ("a/b", false),
        ("a", false),
        ("bad name", false),
        (oversized_name.as_str(), false),
    ] {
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
            let session = auth
                .signing_session(&issued.credentials.access_key_id)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                session.caller_arn().unwrap(),
                format!("arn:gamja:sts::root:assumed-role/lambda-exec/{name}")
            );
            assert_eq!(
                session.caller_identity_wire_arn().unwrap(),
                issued.assumed_role_arn
            );
        } else {
            assert!(
                matches!(issued, Err(model::Error::InvalidArgument(_))),
                "{name:?}"
            );
            assert!(matches!(
                auth.persist_issued_credentials(direct_issued(role, name))
                    .await,
                Err(model::Error::InvalidArgument(_))
            ));
            assert_eq!(
                auth.records
                    .list(CREDENTIAL_PREFIX, None, 128)
                    .unwrap()
                    .keys,
                before
            );
        }
    }

    // Complete session ARN exceeding the canonical parser limit fails closed at persistence.
    let huge_role = format!("arn:gamja:iam::root:role/{}", "r".repeat(4050));
    let before = auth
        .records
        .list(CREDENTIAL_PREFIX, None, 128)
        .unwrap()
        .keys;
    assert!(matches!(
        auth.persist_issued_credentials(direct_issued(&huge_role, &max_name))
            .await,
        Err(model::Error::InvalidArgument(_))
    ));
    assert_eq!(
        auth.records
            .list(CREDENTIAL_PREFIX, None, 128)
            .unwrap()
            .keys,
        before
    );
}

#[tokio::test]
async fn role_spellings_persist_evict_canonically_and_revoke_across_restart() {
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
            assert!(
                session
                    .allows("s3:GetObject", "arn:gamja:s3:::allowed-bucket/one")
                    .unwrap()
            );
            assert!(
                !session
                    .allows("s3:GetObject", "arn:gamja:s3:::allowed-bucket/two")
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
        assert!(matches!(
            auth.commit_sts_session_revocation(access).await,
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
    let mut row: serde_json::Value =
        serde_json::from_slice(&authority.records.load(&key).unwrap().unwrap()).unwrap();
    'fill: for group in 0..8 {
        for count in 0..8 {
            let name = format!("claim-{group}");
            row["identity"]["claims"]
                .as_object_mut()
                .unwrap()
                .entry(name.clone())
                .or_insert_with(|| serde_json::json!([]))
                .as_array_mut()
                .unwrap()
                .push(serde_json::Value::String("x".repeat(1024)));
            let len = serde_json::to_vec(&row).unwrap().len();
            if len >= PREVIOUS_MAX_RECORD {
                row["identity"]["claims"][name][count] =
                    serde_json::Value::String("x".repeat(1024 - (len - PREVIOUS_MAX_RECORD)));
                break 'fill;
            }
        }
    }
    let raw = serde_json::to_vec(&row).unwrap();
    assert_eq!(raw.len(), PREVIOUS_MAX_RECORD);
    authority.records.save(&key, &raw).unwrap();
    drop(authority);

    let reopened = Authority::new(tables, loopback_cfg()).await.unwrap();
    assert_eq!(reopened.records.load(&key).unwrap().unwrap(), raw);
    check_wire_identity(&reopened, &assumed.credentials, ROLE_SPELLINGS[0]).await;
    assert_eq!(
        reopened
            .signing_session(&assumed.credentials.access_key_id)
            .await
            .unwrap()
            .unwrap()
            .role_arn(),
        CANONICAL_ROLE
    );
}
