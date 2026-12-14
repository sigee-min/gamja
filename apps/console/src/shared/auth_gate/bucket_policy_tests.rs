use super::*;
use auth::authz::UpsertResourcePolicyInput;
use contracts::{authz::Arn, iam_actions::s3};

const BUCKET: &str = "console-policy";

async fn fixture() -> Result<(std::sync::Arc<Authority>, ConsoleHttpAuth, Principal)> {
    let authority = crate::user_ops::tests::test_user_ops(None).await.authority;
    ensure_root_admin_role(&authority).await?;
    let session = authority
        .local_login(
            std::net::Ipv4Addr::LOCALHOST.into(),
            "admin",
            zeroize::Zeroizing::new("Admin-Test-Pass-1234!".into()),
        )
        .await?;
    let caller = ConsoleHttpAuth {
        principal: session.principal,
        cookie: session.cookie,
        csrf_token: session.csrf_token,
        signing_access_key: None,
        signing_credential: None,
        authz_principal: None,
    };
    let store = authority.authz_store();
    store.record_bucket_owner(BUCKET, "root", "1:1")?;
    store.put_resource_policy(&ActorAuthority::root(), UpsertResourcePolicyInput {
        bucket: BUCKET.into(),
        authoring_namespace: "root".into(),
        policy_json: serde_json::json!({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow", "Principal": {"Gamja": "root"},
                "Action": [s3::LIST_BUCKET, s3::GET_OBJECT],
                "Resource": [Arn::s3_bucket(BUCKET).to_gamja_arn(), Arn::s3_object(BUCKET, "*").to_gamja_arn()]
            }]
        }).to_string(),
    })?;
    authority.sync_authz_epoch()?;
    let principal = authority
        .console_action_principal(&caller.cookie, &caller.csrf_token, console_role(&caller))
        .await?;
    Ok((authority, caller, principal))
}

#[tokio::test]
async fn console_and_session_checks_require_active_owner_even_after_cache_fill() {
    let (authority, cookie, principal) = fixture().await.unwrap();
    let direct = ConsoleHttpAuth {
        authz_principal: Some(principal),
        ..cookie.clone()
    };
    let checks = vec![
        (
            s3::LIST_BUCKET.to_owned(),
            Arn::s3_bucket(BUCKET).to_gamja_arn(),
        ),
        (
            s3::GET_OBJECT.to_owned(),
            Arn::s3_object(BUCKET, "key").to_gamja_arn(),
        ),
    ];
    for caller in [&cookie, &direct] {
        require_ordered(&authority, caller, checks.clone(), "denied")
            .await
            .unwrap();
        assert_eq!(
            authorize_batch(&authority, caller, &checks).await.unwrap(),
            [true, true]
        );
    }
    // Deleting hides the active instance while the policy and epochs remain intact.
    authority
        .authz_store()
        .mark_bucket_owner_deleting(BUCKET, "1:1", None)
        .unwrap()
        .unwrap();
    for caller in [&cookie, &direct] {
        assert!(matches!(
            require_ordered(&authority, caller, checks.clone(), "denied").await,
            Err(UserApiError::Core(Error::Unauthorized))
        ));
        assert!(matches!(
            authorize_batch(&authority, caller, &checks).await,
            Err(UserApiError::Core(Error::Unauthorized))
        ));
    }
}

#[tokio::test]
async fn stale_control_plane_binding_denies_authorization_and_capabilities() {
    let (authority, _, principal) = fixture().await.unwrap();
    let authorizer = authority.authorizer();
    let resource = Arn::s3_object(BUCKET, "key").to_gamja_arn();
    let mut req = authorizer
        .control_plane_request(s3::GET_OBJECT, &resource)
        .unwrap();
    assert!(authorizer.authorize(&principal, &req).unwrap().is_allow());
    // Simulate a stale instance at the boundary between binding and evaluation.
    req.bucket_instance.as_mut().unwrap().revision += 1;
    assert!(matches!(
        authorizer.authorize(&principal, &req),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        authorizer.capabilities(&principal, &[req]),
        Err(Error::Unauthorized)
    ));
}
