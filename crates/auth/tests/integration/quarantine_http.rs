#![allow(clippy::unwrap_used, clippy::expect_used)]
use crate::common;
use auth::{Authority, test_support::MockOidcIdp};
use common::{free_addr, loopback_cfg, mem_tables, seed_role};
use contracts::{QUARANTINED_MSG, security_shield::QuarantinedPrincipal};
use model::Result;
use serde_json::json;

#[tokio::test]
async fn wait_free_arcswap_quarantine_blocks_writes_and_sts_and_allows_unquarantine() -> Result<()>
{
    let idp = MockOidcIdp::builder()
        .subject("mallory")
        .groups(&["devs"])
        .audience("gamja-console")
        .start()
        .await;
    let (_, origin) = free_addr();
    let role_arn = "arn:aws:iam::gamja:role/dev-rw";
    let mut cfg = loopback_cfg(&origin, None);
    cfg.providers.oidc = Some(idp.oidc_config());

    let auth = Authority::new(mem_tables(), cfg).await?;
    auth.publish_registration(0, &auth.active_external_auth())
        .await?;
    seed_role(
        &auth,
        "gamja",
        "dev-rw",
        &json!({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": "*",
                "Action": "sts:AssumeRoleWithWebIdentity",
                "Condition": {
                    "StringEquals": {
                        "gamja:issuer": idp.issuer,
                        "gamja:sub": "mallory"
                    }
                }
            }]
        })
        .to_string(),
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:*","webdav:*"],"Resource":"*"}]}"#,
        false,
    );

    // Before quarantine: STS + SigV4 succeed.
    let jwt = idp.sign_token_for("mallory", "gamja-console", &["devs"]);
    let (identity, token_exp) = auth.verify_external_workload_token(&jwt).await?;
    let creds = auth
        .issue_verified_web_identity(auth::sts::VerifiedWebIdentityInput {
            identity,
            token_exp,
            email_verified: None,
            role_arn,
            session_name: "s1",
            duration_seconds: Some(3600),
            session_policy_json: None,
            tags: &[],
            transitive_tag_keys: &[],
            source_identity: None,
        })
        .await?
        .credentials;
    assert!(auth::sts::is_sts_access_key(&creds.access_key_id));
    let sig = auth.signing_session(&creds.access_key_id).await?.unwrap();
    assert!(sig.allows("s3:PutObject", "arn:aws:s3:::finance/doc.csv")?);

    // Quarantine `mallory` -> SigV4 writes and STS blocked; reads allowed until block_reads=true.
    auth.quarantine_principal(QuarantinedPrincipal {
        target: contracts::security_shield::QuarantineTarget {
            principal_id: "mallory".into(),
            reason: "ransomware".into(),
            worm_lock_id: Some("worm-42".into()),
        },
        incident_id: "inc-42".into(),
        quarantined_at_ms: 2_000_000,
        quarantined_by: "shield".into(),
    })?;
    assert!(
        auth.is_quarantined("mallory")
            && auth.list_quarantined().len() == 1
            && sig.is_quarantined()
    );
    assert!(
        !sig.allows("s3:PutObject", "arn:aws:s3:::finance/doc.csv")?
            && !sig.allows("s3:DeleteObject", "arn:aws:s3:::finance/doc.csv")?
    );
    assert!(
        sig.allows("s3:GetObject", "arn:aws:s3:::finance/doc.csv")?
            && sig.allows("s3:ListBucket", "arn:aws:s3:::finance")?
    );
    assert!(
        auth.check_sigv4_allowed("mallory", "s3:PutObject").is_err()
            && auth.check_sigv4_allowed("mallory", "s3:GetObject").is_ok()
    );

    let (identity2, token_exp2) = auth.verify_external_workload_token(&jwt).await?;
    let sts_blk = auth
        .issue_verified_web_identity(auth::sts::VerifiedWebIdentityInput {
            identity: identity2,
            token_exp: token_exp2,
            email_verified: None,
            role_arn,
            session_name: "s2",
            duration_seconds: Some(3600),
            session_policy_json: None,
            tags: &[],
            transitive_tag_keys: &[],
            source_identity: None,
        })
        .await;
    assert!(
        sts_blk
            .as_ref()
            .is_err_and(|err| err.to_string().contains(QUARANTINED_MSG)),
        "expected quarantine error on STS, got {sts_blk:?}"
    );

    auth.set_quarantine_block_reads(true);
    assert!(!sig.allows("s3:GetObject", "arn:aws:s3:::finance/doc.csv")?);

    // Unquarantine immediately restores writes.
    assert!(auth.unquarantine_principal("mallory").is_some() && !auth.is_quarantined("mallory"));
    assert!(sig.allows("s3:PutObject", "arn:aws:s3:::finance/doc.csv")?);
    Ok(())
}
