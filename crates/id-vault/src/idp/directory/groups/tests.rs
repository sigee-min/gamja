use super::*;
use std::sync::Arc;

#[tokio::test]
async fn group_create_preserves_populated_group_and_membership() -> Result<()> {
    let h = crate::tests::open_test_vault(Arc::new(crate::crypto::StaticAutoUnseal::from_bytes(
        [21; 32],
    )))
    .await?;
    let dir = &h.svc.dir;
    let table = dir.store.ids.idp_directory;
    dir.ensure_lookup_index_ready()?;
    let pk = "GROUP#acme#ops".to_owned();
    let original = GroupRecord {
        membership_id: Some(new_membership_id()?),
        tenant: "acme".into(),
        group_name: "ops".into(),
        principal_tags: BTreeMap::from([("team".into(), "ops".into())]),
        created_at_ms: 100,
        updated_at_ms: 200,
        scim_members: vec![],
        group_id: Some("g-42".into()),
        external_id: Some("external-42".into()),
    };
    dir.store
        .put_json_if_absent(table, &pk, SK_META, &original, |_| {})?;
    dir.create_user(
        &serde_json::from_value(
            serde_json::json!({"tenant":"acme","user_id":"alice","email":"a@example.com"}),
        )
        .unwrap(),
    )?;
    let membership = dir.add_group_membership("acme", "alice", "ops", None)?;
    let replacement = BTreeMap::from([("team".into(), "admin".into())]);
    let err = dir
        .create_group("acme", "ops", replacement.clone())
        .unwrap_err();
    assert!(matches!(err, Error::Conflict(_)));
    assert_eq!(crate::http::status_for_error(&err).as_u16(), 409);
    dir.create_group("other", "ops", replacement)?;
    assert_eq!(
        dir.store.get_json::<GroupRecord>(table, &pk, SK_META)?,
        Some(original.clone())
    );
    assert_eq!(
        dir.store.get_json::<GroupMembership>(
            table,
            &format!("{PK_MEMBER_PREFIX}acme#alice"),
            "ops"
        )?,
        Some(membership)
    );
    assert_eq!(
        dir.effective_groups_and_tags("acme", "alice")?,
        (vec!["ops".into()], original.principal_tags)
    );
    Ok(())
}

#[tokio::test]
async fn group_create_concurrent_requests_store_only_the_winner() -> Result<()> {
    let h = crate::tests::open_test_vault(Arc::new(crate::crypto::StaticAutoUnseal::from_bytes(
        [22; 32],
    )))
    .await?;
    let dir = &h.svc.dir;
    let start = std::sync::Barrier::new(2);
    let create = |team: &str| {
        let tags = BTreeMap::from([("team".into(), team.into())]);
        start.wait();
        dir.create_group("acme", "ops", tags)
    };
    let results = std::thread::scope(|scope| {
        let first = scope.spawn(|| create("blue"));
        let second = create("green");
        (first.join().unwrap(), second)
    });
    let winner = match results {
        (Ok(group), Err(Error::Conflict(_))) | (Err(Error::Conflict(_)), Ok(group)) => group,
        other => panic!("expected one create and one conflict, got {other:?}"),
    };
    let pk = "GROUP#acme#ops".to_owned();
    assert_eq!(
        dir.store
            .get_json::<GroupRecord>(dir.store.ids.idp_directory, &pk, SK_META)?,
        Some(winner)
    );
    Ok(())
}

#[tokio::test]
async fn scim_rows_require_status_and_keep_private_fields_and_members_across_writers() -> Result<()>
{
    use contracts::table::ConditionExpr;
    use http_body_util::BodyExt;
    use serde_json::{Value, json};

    const TOKEN: &str = "shared-directory-regression-token";
    let h = crate::tests::open_test_vault_with_auth(
        Arc::new(crate::crypto::StaticAutoUnseal::from_bytes([23; 32])),
        |cfg| {
            cfg.providers.scim = auth::ScimConfig {
                enabled: true,
                static_bearer_token: Some(zeroize::Zeroizing::new(TOKEN.into())),
                ..auth::ScimConfig::new()
            }
        },
    )
    .await?;
    let dir = &h.svc.dir;
    let table = dir.store.ids.idp_directory;
    dir.ensure_lookup_index_ready()?;
    let group = "GROUP#root#ops";
    let user = "USER#root#alice";
    let group_payload = json!({
        "tenant":"root", "group_name":"ops", "principal_tags":{"team":"green"},
        "created_at_ms":1, "updated_at_ms":1,
        "scim_members":[{"value":"alice","display":null}]
    });
    let mut bad_group = group_payload.clone();
    bad_group["future_private"] = json!("opaque");
    assert!(serde_json::from_value::<GroupRecord>(bad_group).is_err());
    dir.store
        .put_json_if_absent(table, group, SK_META, &group_payload, |_| {})?;
    let mut alice = json!({
        "user_id":"alice", "tenant":"root", "password_hash":"sensitive",
        "email_verified_at_ms":1, "passkeys":[], "principal_tags":{}, "transitive_tag_keys":[],
        "created_at_ms":1, "updated_at_ms":1, "revocation_gen":0,
        "email":"old@example.test", "email_verified":true
    });
    let mut bad_user = alice.clone();
    bad_user["status"] = json!("active");
    bad_user["future_private"] = json!("opaque");
    assert!(serde_json::from_value::<UserRecord>(bad_user).is_err());
    dir.store
        .put_json_if_absent(table, user, SK_META, &alice, |_| {})?;
    let mut actions = Vec::new();
    auth::scim::append_scim_lookup_actions(
        table,
        "alice",
        &auth::scim::scim_lookup_pks_for("root", "alice", None, None, "old@example.test"),
        &Default::default(),
        &mut actions,
    )?;
    dir.store.table.transact_write(&TransactWriteReq {
        items: actions,
        client_request_token: None,
    })?;
    let patch = async |path: &str, field: &str, value: Value| {
        let request = hyper::Request::patch(format!("/scim/v2/{path}"))
            .header("authorization", format!("Bearer {TOKEN}"))
            .header("content-type", "application/scim+json")
            .body(http_body_util::Full::new(bytes::Bytes::from(
                json!({
                    "schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
                    "Operations":[{"op":"replace","path":field,"value":value}]
                })
                .to_string(),
            )))
            .unwrap();
        h.svc
            .authority
            .handle_buffered_http_request(
                request,
                auth::http::front_door::FrontDoorTransport::direct_plaintext(
                    std::net::Ipv4Addr::LOCALHOST.into(),
                ),
            )
            .await
    };
    let before = dir.store.get_item(table, user, SK_META)?.unwrap();
    let denied = patch("Users/alice", "displayName", json!("Alice")).await;
    assert_eq!(denied.status(), http::StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(dir.store.get_item(table, user, SK_META)?, Some(before));

    alice["status"] = json!("active");
    dir.store.put_json(table, user, SK_META, &alice, |_| {})?;
    let scim = async |path: &str, field: &str, value: Value| {
        let response = patch(path, field, value).await;
        assert_eq!(response.status(), http::StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let view: Value = serde_json::from_slice(&body).unwrap();
        for field in ["membership_id", "principal_tags", "password_hash"] {
            assert!(view.get(field).is_none());
        }
        view
    };
    assert!(dir.get_user("other", "alice")?.is_none());
    assert_eq!(
        scim("Users/alice", "displayName", json!("Alice")).await["active"],
        true
    );
    let updated = dir.update_user_cas("root", "alice", |u| {
        u.email = "next@example.test".into();
        Ok(())
    })?;
    assert!(!updated.email_verified);
    assert_eq!(updated.display_name.as_deref(), Some("Alice"));
    assert!(
        dir.store
            .get_item(table, "SCIM_LOOKUP#EMAIL#old@example.test", "alice")?
            .is_none()
    );
    assert!(
        dir.store
            .get_item(table, "SCIM_LOOKUP#EMAIL#next@example.test", "alice")?
            .is_some()
    );

    scim(
        "Groups/ops",
        "members",
        json!([{"value":"bob","display":"Bob"}]),
    )
    .await;
    let before = dir.store.get_item(table, group, SK_META)?.unwrap();
    dir.add_group_membership("root", "alice", "ops", None)?;
    let bound = dir
        .store
        .get_json::<GroupRecord>(table, group, SK_META)?
        .unwrap();
    assert!(bound.membership_id.is_some());
    assert_eq!(bound.scim_members[0].value, "bob");
    assert_eq!(
        dir.effective_groups_and_tags("root", "alice")?.1["team"],
        "green"
    );
    let stale = ConditionExpr {
        expression: "rev = :expected_rev".into(),
        expr_attr_names: BTreeMap::new(),
        expr_attr_values: BTreeMap::from([(":expected_rev".into(), before["rev"].clone())]),
    };
    assert!(matches!(
        dir.store
            .put_json_if(table, group, SK_META, &bound, stale, |_| {}),
        Err(Error::Conflict(_))
    ));
    let view = scim("Groups/ops", "displayName", json!("renamed")).await;
    assert_eq!(view["members"][0]["value"], "bob");
    let item = dir.store.get_item(table, group, SK_META)?.unwrap();
    assert_eq!(item["entity_sk"], AttributeValue::S("root#ops".into()));
    assert_eq!(
        item["gsi_tenant_group_pk"],
        AttributeValue::S("root#renamed".into())
    );
    let edited: GroupRecord = decode_payload(&item)?;
    assert_eq!(edited.membership_id, bound.membership_id);
    assert_eq!(edited.principal_tags, bound.principal_tags);

    scim("Users/alice", "active", json!(false)).await;
    let row = dir.get_user("root", "alice")?.unwrap();
    assert_eq!(row.revocation_gen, 1);
    assert_eq!(row.status, UserStatus::Suspended);
    assert!(row.password_hash.as_deref() == Some("sensitive"));
    assert!(row.membership_id.is_some());
    Ok(())
}
