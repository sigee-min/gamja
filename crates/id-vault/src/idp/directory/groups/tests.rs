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
    let pk = format!("{PK_GROUP_PREFIX}acme#ops");
    let original = GroupRecord {
        membership_id: Some(new_membership_id()?),
        tenant: "acme".into(),
        group_name: "ops".into(),
        principal_tags: BTreeMap::from([("team".into(), "ops".into())]),
        created_at_ms: 100,
        updated_at_ms: 200,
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
    let pk = format!("{PK_GROUP_PREFIX}acme#ops");
    assert_eq!(
        dir.store
            .get_json::<GroupRecord>(dir.store.ids.idp_directory, &pk, SK_META)?,
        Some(winner)
    );
    Ok(())
}
