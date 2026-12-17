#![allow(clippy::unwrap_used)]

use super::*;
use crate::test_support::CountingMemTable;
use contracts::table::TablePort;
use std::sync::{Arc, atomic::Ordering};

fn user(id: &str, name: &str) -> ScimUserRecord {
    ScimUserRecord {
        id: id.into(),
        user_name: name.into(),
        external_id: None,
        display_name: None,
        email: None,
        active: true,
        groups: Vec::new(),
        roles: Vec::new(),
        revocation_gen: 0,
        updated_at: 1,
    }
}

fn group(id: &str, name: &str) -> ScimGroupRecord {
    ScimGroupRecord {
        id: id.into(),
        display_name: name.into(),
        external_id: None,
        members: Vec::new(),
        updated_at: 1,
    }
}

fn fixture() -> (Arc<CountingMemTable>, IdpDirectoryStore) {
    let table = Arc::new(CountingMemTable::default());
    let store = IdpDirectoryStore::new(table.into_client());
    store.table_id().unwrap();
    (table, store)
}

fn counted<T>(table: &CountingMemTable, queries: usize, op: impl FnOnce() -> T) -> T {
    let before = table.query_calls.load(Ordering::Acquire);
    let result = op();
    assert_eq!(table.query_calls.load(Ordering::Acquire) - before, queries);
    assert_eq!(table.scan_calls.load(Ordering::Acquire), 0);
    result
}

#[test]
fn conditional_create_and_write_failure_do_not_overwrite_or_publish_records() {
    let (table, store) = fixture();
    assert!(
        counted(&table, 1, || {
            store.create_user("alice", 2, || Ok(user("u1", "alice")))
        })
        .unwrap()
        .is_some()
    );
    assert!(counted(&table, 1, || store.create_group(&group("g1", "team"), 2)).unwrap());

    // Different IDs with duplicate names must not run build or reach the conditional write,
    // even while there is still capacity.
    table.fail_next_write.store(true, Ordering::Release);
    assert!(
        counted(&table, 1, || {
            store.create_user("alice", 2, || {
                Err(Error::InvalidArgument(
                    "should not run for duplicate".into(),
                ))
            })
        })
        .unwrap()
        .is_none()
    );
    assert!(!counted(&table, 1, || store.create_group(&group("g2", "team"), 2)).unwrap());
    assert!(table.fail_next_write.swap(false, Ordering::AcqRel));

    // Distinct names but an identical primary key must exercise the conditional put.
    assert!(matches!(
        counted(&table, 1, || {
            store.create_user("bob", 2, || Ok(user("u1", "bob")))
        }),
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        counted(&table, 1, || store.create_group(&group("g1", "other"), 2)),
        Err(Error::Conflict(_))
    ));
    assert_eq!(store.get_user("u1").unwrap().unwrap().0.user_name, "alice");
    assert_eq!(
        store.get_group("g1").unwrap().unwrap().0.display_name,
        "team"
    );

    table.fail_next_write.store(true, Ordering::Release);
    assert!(matches!(
        counted(&table, 1, || {
            store.create_user("bob", 2, || Ok(user("u2", "bob")))
        }),
        Err(Error::Backend(_))
    ));
    assert!(store.get_user("u2").unwrap().is_none());
    table.fail_next_write.store(true, Ordering::Release);
    assert!(matches!(
        counted(&table, 1, || store.create_group(&group("g2", "other"), 2)),
        Err(Error::Backend(_))
    ));
    assert!(store.get_group("g2").unwrap().is_none());

    assert!(
        counted(&table, 1, || {
            store.create_user("bob", 2, || Ok(user("u2", "bob")))
        })
        .unwrap()
        .is_some()
    );
    assert!(counted(&table, 1, || store.create_group(&group("g2", "other"), 2)).unwrap());
}

#[test]
fn paginated_create_retains_duplicate_precedence_and_exact_quota() {
    let (table, store) = fixture();
    // Seed two index pages directly; no repeated preflight queries during setup.
    for i in 0..257 {
        let id = format!("{i:04}");
        let u = user(&id, &format!("user-{id}"));
        let g = group(&id, &format!("group-{id}"));
        store
            .put_user_row(&IdpUserRow::from_scim(&u, None).unwrap(), None)
            .unwrap();
        store
            .put_group_row(
                &id,
                &IdpGroupRow::from_scim(&g, None),
                Some(absent_condition()),
            )
            .unwrap();
    }

    // A duplicate on the second page still returns uniqueness even if the
    // quota was lowered below the existing directory size.
    assert!(
        counted(&table, 2, || {
            store.create_user("user-0256", 1, || Ok(user("new", "user-0256")))
        })
        .unwrap()
        .is_none()
    );
    assert!(
        !counted(&table, 2, || store
            .create_group(&group("new", "group-0256"), 1))
        .unwrap()
    );
    // Validation errors for a non-duplicate precede quota exhaustion.
    assert!(matches!(
        counted(&table, 2, || {
            store.create_user("new-user", 257, || {
                Err(Error::InvalidArgument("invalid SCIM string field".into()))
            })
        }),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        counted(&table, 2, || {
            store.create_user("new-user", 257, || Ok(user("new", "new-user")))
        }),
        Err(Error::ResourceExhausted(_))
    ));
    assert!(matches!(
        counted(&table, 2, || store
            .create_group(&group("new", "new-group"), 257)),
        Err(Error::ResourceExhausted(_))
    ));
    assert!(store.get_user("new").unwrap().is_none());
    assert!(store.get_group("new").unwrap().is_none());

    assert!(
        counted(&table, 2, || {
            store.create_user("new-user", 258, || Ok(user("new", "new-user")))
        })
        .unwrap()
        .is_some()
    );
    assert!(
        counted(&table, 2, || store
            .create_group(&group("new", "new-group"), 258))
        .unwrap()
    );
}

#[cfg(feature = "scim-admin")]
#[tokio::test]
async fn http_creates_query_each_directory_only_once_and_preserve_outcomes() {
    use crate::{
        Authority, ScimConfig, http::front_door::FrontDoorTransport, test_support::loopback_cfg,
    };
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};
    use hyper::Request;
    use serde_json::{Value, json};
    use std::net::{IpAddr, Ipv4Addr};

    const TOKEN: &str = "test-static-scim-bearer";
    let table = Arc::new(CountingMemTable::default());
    let mut cfg = loopback_cfg();
    cfg.providers.scim = ScimConfig {
        enabled: true,
        static_bearer_token: Some(zeroize::Zeroizing::new(TOKEN.into())),
        max_users: 2,
        max_groups: 2,
        ..ScimConfig::new()
    };
    let auth = Authority::new(table.into_client(), cfg).await.unwrap();
    auth.idp_directory.table_id().unwrap();

    let post = async |resource: &str, body: Value, status: u16, queries: usize| {
        let before = table.query_calls.load(Ordering::Acquire);
        let request = Request::post(format!("/scim/v2/{resource}"))
            .header("authorization", format!("Bearer {TOKEN}"))
            .header("content-type", "application/scim+json")
            .body(Full::new(Bytes::from(serde_json::to_vec(&body).unwrap())))
            .unwrap();
        let response = auth
            .handle_buffered_http_request(
                request,
                FrontDoorTransport::direct_plaintext(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            )
            .await;
        assert_eq!(response.status().as_u16(), status);
        assert_eq!(table.query_calls.load(Ordering::Acquire) - before, queries);
        assert_eq!(table.scan_calls.load(Ordering::Acquire), 0);
        let raw = response.into_body().collect().await.unwrap().to_bytes();
        if matches!(status, 400 | 429) {
            Value::Null
        } else {
            serde_json::from_slice(&raw).unwrap()
        }
    };

    // A pre-existing group can reference a future user by name.
    let team = post(
        "Groups",
        json!({"displayName":"team","members":[{"value":"alice"}]}),
        201,
        1,
    )
    .await;
    let alice = post("Users", json!({"userName":"alice"}), 201, 2).await;
    assert_eq!(
        alice["groups"],
        json!([{"value":team["id"],"display":"team"}])
    );
    let bob = post("Users", json!({"userName":"bob"}), 201, 2).await;
    assert_eq!(bob["groups"], json!([]));
    post("Groups", json!({"displayName":"other"}), 201, 1).await;

    let duplicate_user = post("Users", json!({"userName":"alice"}), 409, 1).await;
    assert_eq!(duplicate_user["scimType"], "uniqueness");
    assert_eq!(duplicate_user["detail"], "userName already provisioned");
    // Duplicate userName with an invalid optional field still returns SCIM 409 in a single query.
    let duplicate_invalid_display = post(
        "Users",
        json!({"userName":"alice","displayName":"bad\nname"}),
        409,
        1,
    )
    .await;
    assert_eq!(duplicate_invalid_display["scimType"], "uniqueness");
    assert_eq!(
        duplicate_invalid_display["detail"],
        "userName already provisioned"
    );
    let duplicate_invalid_email = post(
        "Users",
        json!({"userName":"alice","emails":[{"value":"","primary":true}]}),
        409,
        1,
    )
    .await;
    assert_eq!(duplicate_invalid_email["scimType"], "uniqueness");
    assert_eq!(
        duplicate_invalid_email["detail"],
        "userName already provisioned"
    );
    // Non-duplicate userName with an invalid optional field still returns 400 before quota (429).
    post(
        "Users",
        json!({"userName":"charlie","displayName":"bad\nname"}),
        400,
        1,
    )
    .await;
    post(
        "Users",
        json!({"userName":"charlie","emails":[{"value":"","primary":true}]}),
        400,
        1,
    )
    .await;
    let duplicate_group = post("Groups", json!({"displayName":"team"}), 409, 1).await;
    assert_eq!(duplicate_group["scimType"], "uniqueness");
    assert_eq!(duplicate_group["detail"], "displayName already provisioned");
    post("Users", json!({"userName":"charlie"}), 429, 1).await;
    post("Groups", json!({"displayName":"extra"}), 429, 1).await;

    assert_eq!(auth.idp_directory.list_users(4096).unwrap().len(), 2);
    assert_eq!(auth.idp_directory.list_groups(512).unwrap().len(), 2);
}

#[test]
fn user_update_rejects_a_stale_exact_payload_and_preserves_suspension_generation() {
    let (table, store) = fixture();
    let id = "shared-user";
    store
        .create_user("shared-user", 10, || Ok(user(id, "shared-user")))
        .unwrap();
    let (mut stale, stale_payload) = store.get_user(id).unwrap().unwrap();

    // Simulate the other directory writer committing a version without a SCIM rev.
    let tid = store.table_id().unwrap();
    let pk = format!("USER#{SCIM_TENANT}#{id}");
    let mut item = store.get_item(tid, &pk, SK_META).unwrap().unwrap();
    let mut row: IdpUserRow = decode_payload(&item).unwrap();
    row.status = "suspended".into();
    row.updated_at_ms += 1;
    row.revocation_gen = next_user_revocation_gen(row.revocation_gen, true, false).unwrap();
    item.insert(
        "payload".into(),
        AttributeValue::S(serde_json::to_string(&row).unwrap()),
    );
    table
        .inner
        .put_item(&PutItemReq {
            table_id: tid,
            item,
            condition: Some(user_row_condition(Some(&stale_payload))),
            return_values: ReturnValues::None,
        })
        .unwrap();

    stale.display_name = Some("stale edit".into());
    assert!(matches!(
        store.update_user(&stale, &stale_payload),
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        store.delete_user(id, &stale_payload),
        Err(Error::Conflict(_))
    ));
    let (mut current, current_payload) = store.get_user(id).unwrap().unwrap();
    assert!(!current.active);
    assert_eq!(current.revocation_gen, 1);
    assert_eq!(current.display_name, None);

    current.active = true;
    store.update_user(&current, &current_payload).unwrap();
    let (mut current, current_payload) = store.get_user(id).unwrap().unwrap();
    assert!(current.active);
    assert_eq!(current.revocation_gen, 1);
    current.active = false;
    store.update_user(&current, &current_payload).unwrap();
    let (current, _) = store.get_user(id).unwrap().unwrap();
    assert!(!current.active);
    assert_eq!(current.revocation_gen, 2);
}
