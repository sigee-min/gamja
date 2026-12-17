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

const PAGE_TOKEN: &str = "scim-page-fixture";
const USERS_PATH: &str = "/scim/v2/Users";
const GROUPS_PATH: &str = "/scim/v2/Groups";

async fn page_fixture() -> Arc<crate::Authority> {
    let mut cfg = crate::test_support::loopback_cfg();
    cfg.providers.scim = crate::ScimConfig {
        enabled: true,
        static_bearer_token: Some(zeroize::Zeroizing::new(PAGE_TOKEN.into())),
        ..crate::ScimConfig::new()
    };
    let table = Arc::new(CountingMemTable::default());
    crate::Authority::new(table.into_client(), cfg)
        .await
        .expect("authority")
}

async fn page_list(
    auth: &crate::Authority,
    path: &str,
    query: &str,
    total: usize,
    start: usize,
    size: usize,
) -> Vec<serde_json::Value> {
    use http_body_util::BodyExt;
    let response = auth
        .handle_scim(
            &hyper::Method::GET,
            path,
            query,
            Some(&format!("Bearer {PAGE_TOKEN}")),
            &[],
        )
        .await
        .expect("GET");
    assert_eq!(response.status(), 200);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let mut data: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        data["schemas"],
        serde_json::json!([crate::scim::SCIM_SCHEMA_LIST])
    );
    assert_eq!(data["totalResults"], total);
    assert_eq!(data["startIndex"], start);
    assert_eq!(data["itemsPerPage"], size);
    let serde_json::Value::Array(items) = data["Resources"].take() else {
        panic!("missing resources")
    };
    assert_eq!(items.len(), size);
    items
}

fn seed_pages(store: &IdpDirectoryStore, kind: &str, tenant: &str, size: usize) {
    let tid = store.table_id().expect("directory");
    for i in (0..size).rev() {
        let id = format!("r{i:04}");
        let name = format!("indigo-{i:04}");
        let mut payload = if kind == KIND_USER {
            serde_json::json!(rows::user_fixture(&id, &name))
        } else {
            let mut group = serde_json::json!(rows::group_fixture(&id, &name));
            if i == 512 || tenant != SCIM_TENANT {
                group["scim_members"] = serde_json::json!([
                    {"value":"r4096","display":null},
                    {"value":"indigo-4096","display":null}
                ]);
            }
            group
        };
        payload["tenant"] = serde_json::json!(tenant);
        if i % 2 == 0 {
            payload["external_id"] = serde_json::json!("even");
        }
        let item = BTreeMap::from([
            (
                "pk".into(),
                AttributeValue::S(format!("{kind}#{tenant}#{id}")),
            ),
            ("sk".into(), AttributeValue::S(SK_META.into())),
            ("entity_kind".into(), AttributeValue::S(kind.into())),
            (
                "entity_sk".into(),
                AttributeValue::S(format!("{tenant}#{id}")),
            ),
            ("payload".into(), AttributeValue::S(payload.to_string())),
        ]);
        store.put_item(tid, item, None).expect("seed directory");
    }
}

#[tokio::test]
async fn pagination_bounds_filters_and_exact_totals_past_loader_limits() {
    let auth = page_fixture().await;
    for (path, kind, field) in [
        (USERS_PATH, KIND_USER, "userName"),
        (GROUPS_PATH, KIND_GROUP, "displayName"),
    ] {
        page_list(&auth, path, "", 0, 1, 0).await;
        assert!(
            auth.handle_scim(&hyper::Method::GET, path, "count=0", None, &[])
                .await
                .is_err()
        );
        seed_pages(&auth.idp_directory, kind, SCIM_TENANT, 260);
        let first = page_list(&auth, path, "startIndex=-3&count=300", 260, 1, 128).await;
        let second = page_list(&auth, path, "startIndex=129", 260, 129, 128).await;
        let third = page_list(&auth, path, "startIndex=257&count=8", 260, 257, 4).await;
        for (i, item) in first.iter().chain(&second).chain(&third).enumerate() {
            assert_eq!(item["id"], format!("r{i:04}"));
        }
        page_list(&auth, path, "startIndex=0&count=0", 260, 1, 0).await;
        page_list(&auth, path, "count=-1", 260, 1, 0).await;
        page_list(
            &auth,
            path,
            "startIndex=9223372036854775807",
            260,
            i64::MAX as usize,
            0,
        )
        .await;
        let filter = format!("filter={field}%20eq%20%22indigo-0259%22");
        assert_eq!(
            page_list(&auth, path, &filter, 1, 1, 1).await[0]["id"],
            "r0259"
        );
        page_list(&auth, path, &format!("{filter}&startIndex=2"), 1, 2, 0).await;
        page_list(
            &auth,
            path,
            "filter=externalId%20eq%20%22absent%22",
            0,
            1,
            0,
        )
        .await;
    }

    let auth2 = page_fixture().await;
    for (path, kind, size) in [
        (GROUPS_PATH, KIND_GROUP, 513),
        (USERS_PATH, KIND_USER, 4097),
    ] {
        seed_pages(&auth2.idp_directory, kind, "away", 256);
        seed_pages(&auth2.idp_directory, kind, SCIM_TENANT, size);
        let items = page_list(&auth2, path, &format!("startIndex={size}"), size, size, 1).await;
        assert_eq!(items[0]["id"], format!("r{:04}", size - 1));
        if path == USERS_PATH {
            assert_eq!(
                items[0]["groups"],
                serde_json::json!([{"value":"r0512","display":"indigo-0512"}])
            );
        }
        let total = size.div_ceil(2);
        let filter = "filter=externalId%20eq%20%22even%22";
        page_list(&auth2, path, &format!("{filter}&count=0"), total, 1, 0).await;
        assert_eq!(
            page_list(
                &auth2,
                path,
                &format!("{filter}&startIndex={total}"),
                total,
                total,
                1
            )
            .await,
            items
        );
    }
}

#[cfg(feature = "scim-admin")]
#[tokio::test]
async fn malformed_and_overflowing_parameters_return_scim_bad_request() {
    use crate::http::front_door::FrontDoorTransport;
    use http_body_util::BodyExt;
    use std::net::{IpAddr, Ipv4Addr};
    let auth = page_fixture().await;
    for path in [USERS_PATH, GROUPS_PATH] {
        for query in [
            "count=",
            "count=abc",
            "startIndex=1.5",
            "count=9223372036854775808",
            "startIndex=-9223372036854775809",
            "count=1&count=2",
        ] {
            let req = hyper::Request::get(format!("{path}?{query}"))
                .header("authorization", format!("Bearer {PAGE_TOKEN}"))
                .body(http_body_util::Full::new(bytes::Bytes::new()))
                .unwrap();
            let resp = auth
                .handle_buffered_http_request(
                    req,
                    FrontDoorTransport::direct_plaintext(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                )
                .await;
            assert_eq!(resp.status(), 400, "{query}");
            let bytes = resp.into_body().collect().await.unwrap().to_bytes();
            let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(body["status"], "400");
            assert_eq!(
                body["schemas"][0],
                "urn:ietf:params:scim:api:messages:2.0:Error"
            );
        }
    }
}
