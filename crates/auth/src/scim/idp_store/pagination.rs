use super::*;
use crate::{
    Authority, ScimConfig,
    test_support::{CountingMemTable, loopback_cfg},
};
use http_body_util::BodyExt;
use hyper::Method;
use serde_json::{Value, json};
use std::sync::Arc;

const TOKEN: &str = "scim-page-fixture";

async fn fixture() -> Arc<Authority> {
    let mut cfg = loopback_cfg();
    cfg.providers.scim = ScimConfig {
        enabled: true,
        static_bearer_token: Some(zeroize::Zeroizing::new(TOKEN.into())),
        ..ScimConfig::new()
    };
    let table = Arc::new(CountingMemTable::default());
    Authority::new(table.into_client(), cfg)
        .await
        .expect("authority")
}

async fn list(
    auth: &Authority,
    path: &str,
    query: &str,
    total: usize,
    start: usize,
    size: usize,
) -> Vec<Value> {
    let response = auth
        .handle_scim(
            &Method::GET,
            path,
            query,
            Some(&format!("Bearer {TOKEN}")),
            &[],
        )
        .await
        .expect("GET");
    assert_eq!(response.status(), 200);
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    let mut data: Value = serde_json::from_slice(&bytes).expect("list response");
    assert_eq!(data["schemas"], json!([crate::scim::SCIM_SCHEMA_LIST]));
    assert_eq!(data["totalResults"], total);
    assert_eq!(data["startIndex"], start);
    assert_eq!(data["itemsPerPage"], size);
    let Value::Array(items) = data["Resources"].take() else {
        panic!("missing resources")
    };
    assert_eq!(items.len(), size);
    items
}

const USERS: &str = "/scim/v2/Users";
const GROUPS: &str = "/scim/v2/Groups";

#[tokio::test]
async fn bounds_and_filters_across_consecutive_pages() {
    let auth = fixture().await;
    for (path, kind, field) in [
        (USERS, KIND_USER, "userName"),
        (GROUPS, KIND_GROUP, "displayName"),
    ] {
        list(&auth, path, "", 0, 1, 0).await;
        assert!(
            auth.handle_scim(&Method::GET, path, "count=0", None, &[])
                .await
                .is_err()
        );
        seed(&auth.idp_directory, kind, SCIM_TENANT, 260);
        let first = list(&auth, path, "startIndex=-3&count=300", 260, 1, 128).await;
        let second = list(&auth, path, "startIndex=129", 260, 129, 128).await;
        let third = list(&auth, path, "startIndex=257&count=8", 260, 257, 4).await;
        for (i, item) in first.iter().chain(&second).chain(&third).enumerate() {
            assert_eq!(item["id"], format!("r{i:04}"));
        }
        list(&auth, path, "startIndex=0&count=0", 260, 1, 0).await;
        list(&auth, path, "count=-1", 260, 1, 0).await;
        list(
            &auth,
            path,
            "startIndex=9223372036854775807",
            260,
            i64::MAX as usize,
            0,
        )
        .await;
        let filter = format!("filter={field}%20eq%20%22indigo-0259%22");
        let result = list(&auth, path, &filter, 1, 1, 1).await;
        assert_eq!(result[0]["id"], "r0259");
        list(&auth, path, &format!("{filter}&startIndex=2"), 1, 2, 0).await;
        list(
            &auth,
            path,
            "filter=externalId%20eq%20%22absent%22",
            0,
            1,
            0,
        )
        .await;
    }
}

fn seed(store: &IdpDirectoryStore, kind: &str, tenant: &str, size: usize) {
    let tid = store.table_id().expect("directory");
    for i in (0..size).rev() {
        let id = format!("r{i:04}");
        let name = format!("indigo-{i:04}");
        let mut payload = if kind == KIND_USER {
            json!(rows::user_fixture(&id, &name))
        } else {
            let mut group = json!(rows::group_fixture(&id, &name));
            if i == 512 || tenant != SCIM_TENANT {
                group["scim_members"] = json!([{"value":"r4096","display":null},{"value":"indigo-4096","display":null}]);
            }
            group
        };
        payload["tenant"] = json!(tenant);
        if i % 2 == 0 {
            payload["external_id"] = json!("even");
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
async fn exact_totals_and_membership_past_loader_limits() {
    let auth = fixture().await;
    for (path, kind, size) in [(GROUPS, KIND_GROUP, 513), (USERS, KIND_USER, 4097)] {
        // An entire storage page is invisible before the first authorized match.
        seed(&auth.idp_directory, kind, "away", 256);
        seed(&auth.idp_directory, kind, SCIM_TENANT, size);
        let items = list(&auth, path, &format!("startIndex={size}"), size, size, 1).await;
        assert_eq!(items[0]["id"], format!("r{:04}", size - 1));
        if path == USERS {
            assert_eq!(
                items[0]["groups"],
                json!([{"value":"r0512","display":"indigo-0512"}])
            );
        }
        let total = size.div_ceil(2);
        let filter = "filter=externalId%20eq%20%22even%22";
        list(&auth, path, &format!("{filter}&count=0"), total, 1, 0).await;
        let page = list(
            &auth,
            path,
            &format!("{filter}&startIndex={total}"),
            total,
            total,
            1,
        )
        .await;
        assert_eq!(page, items);
    }
}

#[cfg(feature = "scim-admin")]
#[tokio::test]
async fn malformed_and_overflowing_parameters_return_scim_bad_request() {
    use crate::http::front_door::FrontDoorTransport;
    use std::net::{IpAddr, Ipv4Addr};
    let auth = fixture().await;
    for path in [USERS, GROUPS] {
        for query in [
            "count=",
            "count=abc",
            "startIndex=1.5",
            "count=9223372036854775808",
            "startIndex=-9223372036854775809",
            "count=1&count=2",
        ] {
            let req = hyper::Request::get(format!("{path}?{query}"))
                .header("authorization", format!("Bearer {TOKEN}"))
                .body(http_body_util::Full::new(bytes::Bytes::new()))
                .expect("request");
            let resp = auth
                .handle_buffered_http_request(
                    req,
                    FrontDoorTransport::direct_plaintext(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                )
                .await;
            assert_eq!(resp.status(), 400, "{query}");
            let bytes = resp.into_body().collect().await.expect("body").to_bytes();
            let body: Value = serde_json::from_slice(&bytes).expect("error");
            assert_eq!(body["status"], "400");
            assert_eq!(
                body["schemas"][0],
                "urn:ietf:params:scim:api:messages:2.0:Error"
            );
        }
    }
}
