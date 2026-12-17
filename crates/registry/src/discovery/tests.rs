use super::*;
use crate::{
    Config, PersistentState,
    console::tests::{
        BatchGetFault, CountingTables, EmptyObjects, seed_manifest_record, seed_raw_manifest_item,
        seed_tag_record,
    },
    manifest::Record,
    server::init_state,
};
use contracts::table::{
    AttributeValue, DeleteItemReq, KeyScalar, MAX_BATCH_GET_ITEMS, ReturnValues, TableKey,
};
use http_body_util::BodyExt;
use model::{DatasetId, ErrorKind};
use std::{collections::HashSet, sync::Arc};

const REPO: &str = "team/discovery";
const ARTIFACT: &str = "application/vnd.gamja.test";

fn fixture() -> (Gateway, Arc<CountingTables>) {
    let tables = Arc::new(CountingTables::default());
    let gateway = Gateway {
        state: init_state(
            PersistentState::new(Arc::new(EmptyObjects), tables.client()),
            Config::stateless(DatasetId::SYSTEM),
            None,
            false,
        )
        .unwrap(),
    };
    storage::create_repo_strict(&gateway.state, REPO).unwrap();
    (gateway, tables)
}

fn digest(i: usize) -> String {
    format!("sha256:{i:064x}")
}

fn tag(i: usize) -> String {
    format!("t{i:03}")
}

fn fields(n: usize, last: Option<&str>, filter: Option<&str>) -> BTreeMap<String, String> {
    let mut fields = BTreeMap::from([("n".into(), n.to_string())]);
    if let Some(last) = last {
        fields.insert("last".into(), last.into());
    }
    if let Some(filter) = filter {
        fields.insert("artifactType".into(), filter.into());
    }
    fields
}

async fn response(reply: Reply) -> (http::HeaderMap, serde_json::Value) {
    assert_eq!(reply.status(), 200);
    let (parts, body) = reply.into_parts();
    let body = body.collect().await.unwrap().to_bytes();
    (parts.headers, serde_json::from_slice(&body).unwrap())
}

fn assert_batches(tables: &CountingTables, expected: &[usize], point_gets: usize) {
    assert_eq!(tables.get_calls.lock().len(), point_gets);
    assert_eq!(tables.batch_calls.lock().as_slice(), expected);
    assert!(expected.iter().all(|&n| n <= MAX_BATCH_GET_ITEMS));
    let keys = tables.batch_keys.lock();
    assert_eq!(keys.iter().collect::<HashSet<_>>().len(), keys.len());
    assert_eq!(keys.len(), expected.iter().sum::<usize>());
}

#[tokio::test]
async fn tags_batch_resolution_deduplicates_across_query_chunks_and_preserves_cursors() {
    let (gateway, tables) = fixture();
    for i in 0..104 {
        seed_manifest_record(&tables, REPO, &digest(i), "live");
    }
    for i in 0..137 {
        let (d, incarnation) = match i {
            0..=100 => (i, "live"),
            125 | 130 => (0, "stale"),
            126 | 127 | 129 | 136 => (999, "live"), // same absent digest across query chunks
            131 => (101, "live"),
            132 => (102, "live"),
            134 => (103, "live"),
            _ => (0, "live"), // aliases of the first manifest in multiple query chunks
        };
        seed_tag_record(&tables, REPO, &tag(i), &digest(d), incarnation);
    }

    tables.reset_counts();
    let (headers, body) = response(
        tags(&gateway, REPO.into(), fields(0, None, None))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(body, json!({"name":REPO,"tags":[]}));
    assert!(!headers.contains_key("link"));
    assert_batches(&tables, &[], 1);

    tables.reset_counts();
    let (headers, body) = response(
        tags(&gateway, REPO.into(), fields(130, None, None))
            .await
            .unwrap(),
    )
    .await;
    let expected: Vec<String> = (0..=134)
        .filter(|i| ![125, 126, 127, 129, 130].contains(i))
        .map(tag)
        .collect();
    assert_eq!(body, json!({"name":REPO,"tags":expected}));
    assert_eq!(
        headers["link"],
        "</v2/team/discovery/tags/list?n=130&last=t134>; rel=\"next\""
    );
    // 102 unique candidates in the first 128 rows, then only two and one
    // previously unseen digests while filling the page past stale/missing rows.
    assert_batches(
        &tables,
        &[MAX_BATCH_GET_ITEMS, 102 - MAX_BATCH_GET_ITEMS, 2, 1],
        1,
    );

    tables.reset_counts();
    let (headers, body) = response(
        tags(&gateway, REPO.into(), fields(130, Some("t134"), None))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(body, json!({"name":REPO,"tags":["t135"]}));
    assert!(!headers.contains_key("link"));
    assert_batches(&tables, &[2], 1); // cache is per response, not shared across requests
}

fn seed_referrer(gateway: &Gateway, subject: &str, i: usize, artifact: &str) {
    let digest = digest(i);
    let record = Record {
        key: wire::manifest_key(REPO, &digest),
        digest,
        media: "application/vnd.oci.image.manifest.v1+json".into(),
        size: 512,
        incarnation: "live".into(),
        subject: Some(subject.into()),
        artifact_type: Some(artifact.into()),
        annotations: BTreeMap::from([("index".into(), i.to_string())]),
        pushed_at_secs: 0,
    };
    storage::seed_manifest(&gateway.state, REPO, None, &record).unwrap();
}

fn remove_manifest_only(tables: &Arc<CountingTables>, gateway: &Gateway, i: usize) {
    tables
        .client()
        .tables()
        .delete_item(&DeleteItemReq {
            table_id: gateway.state.tables.manifests().unwrap(),
            key: TableKey {
                pk: KeyScalar::String(REPO.into()),
                sk: Some(KeyScalar::String(storage::manifest_sk(&digest(i)))),
            },
            condition: None,
            return_values: ReturnValues::None,
        })
        .unwrap();
}

#[tokio::test]
async fn referrers_use_bounded_batches_and_preserve_filter_descriptors_and_link() {
    let (gateway, tables) = fixture();
    let subject = digest(999);
    tables.reset_counts();
    let (headers, body) = response(
        referrers(
            &gateway,
            REPO.into(),
            subject.clone(),
            fields(500, None, Some(ARTIFACT)),
        )
        .await
        .unwrap(),
    )
    .await;
    assert_eq!(body["manifests"], json!([]));
    assert!(!headers.contains_key("link"));
    assert_batches(&tables, &[], 0);

    for i in 0..131 {
        seed_referrer(
            &gateway,
            &subject,
            i,
            if i == 51 { "other" } else { ARTIFACT },
        );
    }
    remove_manifest_only(&tables, &gateway, 50);

    tables.reset_counts();
    let (headers, body) = response(
        referrers(
            &gateway,
            REPO.into(),
            subject.clone(),
            fields(500, None, Some(ARTIFACT)),
        )
        .await
        .unwrap(),
    )
    .await;
    let expected: Vec<_> = (0..=129)
        .filter(|i| *i != 50 && *i != 51)
        .map(|i| json!({"mediaType":"application/vnd.oci.image.manifest.v1+json","size":512,"digest":digest(i),"artifactType":ARTIFACT,"annotations":{"index":i.to_string()}}))
        .collect();
    assert_eq!(
        body,
        json!({"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":expected})
    );
    assert_eq!(headers["oci-filters-applied"], "artifactType");
    let want_link = format!(
        "</v2/{REPO}/referrers/{subject}?n=128&last=sha256%3A{:064x}&artifactType=application%2Fvnd.gamja.test>; rel=\"next\"",
        129
    );
    assert_eq!(headers["link"], want_link.as_str());
    assert_batches(
        &tables,
        &[MAX_BATCH_GET_ITEMS, 128 - MAX_BATCH_GET_ITEMS, 2],
        0,
    );

    tables.reset_counts();
    let (headers, body) = response(
        referrers(
            &gateway,
            REPO.into(),
            subject,
            fields(128, Some(&digest(129)), Some(ARTIFACT)),
        )
        .await
        .unwrap(),
    )
    .await;
    assert_eq!(body["manifests"].as_array().unwrap().len(), 1);
    assert_eq!(body["manifests"][0]["digest"], digest(130));
    assert!(!headers.contains_key("link"));
    assert_batches(&tables, &[1], 0);
}

#[tokio::test]
async fn discovery_distinguishes_batch_failures_from_missing_manifests() {
    let (gateway, tables) = fixture();
    let subject = digest(999);
    seed_referrer(&gateway, &subject, 0, ARTIFACT);
    seed_tag_record(&tables, REPO, "live", &digest(0), "live");

    for (fault, status, code, kind, calls) in [
        (
            BatchGetFault::ResourceExhausted,
            429,
            "TOOMANYREQUESTS",
            ErrorKind::ResourceExhausted,
            &[1][..],
        ),
        (
            BatchGetFault::AlwaysUnprocessed,
            500,
            "UNKNOWN",
            ErrorKind::Backend,
            &[1, 1, 1, 1, 1][..],
        ),
    ] {
        for is_referrer in [false, true] {
            tables.reset_counts();
            tables.set_batch_fault(fault.clone());
            let result = if is_referrer {
                referrers(
                    &gateway,
                    REPO.into(),
                    subject.clone(),
                    fields(10, None, None),
                )
                .await
            } else {
                tags(&gateway, REPO.into(), fields(10, None, None)).await
            };
            let err = result.expect_err("a failed lookup must fail the page, not omit a record");
            assert_eq!((err.status, err.code), (status, code));
            assert_eq!(model::Error::from(err).kind(), kind);
            assert_eq!(tables.batch_calls.lock().as_slice(), calls);
            assert_eq!(tables.get_calls.lock().len(), usize::from(!is_referrer));
        }
    }

    // A decode failure is also a page error, even though the discovery index
    // was readable. It must not masquerade as an absent manifest.
    tables.set_batch_fault(BatchGetFault::None);
    seed_raw_manifest_item(
        &tables,
        REPO,
        &digest(0),
        Some(AttributeValue::B(b"{invalid".to_vec())),
    );
    for is_referrer in [false, true] {
        tables.reset_counts();
        let result = if is_referrer {
            referrers(
                &gateway,
                REPO.into(),
                subject.clone(),
                fields(10, None, None),
            )
            .await
        } else {
            tags(&gateway, REPO.into(), fields(10, None, None)).await
        };
        let err = result.expect_err("corrupt manifest metadata must fail the page");
        assert_eq!((err.status, err.code), (500, "UNKNOWN"));
        assert!(
            err.message
                .to_string()
                .contains("invalid registry state record")
        );
        assert_batches(&tables, &[1], usize::from(!is_referrer));
    }
}
