use super::*;
use crate::{
    console::tests::{CountingTables, seed_manifest_record},
    server::test_state,
};
use std::sync::Arc;

const NAME: &str = "teams/app";
fn digest(i: usize) -> String {
    format!("sha256:{i:064x}")
}
fn request(token: Option<String>) -> ListImagesReq {
    ListImagesReq {
        repository_name: NAME.into(),
        max_results: Some(1),
        next_token: token,
        filter: None,
    }
}
fn details(token: Option<String>) -> DescribeImagesReq {
    DescribeImagesReq {
        repository_name: NAME.into(),
        max_results: Some(1),
        next_token: token,
        filter: None,
        image_ids: None,
    }
}
fn context() -> crate::ecr::DefaultEcrContext {
    crate::ecr::DefaultEcrContext::from_headers(&http::HeaderMap::new(), "test")
}
fn fixture(n: usize) -> (State, Arc<CountingTables>) {
    let mut state = test_state();
    let tables = Arc::new(CountingTables::default());
    state.tables = storage::RegistryTables::ensure(tables.client()).unwrap();
    storage::ensure_repo(&state, NAME).unwrap();
    for i in 0..n {
        seed_manifest_record(&tables, NAME, &digest(i), "live");
    }
    (state, tables)
}

fn tag(state: &State, i: usize, name: &str) {
    let rec = manifest::by_digest(state, NAME, &digest(i)).unwrap();
    storage::put_manifest_bundle(state, NAME, Some(name), &rec, "test").unwrap();
}

fn measure(n: usize) {
    let (state, tables) = fixture(n);
    for t in ["alpha", "Alpha", "Z", "z"] {
        tag(&state, 0, t);
    }
    tag(&state, 1, "alpha");
    tables.reset_counts();
    let page = list_images(&state, request(None)).unwrap();
    assert_eq!(page.image_ids[0].image_tag.as_deref(), Some("Alpha"));
    assert_eq!(*tables.query_calls.lock(), 2);
    assert_eq!(tables.get_calls.lock().len(), 2);
    tables.reset_counts();
    let mut req = details(None);
    req.image_ids = Some(vec![ImageIdentifier {
        image_digest: None,
        image_tag: Some("Z".into()),
    }]);
    let page = describe_images(&state, &context(), req).unwrap();
    assert_eq!(
        page.image_details[0].image_tags.as_ref().unwrap(),
        &["Alpha", "Z", "z"]
    );
    assert_eq!(*tables.query_calls.lock(), 1);
    assert_eq!(tables.get_calls.lock().len(), 4);
}

#[test]
fn bounded_small() {
    measure(8)
}
#[test]
fn bounded_large() {
    measure(1024)
}

#[test]
fn index_resume_filters_retag_and_incarnation() {
    let (state, tables) = fixture(7);
    tag(&state, 0, "x");
    tag(&state, 0, "X");
    tag(&state, 0, "Y");
    tag(&state, 6, "Y");
    let first = list_images(&state, request(None)).unwrap();
    assert_eq!(first.image_ids[0].image_tag.as_deref(), Some("X"));
    let token = first.next_token.unwrap();
    assert!(describe_images(&state, &context(), details(Some(token.clone()))).is_err());
    let mut filtered = request(Some(token.clone()));
    filtered.filter = Some(ImageFilter {
        tag_status: Some("TAGGED".into()),
    });
    assert!(list_images(&state, filtered).is_err());
    let second = list_images(&state, request(Some(token.clone()))).unwrap();
    assert_eq!(second.image_ids[0].image_tag.as_deref(), Some("x"));
    seed_manifest_record(&tables, NAME, &digest(0), "replacement");
    let mut req = request(None);
    req.filter = Some(ImageFilter {
        tag_status: Some("TAGGED".into()),
    });
    let page = list_images(&state, req).unwrap();
    assert!(page.image_ids.is_empty());
    let mut req = request(Some(page.next_token.unwrap()));
    req.filter = Some(ImageFilter {
        tag_status: Some("TAGGED".into()),
    });
    let page = list_images(&state, req).unwrap();
    assert_eq!(page.image_ids[0].image_tag.as_deref(), Some("Y"));
    let first = describe_images(&state, &context(), details(None)).unwrap();
    assert!(first.image_details[0].image_tags.is_none());
    let next = describe_images(&state, &context(), details(first.next_token)).unwrap();
    assert_eq!(next.image_details[0].image_digest, digest(1));
    storage::delete_repo(&state, NAME, true, None, None).unwrap();
    storage::ensure_repo(&state, NAME).unwrap();
    assert!(list_images(&state, request(Some(token))).is_err());
}

#[test]
fn skewed_detail_is_never_truncated() {
    let (state, _) = fixture(1);
    for i in 0..=DETAIL_TAG_LIMIT {
        tag(&state, 0, &format!("t{i}"));
    }
    let err = describe_images(&state, &context(), details(None)).unwrap_err();
    assert_eq!(err.code, crate::ecr::EcrErrorCode::LimitExceededException);
    assert!(
        list_images(&state, request(None))
            .unwrap()
            .next_token
            .is_some()
    );
}
