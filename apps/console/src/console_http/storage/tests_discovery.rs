use super::*;

#[tokio::test]
async fn console_share_discovery_distinguishes_backend_failure_from_empty_and_missing() {
    let idp = start_oidc_idp("share-user", &["operators"], "console").await;
    let auth = Authority::new(test_tables(), idp_config(&idp, "console"))
        .await
        .unwrap();
    let trust = oidc_trust(&idp.issuer, "operators");
    let storage = Arc::new(MemFileStorage::new(&[]));
    let handler = build_handler(auth.clone(), storage.clone());

    upsert_role(
        &auth,
        "share-reader",
        &trust,
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["webdav:List"],"Resource":["arn:gamja:webdav:::share/dataset-7","arn:gamja:webdav:::share/dataset-7/*"]}]}"#,
    );
    let sess = idp.login(&auth).await.unwrap();

    let empty_shares = handler
        .file_response(
            Request::builder()
                .method("GET")
                .uri("/console/api/user/files/shares")
                .body(Full::new(Bytes::new()))
                .unwrap(),
            &sess.cookie,
            &sess.csrf_token,
            "/console/api/user/files/shares",
        )
        .await
        .unwrap();
    assert_eq!(empty_shares.status(), http::StatusCode::OK);
    let body: Value =
        serde_json::from_slice(&empty_shares.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert_eq!(body["shares"], json!([]));

    let missing_list = handler
        .file_response(
            post_json(
                "/console/api/user/files/list",
                json!({"share":"dataset-7","path":""}),
            ),
            &sess.cookie,
            &sess.csrf_token,
            "/console/api/user/files/list",
        )
        .await
        .unwrap_err();
    assert!(matches!(missing_list, Error::NotFound));

    *storage.fail_shares.lock() = Some("catalog unavailable");

    let failed_shares = handler
        .file_response(
            Request::builder()
                .method("GET")
                .uri("/console/api/user/files/shares")
                .body(Full::new(Bytes::new()))
                .unwrap(),
            &sess.cookie,
            &sess.csrf_token,
            "/console/api/user/files/shares",
        )
        .await
        .unwrap_err();
    assert!(matches!(failed_shares, Error::Backend(_)));

    let failed_list = handler
        .file_response(
            post_json(
                "/console/api/user/files/list",
                json!({"share":"dataset-7","path":""}),
            ),
            &sess.cookie,
            &sess.csrf_token,
            "/console/api/user/files/list",
        )
        .await
        .unwrap_err();
    assert!(matches!(failed_list, Error::Backend(_)));
}
