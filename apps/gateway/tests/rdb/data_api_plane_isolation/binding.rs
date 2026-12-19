//! Signed requests must not reach execution until both identity checks succeed.
use super::*;

const ORDERS: &str = "arn:gamja:rdb:us-east-1:root:cluster:orders";

fn app(
    backend: Arc<StubRdbPort>,
    auth: Arc<Authority>,
    resolver: Option<Arc<dyn SecretResolver>>,
) -> Arc<RdsDataApiApp> {
    RdsDataApiApp::new(
        backend,
        Arc::new(RdsDataVerifier::new("us-east-1", 300, Some(auth))),
        resolver,
        DataApiOptions {
            cluster: "orders".into(),
            tx_token_key: Zeroizing::new([0x41; 32]),
            plane: PlaneIsolation::new(PlaneIsolationLimits::default()).unwrap(),
            max_body_bytes: 64 * 1024,
            max_inflight_body_bytes: 256 * 1024,
            body_read_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(5),
        },
    )
}

#[tokio::test]
async fn require_login_and_exact_cluster_before_execution() {
    let (_, auth, _, _, ak, sk) = make_shared_authorities().await;
    let backend = Arc::new(StubRdbPort::binding_fixture());
    let missing = app(backend.clone(), auth.clone(), None);
    let configured = app(
        backend.clone(),
        auth,
        Some(Arc::new(StubSecretResolver::role_from_arn())),
    );
    let send = async |app: &Arc<RdsDataApiApp>, path: &str, body: &Value| {
        app.clone()
            .handle_http_body(signed_data_api_req(path, body, &ak, &sk))
            .await
    };
    let body =
        json!({"resourceArn":ORDERS,"secretArn":SECRET_ARN,"sql":"SELECT 1","parameterSets":[[]]});
    for path in ["/Execute", "/BatchExecute", "/BeginTransaction"] {
        assert_eq!(
            send(&missing, path, &body).await.status(),
            StatusCode::FORBIDDEN
        );
        for case in [
            "unresolved",
            "missing",
            "absent",
            "malformed",
            "wrong",
            "disabled",
            "mismatch",
        ] {
            let mut req = body.clone();
            req["secretArn"] = json!(format!("{SECRET_ARN}-{case}"));
            let resp = send(&configured, path, &req).await;
            assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{case} on {path}");
            let bytes = resp.into_body().collect().await.unwrap().to_bytes();
            assert!(!String::from_utf8_lossy(&bytes).contains("fixture-password"));
        }
        let mut req = body.clone();
        req["secretArn"] = json!(format!("{SECRET_ARN}-internal_err"));
        let resp = send(&configured, path, &req).await;
        assert_eq!(
            resp.status(),
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_err on {path}"
        );
        assert_eq!(
            resp.headers()
                .get("x-amzn-errortype")
                .and_then(|v| v.to_str().ok()),
            Some("InternalServerErrorException")
        );
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let text = String::from_utf8_lossy(&bytes);
        assert!(!text.contains("internal-rdb-role-lookup-backend-detail"));
        assert!(!text.contains("fixture-password"));
    }
    assert!(backend.calls.lock().is_empty());
    let begin = send(&configured, "/BeginTransaction", &body).await;
    assert_eq!(begin.status(), StatusCode::OK);
    let bytes = begin.into_body().collect().await.unwrap().to_bytes();
    let mut tx = body.clone();
    tx["transactionId"] = serde_json::from_slice::<Value>(&bytes).unwrap()["transactionId"].clone();
    for path in [
        "/Execute",
        "/BatchExecute",
        "/BeginTransaction",
        "/CommitTransaction",
        "/RollbackTransaction",
    ] {
        let mut absent = tx.clone();
        absent.as_object_mut().unwrap().remove("resourceArn");
        assert_eq!(
            send(&configured, path, &absent).await.status(),
            StatusCode::BAD_REQUEST
        );
        for (resource, status) in [
            ("", 400),
            ("db:orders", 400),
            ("cluster:", 400),
            ("cluster:orders:*", 400),
            ("cluster:ord*", 400),
            ("cluster:orders?", 400),
            ("cluster:orders2", 403),
            ("cluster:order", 403),
        ] {
            let mut req = tx.clone();
            req["resourceArn"] = json!(format!("arn:aws:rds:us-east-1:root:{resource}"));
            assert_eq!(
                send(&configured, path, &req).await.status().as_u16(),
                status,
                "{resource} on {path}"
            );
        }
        for arn in [
            ORDERS.replace("root", "tenant-b"),
            ORDERS.replace("us-east-1", "us-east-2"),
        ] {
            let mut req = tx.clone();
            req["resourceArn"] = json!(arn);
            assert_eq!(
                send(&configured, path, &req).await.status(),
                StatusCode::FORBIDDEN,
                "{arn} on {path}"
            );
        }
    }
    for path in ["/Execute", "/BatchExecute"] {
        let mut req = tx.clone();
        req["secretArn"] = json!(format!("{SECRET_ARN}-other"));
        assert_eq!(
            send(&configured, path, &req).await.status(),
            StatusCode::FORBIDDEN
        );
    }
    assert_eq!(backend.calls.lock().len(), 1);
    tx["resourceArn"] = json!("arn:aws:rds:us-east-1:000000000000:cluster:orders");
    for path in ["/Execute", "/BatchExecute", "/CommitTransaction"] {
        assert_eq!(
            send(&configured, path, &tx).await.status(),
            StatusCode::OK,
            "{path}"
        );
    }
    let mut custom = body.clone();
    custom["database"] = json!("sales");
    custom["schema"] = json!("billing");
    let begin = send(&configured, "/BeginTransaction", &custom).await;
    assert_eq!(begin.status(), StatusCode::OK);
    let bytes = begin.into_body().collect().await.unwrap().to_bytes();
    tx["transactionId"] = serde_json::from_slice::<Value>(&bytes).unwrap()["transactionId"].clone();
    assert_eq!(
        send(&configured, "/RollbackTransaction", &tx)
            .await
            .status(),
        StatusCode::OK
    );
    let calls = backend.calls.lock();
    assert_eq!(calls.len(), 6);
    for (index, (session, id)) in calls
        .iter()
        .zip([None, Some(1), Some(1), Some(1), None, Some(2)])
        .enumerate()
    {
        assert_eq!(session.cluster, "orders");
        assert_eq!(session.user, "app");
        let (database, schema) = if index < 4 {
            ("postgres", "public")
        } else {
            ("sales", "billing")
        };
        assert_eq!(session.database, database);
        assert_eq!(session.schema, schema);
        assert_eq!(session.tx_id, id.map(RdbTxId));
    }
}
