use crate::support::{
    DATASET, IMAGE, Running, list_upload_keys, load_upload_val, path, pool, save_upload_val,
};
use contracts::table::{
    AttributeValue, BatchWriteOp, BatchWriteReq, BatchWriteTableOps, GetItemReq, KeyCondition,
    KeyScalar, MAX_QUERY_LIMIT, PlatformTableClient, PutItemReq, QueryReq, ReturnValues, TableKey,
};
use registry::ecr::{
    AuthorizationData, ECR_CONTENT_TYPE, ECR_TARGET_PREFIX, EcrError, EcrHook, EcrRequestContext,
};
use serde_json::{Value, json};
use std::{collections::BTreeMap, sync::Arc};
use tempfile::tempdir;

struct CustomEcrContext {
    registry_id: String,
    endpoint: String,
}

impl EcrRequestContext for CustomEcrContext {
    fn registry_id(&self) -> &str {
        &self.registry_id
    }

    fn repository_uri(&self, repo: &str) -> String {
        format!("{}/{repo}", self.endpoint)
    }

    fn repository_arn(&self, repo: &str) -> String {
        format!(
            "custom:ecr:us-east-1:{}:repository/{repo}",
            self.registry_id
        )
    }
}

struct CustomEcrHook {
    registry_id: String,
    endpoint: String,
    token: String,
}

#[async_trait::async_trait]
impl EcrHook for CustomEcrHook {
    fn context(&self, _headers: &http::HeaderMap, _account: &str) -> Arc<dyn EcrRequestContext> {
        Arc::new(CustomEcrContext {
            registry_id: self.registry_id.clone(),
            endpoint: self.endpoint.clone(),
        })
    }

    async fn get_authorization_token(
        &self,
        _peer: &registry::ClientPeer,
        _headers: &http::HeaderMap,
        _body: &[u8],
        _registry_ids: Option<&[String]>,
    ) -> Result<Vec<AuthorizationData>, EcrError> {
        Ok(vec![AuthorizationData {
            authorization_token: self.token.clone(),
            expires_at: 1_900_000_000,
            proxy_endpoint: format!("https://{}", self.endpoint),
        }])
    }
}

async fn ecr_call(
    srv: &Running,
    action: &str,
    payload: Value,
    who: Option<&str>,
) -> (u16, String, Value) {
    let target = format!("{ECR_TARGET_PREFIX}{action}");
    let body = serde_json::to_vec(&payload).unwrap();
    let res = srv
        .req(
            "POST",
            "/",
            &body,
            &[
                ("content-type", ECR_CONTENT_TYPE),
                ("x-amz-target", &target),
            ],
            who,
        )
        .await;
    let ct = res
        .headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let json: Value = serde_json::from_slice(&res.body).unwrap();
    (res.status, ct, json)
}

fn manifest_json(
    config_digest: &str,
    config_len: usize,
    layer_digest: &str,
    layer_len: usize,
) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "mediaType": IMAGE,
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": config_digest,
            "size": config_len
        },
        "layers": [{
            "mediaType": "application/vnd.oci.image.layer.v1.tar",
            "digest": layer_digest,
            "size": layer_len
        }]
    }))
    .unwrap()
}

fn sha(bytes: &[u8]) -> String {
    use sha2::Digest;
    format!(
        "sha256:{}",
        model::hex::encode(&sha2::Sha256::digest(bytes))
    )
}

fn count_repo_rows(
    tables: &PlatformTableClient,
    tid: Option<contracts::table::TableId>,
    pk_attr: &str,
    pk_val: &str,
) -> usize {
    let Some(tid) = tid else {
        return 0;
    };
    let resp = tables
        .tables()
        .query(&QueryReq {
            table_id: tid,
            index_name: None,
            key_condition: KeyCondition {
                expression: format!("{pk_attr} = :p"),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([(
                    ":p".to_owned(),
                    AttributeValue::S(pk_val.to_owned()),
                )]),
            },
            filter: None,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: true,
            scan_index_forward: true,
            limit: 1000,
            exclusive_start_key: None,
        })
        .unwrap();
    resp.items.len()
}

#[tokio::test]
async fn ecr_repository_lifecycle_pagination_and_auth() {
    let dir = tempdir().unwrap();
    let p = pool(&dir.path().join("ecr-repos.img"));
    let srv = Running::configured(&p, |cfg| {
        cfg.ecr_hook = Some(Arc::new(CustomEcrHook {
            registry_id: "123456789012".into(),
            endpoint: "registry.example.test".into(),
            token: "dXNlcjpwYXNz".into(),
        }));
    })
    .await;

    // Unauthenticated fails closed with UnrecognizedClientException.
    let (status, ct, body) = ecr_call(&srv, "DescribeRepositories", json!({}), None).await;
    assert_eq!(status, 400);
    assert_eq!(ct, ECR_CONTENT_TYPE);
    assert_eq!(body["__type"], "UnrecognizedClientException");

    // Reader cannot create repositories.
    let (status, _, body) = ecr_call(
        &srv,
        "CreateRepository",
        json!({"repositoryName": "team/app"}),
        Some("reader"),
    )
    .await;
    assert_eq!(status, 400);
    assert_eq!(body["__type"], "AccessDeniedException");

    // GetAuthorizationToken delegates to injected EcrHook.
    let (status, _, body) =
        ecr_call(&srv, "GetAuthorizationToken", json!({}), Some("reader")).await;
    assert_eq!(status, 200);
    assert_eq!(
        body["authorizationData"][0]["authorizationToken"],
        "dXNlcjpwYXNz"
    );
    assert_eq!(
        body["authorizationData"][0]["proxyEndpoint"],
        "https://registry.example.test"
    );

    // Create 3 repositories and verify injected ARN/URI/registryId + duplicate rejection.
    for (name, mutability) in [
        ("alpha/svc", "MUTABLE"),
        ("beta/svc", "IMMUTABLE"),
        ("gamma/svc", "MUTABLE"),
    ] {
        let (status, ct, body) = ecr_call(
            &srv,
            "CreateRepository",
            json!({"repositoryName": name, "imageTagMutability": mutability}),
            Some("writer"),
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(ct, ECR_CONTENT_TYPE);
        assert_eq!(body["repository"]["registryId"], "123456789012");
        assert_eq!(body["repository"]["repositoryName"], name);
        assert_eq!(
            body["repository"]["repositoryUri"],
            format!("registry.example.test/{name}")
        );
        assert_eq!(
            body["repository"]["repositoryArn"],
            format!("custom:ecr:us-east-1:123456789012:repository/{name}")
        );
        assert_eq!(body["repository"]["imageTagMutability"], mutability);
        assert!(body["repository"]["createdAt"].as_u64().unwrap() > 0);
    }

    let (status, _, body) = ecr_call(
        &srv,
        "CreateRepository",
        json!({"repositoryName": "alpha/svc"}),
        Some("writer"),
    )
    .await;
    assert_eq!(status, 400);
    assert_eq!(body["__type"], "RepositoryAlreadyExistsException");

    // DescribeRepositories pagination (maxResults=2 -> nextToken -> page 2).
    let (status, _, p1) = ecr_call(
        &srv,
        "DescribeRepositories",
        json!({"maxResults": 2}),
        Some("writer"),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(p1["repositories"].as_array().unwrap().len(), 2);
    assert_eq!(p1["repositories"][0]["repositoryName"], "alpha/svc");
    assert_eq!(p1["repositories"][1]["repositoryName"], "beta/svc");
    let token = p1["nextToken"].as_str().unwrap().to_owned();

    let (status, _, p2) = ecr_call(
        &srv,
        "DescribeRepositories",
        json!({"maxResults": 2, "nextToken": token}),
        Some("writer"),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(p2["repositories"].as_array().unwrap().len(), 1);
    assert_eq!(p2["repositories"][0]["repositoryName"], "gamma/svc");
    assert!(p2.get("nextToken").is_none());

    // DescribeRepositories by name + missing repo error.
    let (status, _, by_name) = ecr_call(
        &srv,
        "DescribeRepositories",
        json!({"repositoryNames": ["beta/svc"]}),
        Some("reader"),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(
        by_name["repositories"][0]["imageTagMutability"],
        "IMMUTABLE"
    );

    let (status, _, missing) = ecr_call(
        &srv,
        "DescribeRepositories",
        json!({"repositoryNames": ["does/not-exist"]}),
        Some("writer"),
    )
    .await;
    assert_eq!(status, 400);
    assert_eq!(missing["__type"], "RepositoryNotFoundException");

    srv.stop().await;
}

#[tokio::test]
async fn ecr_standalone_get_authorization_token_fails_closed() {
    let dir = tempdir().unwrap();
    let p = pool(&dir.path().join("ecr-no-hook.img"));
    let srv = Running::start(&p).await;

    let (status, ct, body) =
        ecr_call(&srv, "GetAuthorizationToken", json!({}), Some("writer")).await;
    assert_eq!(status, 400);
    assert_eq!(ct, ECR_CONTENT_TYPE);
    assert_eq!(body["__type"], "AccessDeniedException");

    srv.stop().await;
}

#[tokio::test]
async fn ecr_delete_repository_reclaims_catalog_and_staging() {
    let dir = tempdir().unwrap();
    let p = pool(&dir.path().join("ecr-delete.img"));
    let srv = Running::start(&p).await;

    let (status, _, _) = ecr_call(
        &srv,
        "CreateRepository",
        json!({"repositoryName": "cleanup/app"}),
        Some("writer"),
    )
    .await;
    assert_eq!(status, 200);

    // Push blobs + 2 tagged manifests via OCI v2.
    let cfg = b"{\"architecture\":\"amd64\"}";
    let layer = b"layer-bytes-1";
    let cfg_d = srv.blob("cleanup/app", cfg).await;
    let layer_d = srv.blob("cleanup/app", layer).await;
    let m1 = manifest_json(&cfg_d, cfg.len(), &layer_d, layer.len());
    let put1 = srv.put_manifest("cleanup/app", "v1", &m1).await;
    assert_eq!(put1.status, 201);
    let m1_digest = put1
        .headers
        .get("docker-content-digest")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();

    // Also attach a referrer manifest targeting m1.
    let ref_m = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "mediaType": IMAGE,
        "artifactType": "application/vnd.example.sbom",
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": cfg_d,
            "size": cfg.len()
        },
        "layers": [{
            "mediaType": "application/vnd.oci.image.layer.v1.tar",
            "digest": layer_d,
            "size": layer.len()
        }],
        "subject": {
            "mediaType": IMAGE,
            "digest": m1_digest,
            "size": m1.len()
        }
    }))
    .unwrap();
    let ref_d = sha(&ref_m);
    let put_ref = srv.put_manifest("cleanup/app", &ref_d, &ref_m).await;
    assert_eq!(put_ref.status, 201);

    // Also stage an upload session and a manifest-gc marker to distinguish private ownership from catalog cleanup.
    let upload_loc = srv.begin("cleanup/app").await;
    let key = format!("upload/{}", path(&upload_loc).rsplit('/').next().unwrap());
    assert_eq!(srv.patch(&upload_loc, b"pending", None).await.status, 202);
    assert_eq!(srv.gateway.durable_spool_counters().unwrap(), (1, 7));
    let gc_tid = srv
        .tables
        .ensure_table(&contracts::table::platform_specs::registry_gc_spec())
        .unwrap();
    let orphan_val = serde_json::to_vec(&json!({
        "repo": "cleanup/app",
        "digest": m1_digest,
        "key": "r/orphan/manifests/test",
        "claimed": false
    }))
    .unwrap();
    let orphan_rev = model::ChunkId::from_bytes(&orphan_val);
    srv.tables
        .tables()
        .put_item(&PutItemReq {
            table_id: gc_tid,
            item: BTreeMap::from([
                (
                    "gc_kind".to_owned(),
                    AttributeValue::S("manifest".to_owned()),
                ),
                (
                    "task_key".to_owned(),
                    AttributeValue::S("manifest-gc/00000000009999999999/test-orphan".to_owned()),
                ),
                ("val".to_owned(), AttributeValue::B(orphan_val)),
                ("rev".to_owned(), AttributeValue::B(orphan_rev.0.to_vec())),
            ]),
            condition: None,
            return_values: ReturnValues::None,
        })
        .unwrap();

    // Non-force delete fails closed with RepositoryNotEmptyException.
    let (status, _, body) = ecr_call(
        &srv,
        "DeleteRepository",
        json!({"repositoryName": "cleanup/app", "force": false}),
        Some("writer"),
    )
    .await;
    assert_eq!(status, 400);
    assert_eq!(body["__type"], "RepositoryNotEmptyException");

    // Force delete succeeds and leaves ZERO residual rows in repos, tags, manifests, and gc.
    let (status, _, body) = ecr_call(
        &srv,
        "DeleteRepository",
        json!({"repositoryName": "cleanup/app", "force": true}),
        Some("writer"),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(body["repository"]["repositoryName"], "cleanup/app");

    assert_eq!(
        count_repo_rows(
            &srv.tables,
            srv.tables
                .ensure_or_resolve(&contracts::table::platform_specs::registry_tags_spec())
                .unwrap(),
            "repo",
            "cleanup/app",
        ),
        0
    );
    assert_eq!(
        count_repo_rows(
            &srv.tables,
            srv.tables
                .ensure_or_resolve(&contracts::table::platform_specs::registry_manifests_spec())
                .unwrap(),
            "repo",
            "cleanup/app",
        ),
        0
    );
    assert_eq!(
        count_repo_rows(
            &srv.tables,
            srv.tables
                .ensure_or_resolve(&contracts::table::platform_specs::registry_repos_spec())
                .unwrap(),
            "catalog",
            "repos",
        ),
        0
    );
    assert_eq!(
        count_repo_rows(
            &srv.tables,
            srv.tables
                .ensure_or_resolve(&contracts::table::platform_specs::registry_gc_spec())
                .unwrap(),
            "gc_kind",
            "manifest",
        ),
        0
    );
    assert!(load_upload_val(&srv.tables, &key).is_none());
    assert_eq!(srv.gateway.durable_spool_counters().unwrap(), (0, 0));
    for prefix in ["upload/", "part/", "gc/", "expiry/", "intent/"] {
        assert!(list_upload_keys(&srv.tables, prefix).is_empty(), "{prefix}");
    }

    // Deleting again returns RepositoryNotFoundException.
    let (status, _, body) = ecr_call(
        &srv,
        "DeleteRepository",
        json!({"repositoryName": "cleanup/app", "force": true}),
        Some("writer"),
    )
    .await;
    assert_eq!(status, 400);
    assert_eq!(body["__type"], "RepositoryNotFoundException");

    srv.stop().await;
}

#[tokio::test]
async fn ecr_force_delete_resumes_partial_cleanup_without_double_credit() {
    let dir = tempdir().unwrap();
    let image = dir.path().join("force-retry.img");
    let p = pool(&image);
    let srv = Running::start(&p).await;
    let sibling = srv.begin("sibling/app").await;
    assert_eq!(srv.patch(&sibling, b"live", None).await.status, 202);
    let (status, _, created) = ecr_call(
        &srv,
        "CreateRepository",
        json!({"repositoryName": "retry/app"}),
        Some("writer"),
    )
    .await;
    assert_eq!(status, 200);
    let request = json!({
        "repositoryName": "retry/app",
        "force": true,
        "expectedIncarnation": created["repository"]["incarnation"].as_str().unwrap(),
    });
    let loc = srv.begin("retry/app").await;
    for bytes in [b"one", b"two"] {
        assert_eq!(srv.patch(&loc, bytes, None).await.status, 202);
    }
    let id = path(&loc).rsplit('/').next().unwrap().to_owned();
    let part = format!("part/{id}/00000001");
    let saved = load_upload_val(&srv.tables, &part).unwrap();
    let mut invalid: Value = serde_json::from_slice(&saved).unwrap();
    invalid["object_version"] = json!("wrong-version");
    save_upload_val(&srv.tables, &part, &serde_json::to_vec(&invalid).unwrap());
    for _ in 0..2 {
        let (status, _, _) =
            ecr_call(&srv, "DeleteRepository", request.clone(), Some("writer")).await;
        assert_eq!(status, 400);
        let upload = load_upload_val(&srv.tables, &format!("upload/{id}")).unwrap();
        let upload: Value = serde_json::from_slice(&upload).unwrap();
        assert_eq!(upload["phase"], "canceled");
        assert_eq!(upload["cleanup"], 1);
        assert_eq!(srv.gateway.durable_spool_counters().unwrap(), (1, 7));
        assert!(load_upload_val(&srv.tables, &format!("part/{id}/00000000")).is_none());
        assert!(load_upload_val(&srv.tables, &part).is_some());
        assert!(load_upload_val(&srv.tables, &format!("gc/{id}")).is_some());
    }
    save_upload_val(&srv.tables, &part, &saved);
    assert_eq!(
        ecr_call(&srv, "DeleteRepository", request.clone(), Some("writer"))
            .await
            .0,
        200
    );
    srv.stop().await;
    drop(p);

    let p = pool::Pool::open(&[image], volume::Limits::default()).unwrap();
    let srv = Running::start(&p).await;
    assert_eq!(srv.gateway.durable_spool_counters().unwrap(), (1, 4));
    let objects = p.tenant_protocol_objects("registry-blobs").unwrap();
    assert!(
        objects
            .list_objects(DATASET, &format!("upload-data/{id}/"), None, 1)
            .unwrap()
            .objects
            .is_empty()
    );
    assert!(load_upload_val(&srv.tables, &format!("upload/{id}")).is_none());
    assert!(load_upload_val(&srv.tables, &part).is_none());
    assert_eq!(srv.patch(&sibling, b"!", None).await.status, 202);
    let replacement = srv.begin("retry/app").await;
    assert_ne!(
        ecr_call(&srv, "DeleteRepository", request, Some("writer"))
            .await
            .0,
        200
    );
    assert_eq!(srv.patch(&replacement, b"new", None).await.status, 202);
    assert_eq!(srv.gateway.durable_spool_counters().unwrap(), (2, 8));
    srv.stop().await;
}

#[tokio::test]
async fn ecr_images_batch_ops_and_oci_cross_protocol_roundtrip() {
    let dir = tempdir().unwrap();
    let p = pool(&dir.path().join("ecr-roundtrip.img"));
    let srv = Running::start(&p).await;

    let (status, _, _) = ecr_call(
        &srv,
        "CreateRepository",
        json!({"repositoryName": "cross/app", "imageTagMutability": "IMMUTABLE"}),
        Some("writer"),
    )
    .await;
    assert_eq!(status, 200);

    // 1. Push blobs + tagged & untagged manifests via OCI v2.
    let cfg = b"{\"os\":\"linux\"}";
    let layer1 = b"layer-one";
    let layer2 = b"layer-two";
    let cfg_d = srv.blob("cross/app", cfg).await;
    let layer1_d = srv.blob("cross/app", layer1).await;
    let layer2_d = srv.blob("cross/app", layer2).await;

    let m1 = manifest_json(&cfg_d, cfg.len(), &layer1_d, layer1.len());
    let m1_d = sha(&m1);
    assert_eq!(srv.put_manifest("cross/app", "v1", &m1).await.status, 201);

    let m2 = manifest_json(&cfg_d, cfg.len(), &layer2_d, layer2.len());
    let m2_d = sha(&m2);
    assert_eq!(srv.put_manifest("cross/app", &m2_d, &m2).await.status, 201);

    // 2. Verify OCI v2 push is visible via ECR BatchCheckLayerAvailability (with partial failures).
    let missing_d = format!("sha256:{}", "f".repeat(64));
    let (status, _, layers_resp) = ecr_call(
        &srv,
        "BatchCheckLayerAvailability",
        json!({
            "repositoryName": "cross/app",
            "layerDigests": [layer1_d, missing_d, "not-a-digest"]
        }),
        Some("reader"),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(layers_resp["layers"].as_array().unwrap().len(), 2);
    assert_eq!(layers_resp["layers"][0]["layerAvailability"], "AVAILABLE");
    assert_eq!(layers_resp["layers"][0]["layerSize"], layer1.len() as u64);
    assert_eq!(layers_resp["layers"][1]["layerAvailability"], "UNAVAILABLE");
    assert_eq!(layers_resp["failures"].as_array().unwrap().len(), 1);
    assert_eq!(
        layers_resp["failures"][0]["failureCode"],
        "InvalidLayerDigest"
    );

    // 3. ListImages with tagStatus filters (TAGGED, UNTAGGED, ALL) + pagination.
    let (status, _, tagged) = ecr_call(
        &srv,
        "ListImages",
        json!({"repositoryName": "cross/app", "filter": {"tagStatus": "TAGGED"}}),
        Some("reader"),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(tagged["imageIds"].as_array().unwrap().len(), 1);
    assert_eq!(tagged["imageIds"][0]["imageTag"], "v1");
    assert_eq!(tagged["imageIds"][0]["imageDigest"], m1_d);

    let (status, _, untagged) = ecr_call(
        &srv,
        "ListImages",
        json!({"repositoryName": "cross/app", "filter": {"tagStatus": "UNTAGGED"}}),
        Some("reader"),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(untagged["imageIds"].as_array().unwrap().len(), 1);
    assert_eq!(untagged["imageIds"][0]["imageDigest"], m2_d);
    assert!(untagged["imageIds"][0].get("imageTag").is_none());

    let (status, _, page1) = ecr_call(
        &srv,
        "ListImages",
        json!({"repositoryName": "cross/app", "filter": {"tagStatus": "ALL"}, "maxResults": 1}),
        Some("reader"),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(page1["imageIds"].as_array().unwrap().len(), 1);
    let tok = page1["nextToken"].as_str().unwrap().to_owned();
    let (status, _, page2) = ecr_call(
        &srv,
        "ListImages",
        json!({"repositoryName": "cross/app", "maxResults": 1, "nextToken": tok}),
        Some("reader"),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(page2["imageIds"].as_array().unwrap().len(), 1);
    assert!(page2.get("nextToken").is_none());

    // 4. DescribeImages returns full metadata and supports pagination.
    let (status, _, desc) = ecr_call(
        &srv,
        "DescribeImages",
        json!({"repositoryName": "cross/app", "imageIds": [{"imageTag": "v1"}]}),
        Some("reader"),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(desc["imageDetails"].as_array().unwrap().len(), 1);
    assert_eq!(desc["imageDetails"][0]["imageDigest"], m1_d);
    assert_eq!(desc["imageDetails"][0]["imageTags"], json!(["v1"]));
    assert_eq!(desc["imageDetails"][0]["imageSizeInBytes"], m1.len() as u64);
    assert_eq!(desc["imageDetails"][0]["imageManifestMediaType"], IMAGE);
    assert!(desc["imageDetails"][0]["imagePushedAt"].as_u64().unwrap() > 0);

    // 5. BatchGetImage returns manifests + per-item failures.
    let (status, _, batch_get) = ecr_call(
        &srv,
        "BatchGetImage",
        json!({
            "repositoryName": "cross/app",
            "imageIds": [
                {"imageTag": "v1"},
                {"imageTag": "missing-tag"},
                {"imageTag": "bad/tag"},
                {"imageDigest": "bad-digest"}
            ]
        }),
        Some("reader"),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(batch_get["images"].as_array().unwrap().len(), 1);
    assert_eq!(
        batch_get["images"][0]["imageManifest"].as_str().unwrap(),
        std::str::from_utf8(&m1).unwrap()
    );
    let failures = batch_get["failures"].as_array().unwrap();
    assert_eq!(failures.len(), 3);
    assert_eq!(failures[0]["failureCode"], "ImageNotFound");
    assert_eq!(failures[1]["failureCode"], "InvalidImageTag");
    assert_eq!(failures[2]["failureCode"], "InvalidImageDigest");

    // 6. PutImage via ECR (immutable repo rejects overwriting v1 with different digest).
    let m2_str = std::str::from_utf8(&m2).unwrap();
    let (status, _, imm_err) = ecr_call(
        &srv,
        "PutImage",
        json!({
            "repositoryName": "cross/app",
            "imageManifest": m2_str,
            "imageManifestMediaType": IMAGE,
            "imageTag": "v1"
        }),
        Some("writer"),
    )
    .await;
    assert_eq!(status, 400);
    assert_eq!(imm_err["__type"], "ImageTagAlreadyExistsException");

    // PutImage with new tag "ecr-v2" succeeds and is pullable via OCI v2!
    let (status, _, put_resp) = ecr_call(
        &srv,
        "PutImage",
        json!({
            "repositoryName": "cross/app",
            "imageManifest": m2_str,
            "imageManifestMediaType": IMAGE,
            "imageTag": "ecr-v2",
            "imageDigest": m2_d
        }),
        Some("writer"),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(put_resp["image"]["imageId"]["imageDigest"], m2_d);
    assert_eq!(put_resp["image"]["imageId"]["imageTag"], "ecr-v2");

    let oci_get = srv.get("/v2/cross/app/manifests/ecr-v2").await;
    assert_eq!(oci_get.status, 200);
    assert_eq!(oci_get.body, m2);
    assert_eq!(
        oci_get
            .headers
            .get("docker-content-digest")
            .unwrap()
            .to_str()
            .unwrap(),
        m2_d
    );

    // 7. BatchDeleteImage deletes tag + digest and reports partial failures.
    let (status, _, batch_del) = ecr_call(
        &srv,
        "BatchDeleteImage",
        json!({
            "repositoryName": "cross/app",
            "imageIds": [
                {"imageTag": "ecr-v2"},
                {"imageDigest": m1_d},
                {"imageTag": "no-such-tag"},
                {"imageDigest": "invalid"}
            ]
        }),
        Some("writer"),
    )
    .await;
    assert_eq!(status, 200);
    assert!(batch_del["imageIds"].as_array().unwrap().len() >= 2);
    assert_eq!(batch_del["failures"].as_array().unwrap().len(), 2);
    assert_eq!(batch_del["failures"][0]["failureCode"], "ImageNotFound");
    assert_eq!(
        batch_del["failures"][1]["failureCode"],
        "InvalidImageDigest"
    );

    // Verify OCI v2 sees deleted tag & manifest as 404.
    assert_eq!(srv.get("/v2/cross/app/manifests/ecr-v2").await.status, 404);
    assert_eq!(
        srv.get(&format!("/v2/cross/app/manifests/{m1_d}"))
            .await
            .status,
        404
    );

    srv.stop().await;
}

#[tokio::test]
async fn ecr_rejects_legacy_repo_marker_rows() {
    let dir = tempdir().unwrap();
    let p = pool(&dir.path().join("ecr-legacy.img"));
    let srv = Running::start(&p).await;

    // Insert a legacy raw-bytes repo row directly into `_gamja.registry.repos`.
    let tid = srv
        .tables
        .ensure_table(&contracts::table::platform_specs::registry_repos_spec())
        .unwrap();
    let legacy_val = b"legacy/repo".to_vec();
    let rev = model::ChunkId::from_bytes(&legacy_val);
    srv.tables
        .tables()
        .put_item(&PutItemReq {
            table_id: tid,
            item: BTreeMap::from([
                ("catalog".to_owned(), AttributeValue::S("repos".to_owned())),
                (
                    "repo".to_owned(),
                    AttributeValue::S("legacy/repo".to_owned()),
                ),
                ("val".to_owned(), AttributeValue::B(legacy_val)),
                ("rev".to_owned(), AttributeValue::B(rev.0.to_vec())),
            ]),
            condition: None,
            return_values: ReturnValues::None,
        })
        .unwrap();

    let (status, _, body) = ecr_call(
        &srv,
        "DescribeRepositories",
        json!({"repositoryNames": ["legacy/repo"]}),
        Some("reader"),
    )
    .await;
    assert_eq!(status, 400);
    assert_eq!(body["__type"], "InvalidParameterException");
    let (status, _, del) = ecr_call(
        &srv,
        "DeleteRepository",
        json!({"repositoryName": "legacy/repo"}),
        Some("writer"),
    )
    .await;
    assert_eq!(status, 400);
    assert_eq!(del["__type"], "InvalidParameterException");
    let row = srv
        .tables
        .tables()
        .get_item(&GetItemReq {
            table_id: tid,
            key: TableKey {
                pk: KeyScalar::String("repos".into()),
                sk: Some(KeyScalar::String("legacy/repo".into())),
            },
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })
        .unwrap()
        .item
        .unwrap();
    assert_eq!(row["val"], AttributeValue::B(b"legacy/repo".to_vec()));
    assert_eq!(row["rev"], AttributeValue::B(rev.0.to_vec()));

    srv.stop().await;
}

#[tokio::test]
async fn ecr_and_oci_immutable_tag_enforcement_cross_protocol_and_concurrent() {
    let dir = tempdir().unwrap();
    let p = pool(&dir.path().join("ecr-immutable.img"));
    let srv = Running::start(&p).await;

    let (status, _, _) = ecr_call(
        &srv,
        "CreateRepository",
        json!({"repositoryName": "imm/app", "imageTagMutability": "IMMUTABLE"}),
        Some("writer"),
    )
    .await;
    assert_eq!(status, 200);

    let cfg = srv.blob("imm/app", b"{}").await;
    let l1 = srv.blob("imm/app", b"layer-imm-1").await;
    let l2 = srv.blob("imm/app", b"layer-imm-2").await;
    let m1 = crate::support::manifest(&cfg, 2, &l1, 11, None);
    let m2 = crate::support::manifest(&cfg, 2, &l2, 11, None);
    let m1_d = crate::support::digest(&m1);
    let m2_d = crate::support::digest(&m2);
    let m1_str = std::str::from_utf8(&m1).unwrap().to_owned();
    let m2_str = std::str::from_utf8(&m2).unwrap().to_owned();

    // 1. ECR PutImage -> OCI v2 overwrite rejected, idempotent re-push allowed.
    let (status, _, _) = ecr_call(
        &srv,
        "PutImage",
        json!({
            "repositoryName": "imm/app",
            "imageManifest": m1_str,
            "imageManifestMediaType": IMAGE,
            "imageTag": "ecr-first"
        }),
        Some("writer"),
    )
    .await;
    assert_eq!(status, 200);

    let oci_overwrite = srv.put_manifest("imm/app", "ecr-first", &m2).await;
    assert_eq!(oci_overwrite.status, 400);
    let oci_err: Value = serde_json::from_slice(&oci_overwrite.body).unwrap();
    assert_eq!(oci_err["errors"][0]["code"], "DENIED");

    // Idempotent OCI push with identical digest succeeds.
    assert_eq!(
        srv.put_manifest("imm/app", "ecr-first", &m1).await.status,
        201
    );
    let get = srv.get("/v2/imm/app/manifests/ecr-first").await;
    assert_eq!(get.status, 200);
    assert_eq!(
        get.headers
            .get("docker-content-digest")
            .unwrap()
            .to_str()
            .unwrap(),
        m1_d
    );

    // 2. OCI v2 push -> ECR PutImage and OCI v2 overwrites both rejected.
    assert_eq!(
        srv.put_manifest("imm/app", "oci-first", &m1).await.status,
        201
    );

    let (status, _, ecr_err) = ecr_call(
        &srv,
        "PutImage",
        json!({
            "repositoryName": "imm/app",
            "imageManifest": m2_str,
            "imageManifestMediaType": IMAGE,
            "imageTag": "oci-first"
        }),
        Some("writer"),
    )
    .await;
    assert_eq!(status, 400);
    assert_eq!(ecr_err["__type"], "ImageTagAlreadyExistsException");

    let oci_overwrite2 = srv.put_manifest("imm/app", "oci-first", &m2).await;
    assert_eq!(oci_overwrite2.status, 400);
    let oci_err2: Value = serde_json::from_slice(&oci_overwrite2.body).unwrap();
    assert_eq!(oci_err2["errors"][0]["code"], "DENIED");

    // 3. Concurrent ECR vs ECR writes to the same immutable tag: exactly one wins.
    let (r1, r2) = tokio::join!(
        ecr_call(
            &srv,
            "PutImage",
            json!({
                "repositoryName": "imm/app",
                "imageManifest": m1_str,
                "imageManifestMediaType": IMAGE,
                "imageTag": "race-ecr"
            }),
            Some("writer"),
        ),
        ecr_call(
            &srv,
            "PutImage",
            json!({
                "repositoryName": "imm/app",
                "imageManifest": m2_str,
                "imageManifestMediaType": IMAGE,
                "imageTag": "race-ecr"
            }),
            Some("writer"),
        ),
    );
    let winner_digest = match (r1.0, r2.0) {
        (200, 400) => {
            assert_eq!(r2.2["__type"], "ImageTagAlreadyExistsException");
            m1_d.as_str()
        }
        (400, 200) => {
            assert_eq!(r1.2["__type"], "ImageTagAlreadyExistsException");
            m2_d.as_str()
        }
        other => panic!("expected exactly one winner and one immutable rejection, got {other:?}"),
    };
    let get_race = srv.get("/v2/imm/app/manifests/race-ecr").await;
    assert_eq!(get_race.status, 200);
    assert_eq!(
        get_race
            .headers
            .get("docker-content-digest")
            .unwrap()
            .to_str()
            .unwrap(),
        winner_digest
    );

    // 4. Concurrent ECR vs OCI v2 writes to the same immutable tag: exactly one wins.
    let (ecr_res, oci_res) = tokio::join!(
        ecr_call(
            &srv,
            "PutImage",
            json!({
                "repositoryName": "imm/app",
                "imageManifest": m1_str,
                "imageManifestMediaType": IMAGE,
                "imageTag": "race-cross"
            }),
            Some("writer"),
        ),
        srv.put_manifest("imm/app", "race-cross", &m2),
    );
    let cross_winner = match (ecr_res.0, oci_res.status) {
        (200, 400) => {
            let err: Value = serde_json::from_slice(&oci_res.body).unwrap();
            assert_eq!(err["errors"][0]["code"], "DENIED");
            m1_d.as_str()
        }
        (400, 201) => {
            assert_eq!(ecr_res.2["__type"], "ImageTagAlreadyExistsException");
            m2_d.as_str()
        }
        other => panic!(
            "expected exactly one cross-protocol winner and one immutable rejection, got {other:?}"
        ),
    };
    let get_cross = srv.get("/v2/imm/app/manifests/race-cross").await;
    assert_eq!(get_cross.status, 200);
    assert_eq!(
        get_cross
            .headers
            .get("docker-content-digest")
            .unwrap()
            .to_str()
            .unwrap(),
        cross_winner
    );

    srv.stop().await;
}

#[tokio::test]
async fn ecr_force_delete_preserves_ambiguous_uploads_beyond_max_query_limit() {
    let dir = tempdir().unwrap();
    let p = pool(&dir.path().join("ecr-delete-paginated-uploads.img"));
    let srv = Running::start(&p).await;

    for repo in ["other/app", "target/app"] {
        let (status, _, _) = ecr_call(
            &srv,
            "CreateRepository",
            json!({"repositoryName": repo}),
            Some("writer"),
        )
        .await;
        assert_eq!(status, 200);
    }

    let live = srv.begin("target/app").await;
    let live_id = path(&live).rsplit('/').next().unwrap().to_owned();
    let uploads_tid = srv
        .tables
        .ensure_table(&contracts::table::platform_specs::registry_uploads_spec())
        .unwrap();
    let make_upload_item = |kind: &str, item_key: &str, payload: Vec<u8>| {
        let rev = model::ChunkId::from_bytes(&payload);
        BTreeMap::from([
            ("record_kind".to_owned(), AttributeValue::S(kind.to_owned())),
            (
                "item_key".to_owned(),
                AttributeValue::S(item_key.to_owned()),
            ),
            ("val".to_owned(), AttributeValue::B(payload)),
            ("rev".to_owned(), AttributeValue::B(rev.0.to_vec())),
        ])
    };
    let future_expires = model::time::now_secs() + 3600;

    // Seed MAX_QUERY_LIMIT + 5 uploads for `other/app` that sort ahead of `target/app`'s upload,
    // plus `target/app`'s upload and markers on page 2.
    let other_count = MAX_QUERY_LIMIT + 5;
    let mut ops = Vec::with_capacity(other_count + 4);
    for i in 0..other_count {
        let id = format!("!legacy-{i:04}");
        let val = serde_json::to_vec(&json!({
            "id": id,
            "repo": "other/app",
            "owner": "writer",
            "bytes": 0,
            "parts": 0,
            "phase": "open",
            "expires": future_expires,
            "digest": null,
            "cleanup": 0
        }))
        .unwrap();
        ops.push(BatchWriteOp::Put(make_upload_item("upload", &id, val)));
    }

    let target_id = "zzzz-target-upload";
    let target_val = serde_json::to_vec(&json!({
        "id": target_id,
        "repo": "target/app",
        "owner": "writer",
        "bytes": 16,
        "parts": 1,
        "phase": "open",
        "expires": future_expires,
        "digest": null,
        "cleanup": 0
    }))
    .unwrap();
    ops.push(BatchWriteOp::Put(make_upload_item(
        "upload", target_id, target_val,
    )));
    let target_part_sk = format!("{target_id}/00000000");
    ops.push(BatchWriteOp::Put(make_upload_item(
        "part",
        &target_part_sk,
        b"{}".to_vec(),
    )));
    ops.push(BatchWriteOp::Put(make_upload_item(
        "gc",
        target_id,
        b"{}".to_vec(),
    )));
    let target_expiry_sk = format!("{future_expires:020}/{target_id}");
    ops.push(BatchWriteOp::Put(make_upload_item(
        "expiry",
        &target_expiry_sk,
        b"{}".to_vec(),
    )));

    for chunk in ops.chunks(25) {
        srv.tables
            .tables()
            .batch_write(&BatchWriteReq {
                tables: vec![BatchWriteTableOps {
                    table_id: uploads_tid,
                    ops: chunk.to_vec(),
                }],
            })
            .unwrap();
    }

    let (status, _, _) = ecr_call(
        &srv,
        "DeleteRepository",
        json!({"repositoryName": "target/app", "force": true}),
        Some("writer"),
    )
    .await;
    assert_eq!(status, 200);

    let has_row = |kind: &str, item_key: &str| {
        srv.tables
            .tables()
            .get_item(&GetItemReq {
                table_id: uploads_tid,
                key: TableKey {
                    pk: KeyScalar::String(kind.to_owned()),
                    sk: Some(KeyScalar::String(item_key.to_owned())),
                },
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            })
            .unwrap()
            .item
            .is_some()
    };

    assert!(!has_row("upload", &live_id));
    assert_eq!(srv.gateway.durable_spool_counters().unwrap(), (0, 0));

    // Name-only legacy metadata cannot prove ownership. Keep all evidence.
    assert!(has_row("upload", target_id));
    assert!(has_row("part", &target_part_sk));
    assert!(has_row("gc", target_id));
    assert!(has_row("expiry", &target_expiry_sk));

    // Unrelated repository uploads remain intact.
    assert!(has_row("upload", "!legacy-0000"));
    assert!(has_row(
        "upload",
        &format!("!legacy-{:04}", other_count - 1)
    ));

    srv.stop().await;
}
