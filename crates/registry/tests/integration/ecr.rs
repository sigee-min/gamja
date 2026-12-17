use crate::support::{
    DATASET, IMAGE, Running, list_upload_keys, load_upload_val, path, pool, save_upload_val,
};
use contracts::{
    table::{
        AttributeValue, BatchWriteOp, BatchWriteReq, BatchWriteTableOps, GetItemReq, KeyCondition,
        KeyScalar, MAX_QUERY_LIMIT, PlatformTableClient, PutItemReq, QueryReq, ReturnValues,
        TableId, TableKey,
        platform_specs::{registry_manifests_spec, registry_tags_spec},
    },
    test_support::{MemObjects, MemTable},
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

async fn ecr_ok(srv: &Running, action: &str, payload: Value, who: Option<&str>) -> Value {
    let (status, ct, body) = ecr_call(srv, action, payload, who).await;
    assert_eq!(status, 200, "{action}: body={body}");
    assert_eq!(ct, ECR_CONTENT_TYPE, "{action}");
    body
}

async fn ecr_err(
    srv: &Running,
    action: &str,
    payload: Value,
    who: Option<&str>,
    expected_type: &str,
) -> Value {
    let (status, ct, body) = ecr_call(srv, action, payload, who).await;
    assert_eq!(status, 400, "{action}: body={body}");
    assert_eq!(ct, ECR_CONTENT_TYPE, "{action}");
    assert_eq!(body["__type"], expected_type, "{action}: body={body}");
    body
}

fn raw_get_item(
    tables: &PlatformTableClient,
    table_id: TableId,
    pk: &str,
    sk: &str,
) -> Option<BTreeMap<String, AttributeValue>> {
    tables
        .tables()
        .get_item(&GetItemReq {
            table_id,
            key: TableKey {
                pk: KeyScalar::String(pk.to_owned()),
                sk: Some(KeyScalar::String(sk.to_owned())),
            },
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })
        .unwrap()
        .item
}

fn raw_put_item(
    tables: &PlatformTableClient,
    table_id: TableId,
    item: BTreeMap<String, AttributeValue>,
) {
    tables
        .tables()
        .put_item(&PutItemReq {
            table_id,
            item,
            condition: None,
            return_values: ReturnValues::None,
        })
        .unwrap();
}

fn content_digest(headers: &http::HeaderMap) -> &str {
    headers
        .get("docker-content-digest")
        .unwrap()
        .to_str()
        .unwrap()
}

fn failure_codes(body: &Value) -> Vec<&str> {
    body["failures"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["failureCode"].as_str().unwrap())
        .collect()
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

    // Unauthenticated fails closed with UnrecognizedClientException; reader cannot create repos.
    ecr_err(
        &srv,
        "DescribeRepositories",
        json!({}),
        None,
        "UnrecognizedClientException",
    )
    .await;
    ecr_err(
        &srv,
        "CreateRepository",
        json!({"repositoryName": "team/app"}),
        Some("reader"),
        "AccessDeniedException",
    )
    .await;

    // GetAuthorizationToken delegates to injected EcrHook.
    let body = ecr_ok(&srv, "GetAuthorizationToken", json!({}), Some("reader")).await;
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
        let body = ecr_ok(
            &srv,
            "CreateRepository",
            json!({"repositoryName": name, "imageTagMutability": mutability}),
            Some("writer"),
        )
        .await;
        let repo = &body["repository"];
        assert_eq!(repo["registryId"], "123456789012");
        assert_eq!(repo["repositoryName"], name);
        assert_eq!(
            repo["repositoryUri"],
            format!("registry.example.test/{name}")
        );
        assert_eq!(
            repo["repositoryArn"],
            format!("custom:ecr:us-east-1:123456789012:repository/{name}")
        );
        assert_eq!(repo["imageTagMutability"], mutability);
        assert!(repo["createdAt"].as_u64().unwrap() > 0);
    }

    ecr_err(
        &srv,
        "CreateRepository",
        json!({"repositoryName": "alpha/svc"}),
        Some("writer"),
        "RepositoryAlreadyExistsException",
    )
    .await;

    // DescribeRepositories pagination (maxResults=2 -> nextToken -> page 2).
    let p1 = ecr_ok(
        &srv,
        "DescribeRepositories",
        json!({"maxResults": 2}),
        Some("writer"),
    )
    .await;
    assert_eq!(p1["repositories"].as_array().unwrap().len(), 2);
    assert_eq!(p1["repositories"][0]["repositoryName"], "alpha/svc");
    assert_eq!(p1["repositories"][1]["repositoryName"], "beta/svc");
    let token = p1["nextToken"].as_str().unwrap().to_owned();

    let p2 = ecr_ok(
        &srv,
        "DescribeRepositories",
        json!({"maxResults": 2, "nextToken": token}),
        Some("writer"),
    )
    .await;
    assert_eq!(p2["repositories"].as_array().unwrap().len(), 1);
    assert_eq!(p2["repositories"][0]["repositoryName"], "gamma/svc");
    assert!(p2.get("nextToken").is_none());

    // DescribeRepositories by name + missing repo error.
    let by_name = ecr_ok(
        &srv,
        "DescribeRepositories",
        json!({"repositoryNames": ["beta/svc"]}),
        Some("reader"),
    )
    .await;
    assert_eq!(
        by_name["repositories"][0]["imageTagMutability"],
        "IMMUTABLE"
    );

    ecr_err(
        &srv,
        "DescribeRepositories",
        json!({"repositoryNames": ["does/not-exist"]}),
        Some("writer"),
        "RepositoryNotFoundException",
    )
    .await;

    srv.stop().await;
}

#[tokio::test]
async fn ecr_standalone_get_authorization_token_fails_closed() {
    let dir = tempdir().unwrap();
    let p = pool(&dir.path().join("ecr-no-hook.img"));
    let srv = Running::start(&p).await;

    ecr_err(
        &srv,
        "GetAuthorizationToken",
        json!({}),
        Some("writer"),
        "AccessDeniedException",
    )
    .await;

    srv.stop().await;
}

#[tokio::test]
async fn ecr_delete_repository_reclaims_catalog_and_staging() {
    let dir = tempdir().unwrap();
    let p = pool(&dir.path().join("ecr-delete.img"));
    let srv = Running::start(&p).await;

    ecr_ok(
        &srv,
        "CreateRepository",
        json!({"repositoryName": "cleanup/app"}),
        Some("writer"),
    )
    .await;

    // Push blobs + 2 tagged manifests via OCI v2.
    let cfg = b"{\"architecture\":\"amd64\"}";
    let layer = b"layer-bytes-1";
    let cfg_d = srv.blob("cleanup/app", cfg).await;
    let layer_d = srv.blob("cleanup/app", layer).await;
    let m1 = manifest_json(&cfg_d, cfg.len(), &layer_d, layer.len());
    let put1 = srv.put_manifest("cleanup/app", "v1", &m1).await;
    assert_eq!(put1.status, 201);
    let m1_digest = content_digest(&put1.headers).to_owned();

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
    assert_eq!(
        srv.put_manifest("cleanup/app", &ref_d, &ref_m).await.status,
        201
    );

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
    raw_put_item(
        &srv.tables,
        gc_tid,
        BTreeMap::from([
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
    );

    // Non-force delete fails closed with RepositoryNotEmptyException.
    ecr_err(
        &srv,
        "DeleteRepository",
        json!({"repositoryName": "cleanup/app", "force": false}),
        Some("writer"),
        "RepositoryNotEmptyException",
    )
    .await;

    // Force delete succeeds and leaves ZERO residual rows in repos, tags, manifests, and gc.
    let body = ecr_ok(
        &srv,
        "DeleteRepository",
        json!({"repositoryName": "cleanup/app", "force": true}),
        Some("writer"),
    )
    .await;
    assert_eq!(body["repository"]["repositoryName"], "cleanup/app");

    for (spec, pk_attr, pk_val) in [
        (
            contracts::table::platform_specs::registry_tags_spec(),
            "repo",
            "cleanup/app",
        ),
        (
            contracts::table::platform_specs::registry_manifests_spec(),
            "repo",
            "cleanup/app",
        ),
        (
            contracts::table::platform_specs::registry_repos_spec(),
            "catalog",
            "repos",
        ),
        (
            contracts::table::platform_specs::registry_gc_spec(),
            "gc_kind",
            "manifest",
        ),
    ] {
        assert_eq!(
            count_repo_rows(
                &srv.tables,
                srv.tables.ensure_or_resolve(&spec).unwrap(),
                pk_attr,
                pk_val
            ),
            0,
            "{pk_attr}={pk_val}"
        );
    }
    assert!(load_upload_val(&srv.tables, &key).is_none());
    assert_eq!(srv.gateway.durable_spool_counters().unwrap(), (0, 0));
    for prefix in ["upload/", "part/", "gc/", "expiry/", "intent/"] {
        assert!(list_upload_keys(&srv.tables, prefix).is_empty(), "{prefix}");
    }

    // Deleting again returns RepositoryNotFoundException.
    ecr_err(
        &srv,
        "DeleteRepository",
        json!({"repositoryName": "cleanup/app", "force": true}),
        Some("writer"),
        "RepositoryNotFoundException",
    )
    .await;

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

    // 1. Push blobs + tagged & untagged manifests via OCI v2.
    ecr_ok(
        &srv,
        "CreateRepository",
        json!({"repositoryName": "cross/app", "imageTagMutability": "IMMUTABLE"}),
        Some("writer"),
    )
    .await;
    let cfg = b"{\"os\":\"linux\"}";
    let (layer1, layer2) = (b"layer-one", b"layer-two");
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
    let layers_resp = ecr_ok(
        &srv,
        "BatchCheckLayerAvailability",
        json!({"repositoryName": "cross/app", "layerDigests": [layer1_d, missing_d, "not-a-digest"]}),
        Some("reader"),
    )
    .await;
    assert_eq!(layers_resp["layers"].as_array().unwrap().len(), 2);
    assert_eq!(layers_resp["layers"][0]["layerAvailability"], "AVAILABLE");
    assert_eq!(layers_resp["layers"][0]["layerSize"], layer1.len() as u64);
    assert_eq!(layers_resp["layers"][1]["layerAvailability"], "UNAVAILABLE");
    assert_eq!(failure_codes(&layers_resp), vec!["InvalidLayerDigest"]);

    // 3. ListImages with tagStatus filters (TAGGED, UNTAGGED, ALL) + pagination.
    let tagged = ecr_ok(
        &srv,
        "ListImages",
        json!({"repositoryName": "cross/app", "filter": {"tagStatus": "TAGGED"}}),
        Some("reader"),
    )
    .await;
    assert_eq!(tagged["imageIds"].as_array().unwrap().len(), 1);
    assert_eq!(tagged["imageIds"][0]["imageTag"], "v1");
    assert_eq!(tagged["imageIds"][0]["imageDigest"], m1_d);

    let untagged = ecr_ok(
        &srv,
        "ListImages",
        json!({"repositoryName": "cross/app", "filter": {"tagStatus": "UNTAGGED"}}),
        Some("reader"),
    )
    .await;
    assert_eq!(untagged["imageIds"].as_array().unwrap().len(), 1);
    assert_eq!(untagged["imageIds"][0]["imageDigest"], m2_d);
    assert!(untagged["imageIds"][0].get("imageTag").is_none());

    let page1 = ecr_ok(
        &srv,
        "ListImages",
        json!({"repositoryName": "cross/app", "filter": {"tagStatus": "ALL"}, "maxResults": 1}),
        Some("reader"),
    )
    .await;
    assert_eq!(page1["imageIds"].as_array().unwrap().len(), 1);
    let tok = page1["nextToken"].as_str().unwrap().to_owned();
    let page2 = ecr_ok(
        &srv,
        "ListImages",
        json!({"repositoryName": "cross/app", "maxResults": 1, "nextToken": tok}),
        Some("reader"),
    )
    .await;
    assert_eq!(page2["imageIds"].as_array().unwrap().len(), 1);
    assert!(page2.get("nextToken").is_none());

    // 4. DescribeImages returns full metadata.
    let desc = ecr_ok(
        &srv,
        "DescribeImages",
        json!({"repositoryName": "cross/app", "imageIds": [{"imageTag": "v1"}]}),
        Some("reader"),
    )
    .await;
    assert_eq!(desc["imageDetails"].as_array().unwrap().len(), 1);
    assert_eq!(desc["imageDetails"][0]["imageDigest"], m1_d);
    assert_eq!(desc["imageDetails"][0]["imageTags"], json!(["v1"]));
    assert_eq!(desc["imageDetails"][0]["imageSizeInBytes"], m1.len() as u64);
    assert_eq!(desc["imageDetails"][0]["imageManifestMediaType"], IMAGE);
    assert!(desc["imageDetails"][0]["imagePushedAt"].as_u64().unwrap() > 0);

    // 5. BatchGetImage returns manifests + per-item failures.
    let batch_get = ecr_ok(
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
    assert_eq!(batch_get["images"].as_array().unwrap().len(), 1);
    assert_eq!(
        batch_get["images"][0]["imageManifest"].as_str().unwrap(),
        std::str::from_utf8(&m1).unwrap()
    );
    assert_eq!(
        failure_codes(&batch_get),
        vec!["ImageNotFound", "InvalidImageTag", "InvalidImageDigest"]
    );

    // 6. PutImage via ECR (immutable repo rejects overwriting v1 with different digest).
    let m2_str = std::str::from_utf8(&m2).unwrap();
    ecr_err(
        &srv,
        "PutImage",
        json!({"repositoryName": "cross/app", "imageManifest": m2_str, "imageManifestMediaType": IMAGE, "imageTag": "v1"}),
        Some("writer"),
        "ImageTagAlreadyExistsException",
    )
    .await;

    // PutImage with new tag "ecr-v2" succeeds and is pullable via OCI v2!
    let put_resp = ecr_ok(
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
    assert_eq!(put_resp["image"]["imageId"]["imageDigest"], m2_d);
    assert_eq!(put_resp["image"]["imageId"]["imageTag"], "ecr-v2");

    let oci_get = srv.get("/v2/cross/app/manifests/ecr-v2").await;
    assert_eq!(oci_get.status, 200);
    assert_eq!(oci_get.body, m2);
    assert_eq!(content_digest(&oci_get.headers), m2_d);

    // 7. BatchDeleteImage deletes tag + digest and reports partial failures.
    let batch_del = ecr_ok(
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
    assert!(batch_del["imageIds"].as_array().unwrap().len() >= 2);
    assert_eq!(
        failure_codes(&batch_del),
        vec!["ImageNotFound", "InvalidImageDigest"]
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
    raw_put_item(
        &srv.tables,
        tid,
        BTreeMap::from([
            ("catalog".to_owned(), AttributeValue::S("repos".to_owned())),
            (
                "repo".to_owned(),
                AttributeValue::S("legacy/repo".to_owned()),
            ),
            ("val".to_owned(), AttributeValue::B(legacy_val)),
            ("rev".to_owned(), AttributeValue::B(rev.0.to_vec())),
        ]),
    );

    ecr_err(
        &srv,
        "DescribeRepositories",
        json!({"repositoryNames": ["legacy/repo"]}),
        Some("reader"),
        "InvalidParameterException",
    )
    .await;
    ecr_err(
        &srv,
        "DeleteRepository",
        json!({"repositoryName": "legacy/repo"}),
        Some("writer"),
        "InvalidParameterException",
    )
    .await;
    let row = raw_get_item(&srv.tables, tid, "repos", "legacy/repo").unwrap();
    assert_eq!(row["val"], AttributeValue::B(b"legacy/repo".to_vec()));
    assert_eq!(row["rev"], AttributeValue::B(rev.0.to_vec()));

    srv.stop().await;
}

#[tokio::test]
async fn ecr_and_oci_immutable_tag_enforcement_cross_protocol_and_concurrent() {
    let dir = tempdir().unwrap();
    let p = pool(&dir.path().join("ecr-immutable.img"));
    let srv = Running::start(&p).await;

    ecr_ok(
        &srv,
        "CreateRepository",
        json!({"repositoryName": "imm/app", "imageTagMutability": "IMMUTABLE"}),
        Some("writer"),
    )
    .await;

    let cfg = srv.blob("imm/app", b"{}").await;
    let l1 = srv.blob("imm/app", b"layer-imm-1").await;
    let l2 = srv.blob("imm/app", b"layer-imm-2").await;
    let m1 = crate::support::manifest(&cfg, 2, &l1, 11, None);
    let m2 = crate::support::manifest(&cfg, 2, &l2, 11, None);
    let m1_d = crate::support::digest(&m1);
    let m2_d = crate::support::digest(&m2);
    let m1_str = std::str::from_utf8(&m1).unwrap().to_owned();
    let m2_str = std::str::from_utf8(&m2).unwrap().to_owned();
    let put_payload = |manifest: &str, tag: &str| {
        json!({
            "repositoryName": "imm/app",
            "imageManifest": manifest,
            "imageManifestMediaType": IMAGE,
            "imageTag": tag
        })
    };

    // 1. ECR PutImage -> OCI v2 overwrite rejected, idempotent re-push allowed.
    ecr_ok(
        &srv,
        "PutImage",
        put_payload(&m1_str, "ecr-first"),
        Some("writer"),
    )
    .await;
    let oci_overwrite = srv.put_manifest("imm/app", "ecr-first", &m2).await;
    assert_eq!(oci_overwrite.status, 400);
    assert_eq!(
        serde_json::from_slice::<Value>(&oci_overwrite.body).unwrap()["errors"][0]["code"],
        "DENIED"
    );

    assert_eq!(
        srv.put_manifest("imm/app", "ecr-first", &m1).await.status,
        201
    );
    let get = srv.get("/v2/imm/app/manifests/ecr-first").await;
    assert_eq!(get.status, 200);
    assert_eq!(content_digest(&get.headers), m1_d);

    // 2. OCI v2 push -> ECR PutImage and OCI v2 overwrites both rejected.
    assert_eq!(
        srv.put_manifest("imm/app", "oci-first", &m1).await.status,
        201
    );
    ecr_err(
        &srv,
        "PutImage",
        put_payload(&m2_str, "oci-first"),
        Some("writer"),
        "ImageTagAlreadyExistsException",
    )
    .await;
    let oci_overwrite2 = srv.put_manifest("imm/app", "oci-first", &m2).await;
    assert_eq!(oci_overwrite2.status, 400);
    assert_eq!(
        serde_json::from_slice::<Value>(&oci_overwrite2.body).unwrap()["errors"][0]["code"],
        "DENIED"
    );

    // 3. Concurrent ECR vs ECR writes to the same immutable tag: exactly one wins.
    let (r1, r2) = tokio::join!(
        ecr_call(
            &srv,
            "PutImage",
            put_payload(&m1_str, "race-ecr"),
            Some("writer")
        ),
        ecr_call(
            &srv,
            "PutImage",
            put_payload(&m2_str, "race-ecr"),
            Some("writer")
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
    assert_eq!(content_digest(&get_race.headers), winner_digest);

    // 4. Concurrent ECR vs OCI v2 writes to the same immutable tag: exactly one wins.
    let (ecr_res, oci_res) = tokio::join!(
        ecr_call(
            &srv,
            "PutImage",
            put_payload(&m1_str, "race-cross"),
            Some("writer")
        ),
        srv.put_manifest("imm/app", "race-cross", &m2),
    );
    let cross_winner = match (ecr_res.0, oci_res.status) {
        (200, 400) => {
            assert_eq!(
                serde_json::from_slice::<Value>(&oci_res.body).unwrap()["errors"][0]["code"],
                "DENIED"
            );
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
    assert_eq!(content_digest(&get_cross.headers), cross_winner);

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

    ecr_ok(
        &srv,
        "DeleteRepository",
        json!({"repositoryName": "target/app", "force": true}),
        Some("writer"),
    )
    .await;

    let has_row = |kind: &str, item_key: &str| {
        raw_get_item(&srv.tables, uploads_tid, kind, item_key).is_some()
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

#[tokio::test]
async fn ecr_image_lookups_propagate_storage_and_corruption_errors() {
    let mem = Arc::new(MemTable::new());
    let fail_get_table = Arc::new(parking_lot::Mutex::new(None));
    let fail = Arc::clone(&fail_get_table);
    let client = contracts::test_support::HookedTable::new(mem.clone())
        .on_get(move |port, req| {
            if *fail.lock() == Some(req.table_id) {
                return Err(model::Error::backend_message(
                    "injected-secret-table-read-failure",
                ));
            }
            port.get_item(req)
        })
        .platform_client(mem);
    let srv = Running::with_stores(Arc::new(MemObjects::new()), client, |_| {}).await;
    ecr_ok(
        &srv,
        "CreateRepository",
        json!({"repositoryName": "fault/app"}),
        Some("writer"),
    )
    .await;

    let cfg = b"{\"os\":\"linux\"}";
    let layer = b"fault-layer";
    let cfg_d = srv.blob("fault/app", cfg).await;
    let layer_d = srv.blob("fault/app", layer).await;
    let manifest = manifest_json(&cfg_d, cfg.len(), &layer_d, layer.len());
    let digest = sha(&manifest);
    assert_eq!(
        srv.put_manifest("fault/app", "v1", &manifest).await.status,
        201
    );

    let tags_tid = srv.tables.ensure_table(&registry_tags_spec()).unwrap();
    let manifests_tid = srv.tables.ensure_table(&registry_manifests_spec()).unwrap();
    let manifest_sk = format!("m/{}", digest.strip_prefix("sha256:").unwrap());

    let tag_id = json!({"imageTag": "v1"});
    let digest_id = json!({"imageDigest": digest});
    let combined_id = json!({"imageTag": "v1", "imageDigest": digest});
    let tag_and_combined = [("tag", &tag_id), ("combined", &combined_id)];
    let all_ids = [
        ("tag", &tag_id),
        ("digest", &digest_id),
        ("combined", &combined_id),
    ];

    enum Fault<'a> {
        InjectedRead(TableId),
        CorruptRow {
            table_id: TableId,
            sk: &'a str,
            bad_bytes: &'a [u8],
        },
    }
    struct FaultRow<'a> {
        name: &'a str,
        fault: Fault<'a>,
        secret_marker: &'a str,
        ids: &'a [(&'a str, &'a Value)],
    }

    let cases = [
        FaultRow {
            name: "tag-read",
            fault: Fault::InjectedRead(tags_tid),
            secret_marker: "injected-secret-table-read-failure",
            ids: &tag_and_combined,
        },
        FaultRow {
            name: "manifest-read",
            fault: Fault::InjectedRead(manifests_tid),
            secret_marker: "injected-secret-table-read-failure",
            ids: &all_ids,
        },
        FaultRow {
            name: "malformed-tag",
            fault: Fault::CorruptRow {
                table_id: tags_tid,
                sk: "v1!v1",
                bad_bytes: b"{corrupt-tag-payload",
            },
            secret_marker: "corrupt-tag-payload",
            ids: &tag_and_combined,
        },
        FaultRow {
            name: "malformed-manifest",
            fault: Fault::CorruptRow {
                table_id: manifests_tid,
                sk: &manifest_sk,
                bad_bytes: b"{corrupt-manifest-payload",
            },
            secret_marker: "corrupt-manifest-payload",
            ids: &all_ids,
        },
    ];
    let ops = [
        ("DescribeImages", "reader"),
        ("BatchGetImage", "reader"),
        ("BatchDeleteImage", "writer"),
    ];

    for row in &cases {
        let saved = match row.fault {
            Fault::InjectedRead(tid) => {
                *fail_get_table.lock() = Some(tid);
                None
            }
            Fault::CorruptRow {
                table_id,
                sk,
                bad_bytes,
            } => {
                let orig = raw_get_item(&srv.tables, table_id, "fault/app", sk)
                    .expect("seeded row must exist");
                let mut corrupted = orig.clone();
                let bad_rev = model::ChunkId::from_bytes(bad_bytes);
                corrupted.insert("val".into(), AttributeValue::B(bad_bytes.to_vec()));
                corrupted.insert("rev".into(), AttributeValue::B(bad_rev.0.to_vec()));
                raw_put_item(&srv.tables, table_id, corrupted);
                Some((table_id, orig))
            }
        };

        for (action, actor) in ops {
            for &(id_kind, id) in row.ids {
                let case = format!("{}/{action}/{id_kind}", row.name);
                let (status, ct, body) = ecr_call(
                    &srv,
                    action,
                    json!({"repositoryName": "fault/app", "imageIds": [id]}),
                    Some(actor),
                )
                .await;
                assert_eq!(status, 500, "{case}: body={body}");
                assert_eq!(ct, ECR_CONTENT_TYPE, "{case}");
                assert_eq!(body["__type"], "ServerException", "{case}: body={body}");
                let message = body["message"].as_str().unwrap_or("");
                assert!(
                    !message.contains(row.secret_marker),
                    "{case}: leaked raw detail in message={message}"
                );

                if action == "BatchDeleteImage" {
                    let prev_fault = fail_get_table.lock().take();
                    assert!(
                        raw_get_item(&srv.tables, tags_tid, "fault/app", "v1!v1").is_some(),
                        "{case}: tag row must remain intact"
                    );
                    assert!(
                        raw_get_item(&srv.tables, manifests_tid, "fault/app", &manifest_sk)
                            .is_some(),
                        "{case}: manifest row must remain intact"
                    );
                    *fail_get_table.lock() = prev_fault;
                }
            }
        }

        *fail_get_table.lock() = None;
        if let Some((table_id, orig)) = saved {
            raw_put_item(&srv.tables, table_id, orig);
        }
        let by_tag = srv.get("/v2/fault/app/manifests/v1").await;
        assert_eq!(
            by_tag.status, 200,
            "{}: tag must resolve after fault clears",
            row.name
        );
        assert_eq!(
            by_tag.body, manifest,
            "{}: manifest bytes changed",
            row.name
        );
        assert_eq!(
            srv.get(&format!("/v2/fault/app/manifests/{digest}"))
                .await
                .status,
            200,
            "{}: digest must resolve",
            row.name
        );
    }

    srv.stop().await;
}

#[tokio::test]
async fn ecr_image_lookups_preserve_genuine_absence_validation_and_filtering() {
    let tables = PlatformTableClient::from_unified(Arc::new(MemTable::new()));
    let srv = Running::with_stores(Arc::new(MemObjects::new()), tables, |_| {}).await;
    ecr_ok(
        &srv,
        "CreateRepository",
        json!({"repositoryName": "compat/app"}),
        Some("writer"),
    )
    .await;

    let cfg = b"{\"os\":\"linux\"}";
    let (l1, l2) = (b"compat-layer-1", b"compat-layer-2");
    let cfg_d = srv.blob("compat/app", cfg).await;
    let l1_d = srv.blob("compat/app", l1).await;
    let l2_d = srv.blob("compat/app", l2).await;
    let m1 = manifest_json(&cfg_d, cfg.len(), &l1_d, l1.len());
    let m2 = manifest_json(&cfg_d, cfg.len(), &l2_d, l2.len());
    let (m1_d, m2_d) = (sha(&m1), sha(&m2));
    assert_eq!(srv.put_manifest("compat/app", "v1", &m1).await.status, 201);
    assert_eq!(srv.put_manifest("compat/app", "v2", &m2).await.status, 201);

    let missing_d = format!("sha256:{}", "e".repeat(64));

    // Repository-not-found preserved across all three operations.
    for (action, actor) in [
        ("DescribeImages", "reader"),
        ("BatchGetImage", "reader"),
        ("BatchDeleteImage", "writer"),
    ] {
        ecr_err(
            &srv,
            action,
            json!({"repositoryName": "compat/missing", "imageIds": [{"imageTag": "v1"}]}),
            Some(actor),
            "RepositoryNotFoundException",
        )
        .await;
    }

    // Explicit-ID DescribeImages: genuine misses & mismatches -> ImageNotFoundException;
    // malformed identifiers -> InvalidParameterException.
    for (id, expected) in [
        (json!({"imageTag": "missing"}), "ImageNotFoundException"),
        (json!({"imageDigest": missing_d}), "ImageNotFoundException"),
        (
            json!({"imageTag": "v1", "imageDigest": m2_d}),
            "ImageNotFoundException",
        ),
        (json!({"imageTag": "bad/tag"}), "InvalidParameterException"),
        (
            json!({"imageDigest": "bad-digest"}),
            "InvalidParameterException",
        ),
        (json!({}), "InvalidParameterException"),
    ] {
        ecr_err(
            &srv,
            "DescribeImages",
            json!({"repositoryName": "compat/app", "imageIds": [id]}),
            Some("reader"),
            expected,
        )
        .await;
    }

    let expected_failures = vec![
        "ImageNotFound",
        "ImageNotFound",
        "ImageNotFound",
        "InvalidImageTag",
        "InvalidImageDigest",
        "MissingDigestAndTag",
    ];

    // BatchGetImage: mixed success/missing/mismatch/malformed batch + media filtering.
    let get_resp = ecr_ok(
        &srv,
        "BatchGetImage",
        json!({
            "repositoryName": "compat/app",
            "imageIds": [
                {"imageTag": "v1", "imageDigest": m1_d},
                {"imageTag": "missing"},
                {"imageDigest": missing_d},
                {"imageTag": "v1", "imageDigest": m2_d},
                {"imageTag": "bad/tag"},
                {"imageDigest": "bad-digest"},
                {}
            ]
        }),
        Some("reader"),
    )
    .await;
    assert_eq!(get_resp["images"].as_array().unwrap().len(), 1);
    assert_eq!(get_resp["images"][0]["imageId"]["imageDigest"], m1_d);
    assert_eq!(failure_codes(&get_resp), expected_failures);

    let filtered = ecr_ok(
        &srv,
        "BatchGetImage",
        json!({
            "repositoryName": "compat/app",
            "imageIds": [{"imageTag": "v1"}],
            "acceptedMediaTypes": ["application/vnd.docker.distribution.manifest.v2+json"]
        }),
        Some("reader"),
    )
    .await;
    assert!(filtered["images"].as_array().unwrap().is_empty());
    assert_eq!(failure_codes(&filtered), vec!["ImageNotFound"]);

    // BatchDeleteImage: mixed success/missing/mismatch/malformed batch.
    let del_resp = ecr_ok(
        &srv,
        "BatchDeleteImage",
        json!({
            "repositoryName": "compat/app",
            "imageIds": [
                {"imageTag": "v2", "imageDigest": m2_d},
                {"imageTag": "v1", "imageDigest": m2_d},
                {"imageTag": "missing"},
                {"imageDigest": missing_d},
                {"imageTag": "bad/tag"},
                {"imageDigest": "bad-digest"},
                {}
            ]
        }),
        Some("writer"),
    )
    .await;
    assert_eq!(del_resp["imageIds"].as_array().unwrap().len(), 1);
    assert_eq!(del_resp["imageIds"][0]["imageTag"], "v2");
    assert_eq!(del_resp["imageIds"][0]["imageDigest"], m2_d);
    assert_eq!(failure_codes(&del_resp), expected_failures);
    assert_eq!(srv.get("/v2/compat/app/manifests/v1").await.status, 200);
    assert_eq!(srv.get("/v2/compat/app/manifests/v2").await.status, 404);

    srv.stop().await;
}
