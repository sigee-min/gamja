use crate::{
    IdVaultConfig, IdVaultService,
    crypto::UnsealProvider,
    idp::InMemoryMailSender,
    tables::{VaultStore, ensure_vault_tables},
};
use auth::{Authority, Config as AuthConfig};
use contracts::{
    replication::ReplicaGroupId,
    table::{
        EnsurePlatformTablesReply, EnsurePlatformTablesRequest, EnsuredPlatformTable,
        PartitionDirectoryPort, PartitionDirectorySnapshot, PartitionId, PartitionRange,
        PlatformTableClient, PlatformTableEnsurePort, TableId, TableName, TablePort, TableSchema,
    },
};
use model::{Error, Result, time::now_ms};
use std::sync::Arc;
use table::engine::TableEngine;
use tempfile::TempDir;

struct LocalTableEnsure {
    engine: Arc<TableEngine>,
}

impl PlatformTableEnsurePort for LocalTableEnsure {
    fn ensure_platform_tables(
        &self,
        req: &EnsurePlatformTablesRequest,
    ) -> Result<EnsurePlatformTablesReply> {
        req.validate()?;
        let mut next_id = self
            .engine
            .list_tables()?
            .iter()
            .map(|s| s.id.get())
            .max()
            .unwrap_or(0)
            .saturating_add(1)
            .max(1);
        let mut ensured = Vec::new();
        for spec in &req.tables {
            let tname = TableName::parse(&spec.name)?;
            match self.engine.get_table_schema_by_name(&tname) {
                Ok(existing) => {
                    ensured.push(EnsuredPlatformTable {
                        table_id: existing.id,
                        name: existing.name.clone(),
                        service: spec.service,
                        created: false,
                    });
                }
                Err(Error::NotFound) => {
                    let tid = TableId(next_id);
                    next_id += 1;
                    let schema = spec.to_table_schema(tid, now_ms())?;
                    self.engine.create_table(&schema)?;
                    ensured.push(EnsuredPlatformTable {
                        table_id: tid,
                        name: tname.to_string(),
                        service: spec.service,
                        created: true,
                    });
                }
                Err(e) => return Err(e),
            }
        }
        Ok(EnsurePlatformTablesReply { tables: ensured })
    }
}

impl PartitionDirectoryPort for LocalTableEnsure {
    fn get_table_schema(&self, table_id: TableId) -> Result<TableSchema> {
        self.engine.get_table_schema(table_id).map(|s| (*s).clone())
    }

    fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
        self.engine
            .get_table_schema_by_name(name)
            .map(|s| (*s).clone())
    }

    fn get_directory(&self, table_id: TableId) -> Result<PartitionDirectorySnapshot> {
        Ok(PartitionDirectorySnapshot {
            table_id,
            epoch: 1,
            partitions: vec![self.route_key(table_id, &[])?],
        })
    }

    fn route_key(&self, table_id: TableId, _pk_bytes: &[u8]) -> Result<PartitionRange> {
        Ok(PartitionRange {
            id: PartitionId(1),
            table_id,
            start_key: Vec::new(),
            end_key: None,
            group_id: ReplicaGroupId([1u8; 16]),
            epoch: 1,
        })
    }
}

pub(crate) struct TestVaultHandle {
    _dir: Option<TempDir>,
    pub(crate) svc: Arc<IdVaultService>,
    pub(crate) platform_tables: PlatformTableClient,
}

pub(crate) async fn test_vault_on_engine(
    dir: Option<TempDir>,
    engine: Arc<TableEngine>,
    unseal: Arc<dyn UnsealProvider>,
    password_guard_cfg: Option<crate::idp::password_guard::PasswordGuardConfig>,
    tune_auth: impl FnOnce(&mut AuthConfig),
) -> Result<TestVaultHandle> {
    let ensure = Arc::new(LocalTableEnsure {
        engine: Arc::clone(&engine),
    });
    let ids = ensure_vault_tables(ensure.as_ref(), ensure.as_ref())?;
    let ids2 = ensure_vault_tables(ensure.as_ref(), ensure.as_ref())?;
    assert_eq!(ids, ids2);
    let table_port: Arc<dyn TablePort> = Arc::clone(&engine) as Arc<dyn TablePort>;
    let platform_tables = PlatformTableClient::new(
        Arc::clone(&table_port),
        ensure.clone() as Arc<dyn PlatformTableEnsurePort>,
    );
    let mut auth_cfg = AuthConfig::new("https://id.gamja.test")?;
    auth_cfg.authz.security_max_staleness_secs = 3600;
    tune_auth(&mut auth_cfg);
    let authority = Authority::new(platform_tables.clone(), auth_cfg).await?;
    let vstore = VaultStore::new(table_port, ids);
    let mail = Arc::new(InMemoryMailSender::default());
    let mut svc = IdVaultService::new(
        vstore,
        authority,
        unseal,
        IdVaultConfig {
            issuer: "https://id.gamja.test".to_owned(),
            region: "us-east-1".to_owned(),
            admin_token: Some("adm-tok".to_owned().into()),
            allow_loopback_webhooks: true,
            ..IdVaultConfig::default()
        },
        Some(mail),
    );
    if let Some(pw_cfg) = password_guard_cfg {
        let mut cloned = (*svc).clone();
        cloned.password_guard = Arc::new(crate::idp::password_guard::PasswordGuard::new(pw_cfg));
        svc = Arc::new(cloned);
    }
    Ok(TestVaultHandle {
        _dir: dir,
        svc,
        platform_tables,
    })
}

async fn call_aws_json(
    svc: &IdVaultService,
    service: &str,
    target: &str,
    access_key: &str,
    secret_key: &str,
    body: &serde_json::Value,
) -> (http::StatusCode, serde_json::Value) {
    let payload = bytes::Bytes::from(serde_json::to_vec(body).unwrap());
    let payload_hash = auth::sigv4::sha256_hex(&payload);
    let amz_date = model::time::format_amz_date_utc(model::time::now_secs());
    let auth_header = auth::sigv4::sign_v4(
        auth::sigv4::SigV4Credentials {
            access_key,
            secret_key,
            region: "us-east-1",
            service,
        },
        "POST",
        "/",
        "",
        &[
            ("content-type", "application/x-amz-json-1.1"),
            ("host", "127.0.0.1:8084"),
            (contracts::headers::amz::CONTENT_SHA256, &payload_hash),
            (contracts::headers::amz::DATE, &amz_date),
            (contracts::headers::amz::TARGET, target),
        ],
        &amz_date,
        &payload_hash,
    );
    let mut headers = http::HeaderMap::new();
    for (k, v) in [
        ("content-type", "application/x-amz-json-1.1"),
        ("host", "127.0.0.1:8084"),
        (
            contracts::headers::amz::CONTENT_SHA256,
            payload_hash.as_str(),
        ),
        (contracts::headers::amz::DATE, amz_date.as_str()),
        (contracts::headers::amz::TARGET, target),
        ("authorization", auth_header.as_str()),
    ] {
        headers.insert(
            http::header::HeaderName::from_bytes(k.as_bytes()).unwrap(),
            http::HeaderValue::from_str(v).unwrap(),
        );
    }
    let resp = svc
        .handle_raw(&http::Method::POST, "/", &headers, payload, None)
        .await;
    let status = resp.status();
    let body_bytes = http_body_util::BodyExt::collect(resp.into_body())
        .await
        .unwrap()
        .to_bytes();
    let json: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
    (status, json)
}

fn read_secret_tags(resp: &serde_json::Value) -> std::collections::BTreeMap<String, String> {
    resp["Tags"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| {
            (
                entry["Key"].as_str().unwrap().to_owned(),
                entry["Value"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

fn malformed_tag_cases(key: &str, val: &str) -> Vec<(&'static str, serde_json::Value)> {
    use serde_json::json;
    vec![
        ("non-array object", json!({ "k": "v" })),
        ("non-array string", json!("not-an-array")),
        ("non-array number", json!(42)),
        ("non-array bool", json!(true)),
        ("non-array null", json!(null)),
        ("non-object member", json!(["bad"])),
        (
            "non-object member after valid entry",
            json!([{ key: "ok", val: "1" }, 7]),
        ),
        ("missing key", json!([{ val: "1" }])),
        ("empty key", json!([{ key: "", val: "1" }])),
        ("non-string key", json!([{ key: 123, val: "1" }])),
        ("numeric value", json!([{ key: "k", val: 123 }])),
        ("boolean value", json!([{ key: "k", val: true }])),
        ("null value", json!([{ key: "k", val: null }])),
        (
            "malformed value after valid entry",
            json!([{ key: "ok", val: "1" }, { key: "bad", val: 2 }]),
        ),
        (
            "malformed key after valid entry",
            json!([{ key: "ok", val: "1" }, { key: false, val: "2" }]),
        ),
    ]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn kms_and_secrets_tag_validation_contract() -> Result<()> {
    use auth::{
        authz::{ActorAuthority, UpsertNamespaceInput, UpsertRoleInput},
        static_key::CreateStaticKeyRequest,
    };
    use serde_json::json;
    use std::collections::BTreeMap;

    let dir = tempfile::tempdir()?;
    let img = dir.path().join("vault.img");
    let group = volume::device::Group::create_image(&img, 64 * 1024 * 1024)?;
    let vol = Arc::new(volume::Store::new(
        group,
        volume::Limits::for_memory_budget(64 * 1024 * 1024)?,
    )?);
    let slab = Arc::new(replication::slab::SlabFabric::open_embedded_container(
        vol.block_container(),
        Some(Arc::clone(&vol)),
    )?);
    let engine = Arc::new(TableEngine::new(vol, slab));
    let h = test_vault_on_engine(
        Some(dir),
        engine,
        Arc::new(crate::crypto::StaticAutoUnseal::from_bytes([47; 32])),
        None,
        |_| {},
    )
    .await?;
    h.svc.bootstrap_auto_unseal()?;

    let ns = "tags-ns";
    h.svc.authority.authz_store().upsert_namespace(
        &ActorAuthority::root(),
        UpsertNamespaceInput {
            namespace: ns.into(),
            display_name: None,
            description: None,
            boundary_policy_json: None,
        },
    )?;
    h.svc.authority.authz_store().upsert_role(
        &ActorAuthority::root(),
        UpsertRoleInput {
            namespace: ns.into(),
            name: "TagRole".into(),
            description: None,
            trust_policy_json: json!({
                "Version": "2012-10-17",
                "Statement": [{
                    "Effect": "Allow",
                    "Principal": { "Federated": "https://id.gamja.test" },
                    "Action": "sts:AssumeRoleWithWebIdentity"
                }]
            })
            .to_string(),
            attached_policies: vec![],
            inline_policy_json: Some(
                json!({
                    "Version": "2012-10-17",
                    "Statement": [{
                        "Effect": "Allow",
                        "Action": "*",
                        "Resource": "*"
                    }]
                })
                .to_string(),
            ),
            permission_boundary: None,
            max_session_secs: 3600,
            allow_console_admin: false,
            enabled: true,
        },
    )?;
    h.svc.authority.sync_authz_epoch()?;

    let cred = h
        .svc
        .authority
        .create_static_key_as_root(CreateStaticKeyRequest {
            name: "tag-test".into(),
            namespace: Some(ns.into()),
            role_arn: Some(contracts::authz::Arn::iam_role(ns, "TagRole").to_gamja_arn()),
            policy_json: Some(
                json!({
                    "Version": "2012-10-17",
                    "Statement": [{
                        "Effect": "Allow",
                        "Action": "*",
                        "Resource": "*"
                    }]
                })
                .to_string(),
            ),
            ..Default::default()
        })
        .await?;
    let ak = cred.access_key.as_str();
    let sk = cred.secret_access_key.expose_secret();

    struct Vocab {
        service: &'static str,
        target_prefix: &'static str,
        key_field: &'static str,
        val_field: &'static str,
        create_op: &'static str,
        list_op: &'static str,
        list_field: &'static str,
        id_field: &'static str,
    }

    let vocabs = [
        Vocab {
            service: "kms",
            target_prefix: "TrentService",
            key_field: "TagKey",
            val_field: "TagValue",
            create_op: "CreateKey",
            list_op: "ListKeys",
            list_field: "Keys",
            id_field: "KeyId",
        },
        Vocab {
            service: "secretsmanager",
            target_prefix: "secretsmanager",
            key_field: "Key",
            val_field: "Value",
            create_op: "CreateSecret",
            list_op: "ListSecrets",
            list_field: "SecretList",
            id_field: "SecretId",
        },
    ];

    for v in &vocabs {
        let is_kms = v.service == "kms";
        let create_target = format!("{}.{}", v.target_prefix, v.create_op);
        let tag_target = format!("{}.TagResource", v.target_prefix);
        let list_target = format!("{}.{}", v.target_prefix, v.list_op);

        let list_count = |svc: &Arc<IdVaultService>| {
            let svc = Arc::clone(svc);
            let ak = ak.to_owned();
            let sk = sk.to_owned();
            let service = v.service;
            let list_target = list_target.clone();
            let list_field = v.list_field;
            async move {
                let (status, resp) =
                    call_aws_json(&svc, service, &list_target, &ak, &sk, &json!({})).await;
                assert_eq!(status, http::StatusCode::OK, "{list_target}: {resp}");
                resp[list_field].as_array().unwrap().len()
            }
        };

        let read_tags = |svc: &Arc<IdVaultService>, id: &str| {
            let svc = Arc::clone(svc);
            let ak = ak.to_owned();
            let sk = sk.to_owned();
            let id = id.to_owned();
            async move {
                if is_kms {
                    svc.kms.resolve_key(ns, &id).unwrap().tags
                } else {
                    let (status, desc) = call_aws_json(
                        &svc,
                        "secretsmanager",
                        "secretsmanager.DescribeSecret",
                        &ak,
                        &sk,
                        &json!({ "SecretId": id }),
                    )
                    .await;
                    assert_eq!(status, http::StatusCode::OK, "DescribeSecret: {desc}");
                    let tags = read_secret_tags(&desc);

                    let (list_status, list_resp) = call_aws_json(
                        &svc,
                        "secretsmanager",
                        "secretsmanager.ListSecrets",
                        &ak,
                        &sk,
                        &json!({}),
                    )
                    .await;
                    assert_eq!(
                        list_status,
                        http::StatusCode::OK,
                        "ListSecrets: {list_resp}"
                    );
                    let listed = list_resp["SecretList"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .find(|item| item["Name"].as_str() == Some(id.as_str()))
                        .expect("secret present in ListSecrets");
                    assert_eq!(read_secret_tags(listed), tags);
                    tags
                }
            }
        };

        // 1. Create with absent Tags succeeds with empty tag map.
        let mut absent_body = json!({});
        if !is_kms {
            absent_body["Name"] = json!("absent-tags");
        }
        let (status, resp) =
            call_aws_json(&h.svc, v.service, &create_target, ak, sk, &absent_body).await;
        assert_eq!(status, http::StatusCode::OK, "{create_target}: {resp}");
        let absent_id = if is_kms {
            resp["KeyMetadata"]["KeyId"].as_str().unwrap().to_owned()
        } else {
            resp["Name"].as_str().unwrap().to_owned()
        };
        assert!(read_tags(&h.svc, &absent_id).await.is_empty());

        // 2. Create with valid Tags array (including explicit "" and omitted value field).
        let mut valid_body = json!({
            "Tags": [
                { v.key_field: "env", v.val_field: "prod" },
                { v.key_field: "empty", v.val_field: "" },
                { v.key_field: "omitted" },
            ]
        });
        if !is_kms {
            valid_body["Name"] = json!("valid-tags");
        }
        let (status, resp) =
            call_aws_json(&h.svc, v.service, &create_target, ak, sk, &valid_body).await;
        assert_eq!(status, http::StatusCode::OK, "{create_target}: {resp}");
        let target_id = if is_kms {
            resp["KeyMetadata"]["KeyId"].as_str().unwrap().to_owned()
        } else {
            resp["Name"].as_str().unwrap().to_owned()
        };
        let expected_initial = BTreeMap::from([
            ("env".to_owned(), "prod".to_owned()),
            ("empty".to_owned(), String::new()),
            ("omitted".to_owned(), String::new()),
        ]);
        assert_eq!(read_tags(&h.svc, &target_id).await, expected_initial);

        let before_count = list_count(&h.svc).await;
        assert_eq!(before_count, 2);

        // 3. Reject every malformed Tags shape on create (no new resource created)
        //    and on TagResource (existing tags completely intact).
        for (case, bad_tags) in malformed_tag_cases(v.key_field, v.val_field) {
            let mut bad_create = json!({ "Tags": bad_tags.clone() });
            if !is_kms {
                bad_create["Name"] = json!(format!("bad-{}", case.replace(' ', "-")));
            }
            let (status, resp) =
                call_aws_json(&h.svc, v.service, &create_target, ak, sk, &bad_create).await;
            assert_eq!(
                status,
                http::StatusCode::BAD_REQUEST,
                "{create_target} [{case}]: {resp}"
            );
            assert_eq!(
                resp["__type"].as_str(),
                Some("InvalidParameterException"),
                "{create_target} [{case}]: {resp}"
            );
            assert_eq!(
                list_count(&h.svc).await,
                before_count,
                "{create_target} [{case}] leaked a resource"
            );

            let mut bad_update = json!({ "Tags": bad_tags });
            bad_update[v.id_field] = json!(target_id);
            let (status, resp) =
                call_aws_json(&h.svc, v.service, &tag_target, ak, sk, &bad_update).await;
            assert_eq!(
                status,
                http::StatusCode::BAD_REQUEST,
                "{tag_target} [{case}]: {resp}"
            );
            assert_eq!(
                resp["__type"].as_str(),
                Some("InvalidParameterException"),
                "{tag_target} [{case}]: {resp}"
            );
            assert_eq!(
                read_tags(&h.svc, &target_id).await,
                expected_initial,
                "{tag_target} [{case}] mutated existing tags"
            );
        }

        // 4. TagResource with absent Tags is a no-op.
        let mut absent_update = json!({});
        absent_update[v.id_field] = json!(target_id);
        let (status, resp) =
            call_aws_json(&h.svc, v.service, &tag_target, ak, sk, &absent_update).await;
        assert_eq!(status, http::StatusCode::OK, "{tag_target}: {resp}");
        assert_eq!(read_tags(&h.svc, &target_id).await, expected_initial);

        // 5. Valid TagResource updates and adds tags (including explicit "").
        let mut valid_update = json!({
            "Tags": [
                { v.key_field: "env", v.val_field: "staging" },
                { v.key_field: "team", v.val_field: "" },
            ]
        });
        valid_update[v.id_field] = json!(target_id);
        let (status, resp) =
            call_aws_json(&h.svc, v.service, &tag_target, ak, sk, &valid_update).await;
        assert_eq!(status, http::StatusCode::OK, "{tag_target}: {resp}");
        let expected_updated = BTreeMap::from([
            ("env".to_owned(), "staging".to_owned()),
            ("empty".to_owned(), String::new()),
            ("omitted".to_owned(), String::new()),
            ("team".to_owned(), String::new()),
        ]);
        assert_eq!(read_tags(&h.svc, &target_id).await, expected_updated);
    }

    Ok(())
}
