#[path = "../../table/src/test_support/k4.rs"]
pub(crate) mod k4;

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
use volume::{Limits, Store, device::Group};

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
    pub(crate) engine: Arc<TableEngine>,
    pub(crate) svc: Arc<IdVaultService>,
    pub(crate) platform_tables: PlatformTableClient,
}

pub(crate) async fn open_test_vault(unseal: Arc<dyn UnsealProvider>) -> Result<TestVaultHandle> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("vol.img");
    let group = Group::create_image(&img, 64 * 1024 * 1024)?;
    let vol = Arc::new(Store::new(group, Limits::default())?);
    let slab = Arc::new(replication::slab::SlabFabric::open_embedded_container(
        vol.block_container(),
        Some(Arc::clone(&vol)),
    )?);
    let engine = Arc::new(TableEngine::new(vol, slab));
    test_vault_on_engine(Some(dir), engine, unseal, None, |_| {}).await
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
        engine,
        svc,
        platform_tables,
    })
}

#[tokio::test]
async fn sts_assume_role_with_web_identity_pinned_jwks_zero_outbound() -> Result<()> {
    use auth::{
        authz::{ActorAuthority, UpsertNamespaceInput, UpsertRoleInput},
        test_support::{ed25519_keypair, sign_eddsa},
    };
    use contracts::ops::WorkloadOidcIssuerConfig;
    use serde_json::json;
    use std::collections::BTreeMap;

    let vault = open_test_vault(Arc::new(crate::crypto::StaticAutoUnseal::from_bytes(
        [0x5au8; 32],
    )))
    .await?;
    vault.svc.bootstrap_auto_unseal()?;
    let authority = &vault.svc.iam.authority;
    let issuer = "https://kubernetes.default.svc.cluster.local";
    let (signing_key, jwk) = ed25519_keypair(77, "kind-k1");
    let (other_key, _) = ed25519_keypair(78, "kind-unknown");
    authority
        .replace_workload_oidc_issuers(vec![WorkloadOidcIssuerConfig {
            name: "kind-pinned".into(),
            issuer_url: issuer.into(),
            audiences: vec!["sts.gamja.internal".into()],
            allowed_algorithms: vec!["EdDSA".into()],
            pinned_jwks: Some(json!({"keys": [jwk]}).to_string()),
            enabled: true,
            ..WorkloadOidcIssuerConfig::default()
        }])
        .await?;
    authority.authz_store().upsert_namespace(
        &ActorAuthority::root(),
        UpsertNamespaceInput {
            namespace: "root".into(),
            display_name: None,
            description: None,
            boundary_policy_json: None,
        },
    )?;
    authority.authz_store().upsert_role(
        &ActorAuthority::root(),
        UpsertRoleInput {
            namespace: "root".into(),
            name: "preview".into(),
            description: None,
            trust_policy_json: json!({"Version":"2012-10-17","Statement":[{
                "Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity",
                "Condition":{"StringEquals":{
                    "gamja:issuer": issuer,
                    "gamja:sub": "system:serviceaccount:gamja-system:gamja-stack"
                }}
            }]})
            .to_string(),
            attached_policies: vec![],
            inline_policy_json: None,
            permission_boundary: None,
            max_session_secs: 3600,
            allow_console_admin: false,
            enabled: true,
        },
    )?;
    authority.sync_authz_epoch()?;

    let now = model::time::now_secs();
    let claims = json!({
        "iss": issuer,
        "sub": "system:serviceaccount:gamja-system:gamja-stack",
        "aud": "sts.gamja.internal",
        "iat": now - 5,
        "exp": now + 600,
    });
    let jwt = sign_eddsa(&signing_key, "kind-k1", &claims);
    let params = BTreeMap::from([
        ("Action".into(), "AssumeRoleWithWebIdentity".into()),
        ("RoleArn".into(), "arn:gamja:iam::root:role/preview".into()),
        ("RoleSessionName".into(), "kind-op".into()),
        ("WebIdentityToken".into(), jwt),
    ]);
    let xml = vault.svc.sts.handle_query(&params, None).await?;
    assert!(xml.contains("<AssumeRoleWithWebIdentityResponse"));
    assert!(xml.contains("<AccessKeyId>ASIA"));
    assert!(xml.contains(&format!("<Provider>{issuer}</Provider>")));

    let mut bad_params = params;
    bad_params.insert(
        "WebIdentityToken".into(),
        sign_eddsa(&other_key, "kind-unknown", &claims),
    );
    assert!(matches!(
        vault.svc.sts.handle_query(&bad_params, None).await,
        Err(Error::Unauthorized)
    ));
    Ok(())
}
