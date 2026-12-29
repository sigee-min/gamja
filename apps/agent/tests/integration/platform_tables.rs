use super::{env_cfg, sign_leaf};
use contracts::{
    admission::Credits,
    controller::PeerRole,
    table::{
        AttributeType, AttributeValue, EnsurePlatformTableSpec, EnsurePlatformTablesRequest,
        GetItemReq, KeyAttribute, KeyScalar, KeySchema, PartitionDirectoryPort, PlatformService,
        ProvisionedThroughput, PutItemReq, ReturnValues, TableId, TableKey, TableName,
        TableOwnership, TablePort, TableSchema,
    },
};
use gamja_agent::{
    AgentNode,
    table_runtime::{TableRuntime, TableRuntimeConfig},
};
use model::{Error, Result, io::Class};
use pki::{CaAuthority, now_secs};
use pool::approval::Owner;
use std::{
    collections::BTreeMap,
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    thread,
    time::Duration,
};
use transport::{
    AgentEndpoint, AgentPool, AgentPoolConfig, MultiplexServices, ServerConfig, TableServices,
    bootstrap::write_pki_files_atomic, start_multiplex_tls,
};
use volume::Limits;

fn user_table_schema(id: u64, name: &str, ownership: TableOwnership) -> TableSchema {
    TableSchema {
        id: TableId(id),
        name: name.into(),
        ownership,
        key_schema: KeySchema {
            partition_key: KeyAttribute {
                name: "pk".into(),
                kind: AttributeType::String,
            },
            sort_key: None,
        },
        lsis: Vec::new(),
        gsis: Vec::new(),
        vector_indexes: Vec::new(),
        sparse_indexes: Vec::new(),
        payload_indexes: Vec::new(),
        multi_vector_indexes: Vec::new(),
        ttl: None,
        throughput: ProvisionedThroughput::default(),
        created_at_ms: 1_700_000_000_000,
        incarnation: 0,
        stream_specification: None,
        schema_version: 0,
    }
}

fn put_req(table_id: TableId, item: BTreeMap<String, AttributeValue>) -> PutItemReq {
    PutItemReq {
        table_id,
        item,
        condition: None,
        return_values: ReturnValues::None,
    }
}

fn get_req(table_id: TableId, pk: impl Into<String>) -> GetItemReq {
    GetItemReq {
        table_id,
        key: TableKey {
            pk: KeyScalar::String(pk.into()),
            sk: None,
        },
        consistent_read: true,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
    }
}

fn spec(service: PlatformService, name: &str, sort_key: Option<&str>) -> EnsurePlatformTableSpec {
    EnsurePlatformTableSpec {
        name: name.into(),
        service,
        key_schema: KeySchema {
            partition_key: KeyAttribute {
                name: "pk".into(),
                kind: AttributeType::String,
            },
            sort_key: sort_key.map(|sk| KeyAttribute {
                name: sk.into(),
                kind: AttributeType::String,
            }),
        },
        lsis: Vec::new(),
        gsis: Vec::new(),
        ttl: None,
    }
}

fn mtls_pool(
    addr: SocketAddr,
    ca: &CaAuthority,
    ca_pem: &[u8],
    serial: u64,
    role: PeerRole,
    node_id: &str,
) -> Result<AgentPool> {
    let (cert, key) = sign_leaf(ca, now_secs(), serial, role, node_id)?;
    let cfg = AgentPoolConfig::mtls(ca_pem, &cert, &key)?;
    AgentPool::direct(AgentEndpoint::direct(addr), cfg)
}

#[test]
fn direct_agent_ensure_idempotency_three_layer_isolation_and_16mib_slab_spill() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("agent-plat.img");
    drop(pool::Pool::create_image(&img, 64 << 20, Limits::default())?);

    let now = now_secs();
    let (_, ca) = CaAuthority::generate("agent-plat-ca", now)?;
    let ca_pem = ca.cert_pem().as_bytes().to_vec();
    let (ac, ak) = sign_leaf(&ca, now, 2, PeerRole::Agent, "agent-plat-1")?;
    let tls_dir = dir.path().join("pki");
    write_pki_files_atomic(&tls_dir, &ca_pem, &ac, &ak)?;

    let node = AgentNode::start(env_cfg(&[
        ("GAMJA_NODE_ID", "agent-plat-1"),
        ("GAMJA_DEVICES", img.to_str().unwrap()),
        ("GAMJA_AGENT_BIND", "127.0.0.1:0"),
        ("GAMJA_METRICS_BIND", "off"),
        ("GAMJA_TLS_DIR", tls_dir.to_str().unwrap()),
    ])?)?;
    let addr = node.rpc_addr();

    let id_vault_pool = mtls_pool(addr, &ca, &ca_pem, 10, PeerRole::IdVault, "id-vault-1")?;
    let gw_table_pool = mtls_pool(addr, &ca, &ca_pem, 11, PeerRole::GatewayTable, "gw-table-1")?;
    let gw_s3_pool = mtls_pool(addr, &ca, &ca_pem, 12, PeerRole::GatewayS3, "gw-s3-1")?;

    let idv_plat = id_vault_pool.pooled_platform_table();
    let idv_user = id_vault_pool.pooled_table();
    let gwt_plat = gw_table_pool.pooled_platform_table();
    let gwt_user = gw_table_pool.pooled_table();
    let s3_plat = gw_s3_pool.pooled_platform_table();

    {
        use contracts::{
            auto_rag::rpc::*,
            embedding::{EmbeddingProviderSpec, ProviderRequest},
            table::{EmbeddingBinding, QuantizationKind, TableDdlPort, TableSpec, VectorIndexSpec},
        };
        use table::auto_rag::{DeterministicV1, Embedder};
        let console = mtls_pool(addr, &ca, &ca_pem, 13, PeerRole::Console, "console-rag")?
            .autorag_client()?;
        let client = gw_table_pool.autorag_client()?;
        let provider = |request| AutoRagRpcReq::Provider {
            account: "root".into(),
            request,
        };
        let spec = EmbeddingProviderSpec::deterministic("test-embed", 4, 17);
        let create = provider(ProviderRequest::CreateEmbeddingProvider(spec.clone()));
        let AutoRagRpcResp::Providers(rows) = console.call(&create)? else {
            unreachable!()
        };
        assert!(client.call(&create).is_err());
        let provider_id = spec.provider_id.clone();
        let get = provider(ProviderRequest::GetEmbeddingProvider {
            provider_id: provider_id.clone(),
        });
        assert!(client.call(&get).is_err());
        let owner = TableOwnership::user("root");
        let mut table = TableSpec::from(user_table_schema(1, "vectors", owner));
        let quant = QuantizationKind::Float32;
        let mut index = VectorIndexSpec::build("dense", "emb", 3, None, None, quant, None)?;
        index.embedding = Some(EmbeddingBinding {
            provider_id: spec.provider_id.clone(),
            provider_etag: rows[0].row_etag.clone(),
            generation: 0,
            source: None,
        });
        use contracts::table::MultiVectorIndexSpec;
        let mut mv =
            MultiVectorIndexSpec::build("multi", "tokens", 4, None, index.metric, None, quant)?;
        mv.embedding = index.embedding.clone();
        table.multi_vector_indexes.push(mv);
        table.vector_indexes.push(index);
        let ddl = gw_table_pool.table_client()?;
        assert!(ddl.create_table(&table).is_err());
        table.vector_indexes[0].dimension = 4;
        let schema = ddl.create_table(&table)?;
        let expected = IndexVersion::resolve(&gwt_user.get_table_schema(schema.id)?, "dense")?;
        let q = EmbedQuery {
            expected,
            account: "root".into(),
            region: "us-east-1".into(),
            branch: None,
            input: QueryInput::Text("sample query".into()),
            deadline_ms: model::time::now_ms() + EMBED_QUERY_MS,
        };
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let call = |q| rt.block_on(client.embed_query(q));
        let start = std::time::Instant::now();
        let baseline = DeterministicV1::from_spec(spec)?.embed(&["sample query"])?;
        let local = start.elapsed();
        let start = std::time::Instant::now();
        let vector = QueryEmbedding::Vector(baseline[0].clone());
        assert_eq!(call(q.clone()), Ok((q.expected.clone(), vector)));
        eprintln!(
            "registry={local:?} rpc={:?} bytes={}",
            start.elapsed(),
            encode_autorag_rpc_req(&AutoRagRpcReq::EmbedQuery(Box::new(q.clone())))?.len()
        );
        let mut multi = q.clone();
        multi.expected = IndexVersion::resolve(&schema, "multi")?;
        assert!(call(multi).is_ok());
        assert!(rt.block_on(console.embed_query(q.clone())).is_err());
        use EmbedError::*;
        let mut check = q.clone();
        check.input = QueryInput::Revalidate;
        let current = (q.expected.clone(), QueryEmbedding::Current);
        assert_eq!(call(check.clone()), Ok(current));
        let mut bad = q.clone();
        bad.account = "foreign".into();
        assert_eq!(call(bad), Err(Denied));
        let mut bad = q.clone();
        bad.expected.incarnation += 1;
        assert_eq!(call(bad), Err(StaleBinding));
        let mut bad = q.clone();
        bad.branch = Some((contracts::branch::BranchId::parse("missing")?, 1, 1));
        assert_eq!(call(bad), Err(StaleBinding));
        let mut bad = q.clone();
        bad.input = QueryInput::Text("x".repeat(contracts::table::MAX_TEXT_QUERY_BYTES + 1));
        assert_eq!(call(bad), Err(InvalidInput));
        let mut bad = q.clone();
        bad.deadline_ms = 0;
        assert_eq!(call(bad), Err(ProviderTimeout));
        console.call(&provider(ProviderRequest::DeleteEmbeddingProvider {
            provider_id,
        }))?;
        console.call(&create)?;
        assert_eq!(call(q), Err(StaleBinding));
        assert_eq!(call(check), Err(StaleBinding));
    }

    // Direct EnsurePlatformTables: IdVault creates _gamja.{idp,vault,auth}.* idempotently.
    let idv_req = EnsurePlatformTablesRequest {
        tables: vec![
            spec(PlatformService::Idp, "_gamja.idp.users", None),
            spec(PlatformService::Vault, "_gamja.vault.keys", None),
            spec(PlatformService::Auth, "_gamja.auth.tokens", None),
        ],
    };
    let r1 = idv_plat.ensure_platform_tables(&idv_req)?;
    assert_eq!(r1.tables.len(), 3);
    assert!(r1.tables.iter().all(|t| t.created));
    let idp_tid = r1.tables[0].table_id;
    let vault_tid = r1.tables[1].table_id;
    let auth_tid = r1.tables[2].table_id;

    let r2 = idv_plat.ensure_platform_tables(&idv_req)?;
    assert!(r2.tables.iter().all(|t| !t.created));
    assert_eq!(r2.tables[0].table_id, idp_tid);

    // Schema mismatch returns Conflict.
    assert!(matches!(
        idv_plat.ensure_platform_tables(&EnsurePlatformTablesRequest {
            tables: vec![spec(PlatformService::Idp, "_gamja.idp.users", Some("sk"))],
        }),
        Err(Error::Conflict(_))
    ));

    // GatewayTable cannot ensure _gamja.idp.* (Unauthorized); GatewayS3 provisions _gamja.s3.objects.
    assert!(matches!(
        gwt_plat.ensure_platform_tables(&idv_req),
        Err(Error::Unauthorized)
    ));
    let s3_res = s3_plat.ensure_platform_tables(&EnsurePlatformTablesRequest {
        tables: vec![spec(PlatformService::S3, "_gamja.s3.objects", None)],
    })?;
    let s3_tid = s3_res.tables[0].table_id;

    // Create normal User table on runtime to verify cross-plane rejection.
    let user_tid = TableId(900);
    node.table_runtime()
        .unwrap()
        .create_table(&user_table_schema(
            900,
            "tenant_orders",
            TableOwnership::user("root"),
        ))?;

    // Layer 2: `/v1/table/op` (P1) unconditionally rejects `_gamja.*` with Error::Unauthorized.
    assert!(matches!(
        idv_user.get_table_schema_by_name(&TableName::parse("_gamja.idp.users")?),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        idv_user.get_table_schema(idp_tid),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        gwt_user.put_item(&put_req(
            idp_tid,
            BTreeMap::from([("pk".into(), AttributeValue::S("u1".into()))]),
        )),
        Err(Error::Unauthorized)
    ));

    // Layer 3: `/v1/platform-table/rpc` (P0) enforces PeerRole ACLs & PlatformManaged ownership.
    // GatewayTable denied on `_gamja.idp.*` (R & W) and `_gamja.auth.*` W, allowed on `_gamja.auth.*` R.
    let idp_item = BTreeMap::from([
        ("pk".into(), AttributeValue::S("u1".into())),
        ("role".into(), AttributeValue::S("admin".into())),
    ]);
    idv_plat.put_item(&put_req(idp_tid, idp_item))?;
    idv_plat.put_item(&put_req(
        vault_tid,
        BTreeMap::from([("pk".into(), AttributeValue::S("k1".into()))]),
    ))?;
    let auth_item = BTreeMap::from([("pk".into(), AttributeValue::S("tok1".into()))]);
    idv_plat.put_item(&put_req(auth_tid, auth_item.clone()))?;

    assert!(matches!(
        gwt_plat.get_item(&get_req(idp_tid, "u1")),
        Err(Error::Unauthorized)
    ));
    assert_eq!(
        gwt_plat.get_item(&get_req(auth_tid, "tok1"))?.item.as_ref(),
        Some(&auth_item)
    );
    assert!(matches!(
        gwt_plat.put_item(&put_req(
            auth_tid,
            BTreeMap::from([("pk".into(), AttributeValue::S("tok2".into()))]),
        )),
        Err(Error::Unauthorized)
    ));

    // IdVault allowed on `_gamja.{idp,vault,auth}.*`, denied on `_gamja.s3.*`, and User tables cannot ride on P0 platform RPC.
    assert!(matches!(
        idv_plat.put_item(&put_req(
            s3_tid,
            BTreeMap::from([("pk".into(), AttributeValue::S("obj1".into()))]),
        )),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        idv_plat.get_item(&get_req(s3_tid, "obj1")),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        idv_plat.get_table_schema(user_tid),
        Err(Error::Unauthorized)
    ));

    // User table rejects > 400 KiB items; PlatformManaged accepts > 400 KiB items via SlabFabric round-trip.
    assert!(matches!(
        gwt_user.put_item(&put_req(
            user_tid,
            BTreeMap::from([
                ("pk".into(), AttributeValue::S("u-big".into())),
                ("data".into(), AttributeValue::B(vec![0x11; 420 * 1024])),
            ]),
        )),
        Err(Error::InvalidArgument(_))
    ));

    let large_plat_item = BTreeMap::from([
        ("pk".into(), AttributeValue::S("idp-cert-chain".into())),
        ("bundle".into(), AttributeValue::B(vec![0x6b; 1024 * 1024])),
    ]);
    idv_plat.put_item(&put_req(idp_tid, large_plat_item.clone()))?;
    assert_eq!(
        idv_plat
            .get_item(&get_req(idp_tid, "idp-cert-chain"))?
            .item
            .as_ref(),
        Some(&large_plat_item)
    );

    node.shutdown()
}

#[test]
fn guardrail_b_noisy_neighbor_budget_and_credit_saturation_never_starves_platform_tables()
-> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("guardrail-b.img");
    drop(pool::Pool::create_image(&img, 64 << 20, Limits::default())?);

    let limits = Limits::default();
    let owner = Arc::new(Owner::open_for_serving(&[img], limits)?);
    let _workers = gamja_agent::lifecycle::ApprovalWorkers::start(&[(&owner, 1)])?;
    let runtime = TableRuntime::open(
        owner.raw_store(),
        owner.runtime().clone(),
        TableRuntimeConfig::default(),
    )?;

    let user_tid = TableId(700);
    runtime.create_table(&user_table_schema(
        700,
        "noisy_tenant",
        TableOwnership::user("root"),
    ))?;

    let plat_tid = TableId(701);
    runtime.create_table(&user_table_schema(
        701,
        "_gamja.idp.hot",
        TableOwnership::PlatformManaged {
            service: PlatformService::Idp,
        },
    ))?;

    let now = now_secs();
    let (_, ca) = CaAuthority::generate("guardrail-b-ca", now)?;
    let ca_pem = ca.cert_pem().as_bytes().to_vec();
    let (srv_cert, srv_key) = sign_leaf(&ca, now, 1, PeerRole::Agent, "agent-gb-1")?;

    let credits = Credits::new(4, 128 * 1024, 32 * 1024, [false, false, false])?;
    // Pin ALL foreground/other Credits and General volume budget to force tenant saturation.
    let _held_credits = [
        credits.acquire(Class::Other, 1, 32 * 1024)?,
        credits.acquire(Class::Other, 1, 32 * 1024)?,
        credits.acquire(Class::Other, 1, 32 * 1024)?,
        credits.acquire(Class::Other, 1, 32 * 1024)?,
    ];
    let mut _held_mem = Vec::new();
    while let Ok(lease) = owner
        .raw_store()
        .reserve_memory_class(64 * 1024, volume::budget::Class::General)
    {
        _held_mem.push(lease);
    }

    let mut scfg = ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
    scfg.request_timeout = Duration::from_millis(80);
    scfg.node_credits = Some(credits.clone());
    scfg.max_workers = 16;

    let engine = Arc::new(runtime.engine().clone());
    let svcs = MultiplexServices::default().with_table(
        TableServices::from_ports(runtime.clone(), runtime.clone(), engine.clone())
            .with_directory(runtime.clone())
            .with_platform_ensure(engine),
    );
    let srv = start_multiplex_tls(scfg, svcs, &srv_cert, &srv_key, &ca_pem)?;
    let addr = srv.address();

    let idv_pool = mtls_pool(addr, &ca, &ca_pem, 2, PeerRole::IdVault, "idv-gb-1")?;
    let gw_pool = mtls_pool(addr, &ca, &ca_pem, 3, PeerRole::GatewayTable, "gwt-gb-1")?;
    let plat_cli = idv_pool.pooled_platform_table();
    let user_cli = gw_pool.pooled_table();

    // Confirm noisy tenant `User` table traffic hits ResourceExhausted when Class::Other & General are full.
    let user_res = user_cli.put_item(&put_req(
        user_tid,
        BTreeMap::from([("pk".into(), AttributeValue::S("noisy-1".into()))]),
    ));
    assert!(
        matches!(user_res, Err(Error::ResourceExhausted(_))),
        "expected ResourceExhausted under credit+memory saturation, got {user_res:?}"
    );

    // Concurrent PlatformManaged reads & writes under Class::Control + QosTier::P0 succeed with 0 ResourceExhausted.
    thread::scope(|s| -> Result<()> {
        let mut handles = Vec::new();
        for w in 0..4usize {
            let p = plat_cli.clone();
            handles.push(s.spawn(move || -> Result<()> {
                for i in 0..15usize {
                    let pk = format!("w{w}-k{i}");
                    let item = BTreeMap::from([
                        ("pk".into(), AttributeValue::S(pk.clone())),
                        ("seq".into(), AttributeValue::N(i.to_string())),
                    ]);
                    p.put_item(&put_req(plat_tid, item.clone()))?;
                    assert_eq!(
                        p.get_item(&get_req(plat_tid, pk))?.item.as_ref(),
                        Some(&item)
                    );
                }
                Ok(())
            }));
        }
        for h in handles {
            h.join().unwrap()?;
        }
        Ok(())
    })?;

    srv.shutdown()
}
