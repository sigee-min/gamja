//! Real Agent mTLS client and four persistent shards. Inject a lost reply after
//! each controller transition, then reopen all shard stores before recovery.
use super::*;
use contracts::table::{PartitionDirectorySnapshot, RagBinding, RagGeneration};
use pki::{
    CaAuthority, LEAF_CERT_TTL_SECS, LeafCertSpec, PeerRole, generate_keypair_and_pop, now_secs,
};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use transport::{
    CREATE_BOUND_RAG_PATH, ControllerClient, ControllerHandler, ControllerHttpResponse,
    DROP_BOUND_RAG_PATH, MultiplexServices, SWAP_TABLE_GENERATION_PATH, ServerConfig,
    start_controller_tls,
};

#[derive(Default)]
struct Controller {
    row: Option<RagBinding>,
    schemas: BTreeMap<TableId, TableSchema>,
    cut: Option<&'static str>,
}
impl Controller {
    fn request(&mut self, path: &str, body: &[u8], ids: [TableId; 2]) -> Result<Vec<u8>> {
        let id = match path {
            CREATE_BOUND_RAG_PATH => {
                let req: transport::CreateBoundRagGeneration =
                    serde_json::from_slice(body).unwrap();
                let id = ids[req.generation as usize];
                let mut schema = req.schema.into_schema(id);
                if schema.incarnation == 0 {
                    schema.incarnation = 123;
                }
                let slot = RagGeneration {
                    generation: req.generation,
                    table_id: id,
                    provider_fingerprint: req.provider_fingerprint,
                    activated_at_ms: (req.generation == 0).then_some(100),
                };
                self.schemas.insert(id, schema.clone());
                if req.generation == 0 {
                    self.row = Some(RagBinding {
                        policy_id: req.policy_id,
                        table_name: schema.name,
                        active: slot,
                        pending: None,
                        retiring: None,
                    });
                } else {
                    self.row.as_mut().unwrap().pending = Some(slot);
                }
                id
            }
            "/v1/ctrl/tables/describe" => {
                let req: transport::DescribeTableRequest = serde_json::from_slice(body).unwrap();
                let row = self.row.as_ref().ok_or(Error::NotFound)?;
                req.table_id.unwrap_or(row.active.table_id)
            }
            SWAP_TABLE_GENERATION_PATH => {
                let req: transport::SwapTableGenerationRequest =
                    serde_json::from_slice(body).unwrap();
                let row = self.row.as_mut().unwrap();
                assert_eq!(req.expected_old_table_id, row.active.table_id);
                let mut slot = row.pending.take().unwrap();
                assert_eq!(slot.table_id, req.new_table_id);
                slot.activated_at_ms = Some(200);
                row.retiring = Some(std::mem::replace(&mut row.active, slot));
                if self.cut.is_none() {
                    return Ok(serde_json::to_vec(&transport::SwapTableGenerationReply {
                        schema: self.schemas[&req.new_table_id].clone(),
                        directory: PartitionDirectorySnapshot {
                            table_id: req.new_table_id,
                            epoch: 1,
                            partitions: vec![],
                        },
                        retired_table_id: req.expected_old_table_id,
                    })
                    .unwrap());
                }
                req.new_table_id
            }
            DROP_BOUND_RAG_PATH => {
                let req: transport::DropBoundRagGeneration = serde_json::from_slice(body).unwrap();
                assert_eq!(req.policy_id, "bucket.docs");
                if let Some(row) = &mut self.row {
                    if row.active.generation == req.generation {
                        self.row = None;
                    } else {
                        row.retiring = None;
                    }
                }
                self.schemas.remove(&ids[req.generation as usize]);
                ids[req.generation as usize]
            }
            _ => panic!("unexpected controller operation {path}"),
        };
        if self.cut == Some(path) {
            self.cut = None;
            return Err(Error::conflict("lost reply after commit"));
        }
        if path == DROP_BOUND_RAG_PATH {
            return Ok(b"null".to_vec());
        }
        let schema = self.schemas.get(&id).ok_or(Error::NotFound)?.clone();
        let directory = PartitionDirectorySnapshot {
            table_id: id,
            epoch: 1,
            partitions: vec![],
        };
        Ok(serde_json::to_vec(&transport::RagTableReply {
            schema,
            directory,
            binding: self.row.clone(),
        })
        .unwrap())
    }
}

#[test]
fn enrolled_reopens_at_every_generation_commit() -> Result<()> {
    run_lifecycle(true)
}

#[test]
fn enrolled_same_shard_generation_swap_and_retirement() -> Result<()> {
    run_lifecycle(false)
}

fn run_lifecycle(cross_shard: bool) -> Result<()> {
    let dir = tempfile::tempdir()?;
    let ids = {
        let mut fixture = K4BucketFixture::open(dir.path())?;
        let shard = |id: u64| {
            fixture
                .router
                .shard_for_key_healthy(&id.to_be_bytes())
                .unwrap()
                .shard_id
        };
        let other = (101..200)
            .find(|id| (shard(*id) != shard(100)) == cross_shard)
            .unwrap();
        let _ = fixture.workers.shutdown();
        [TableId(100), TableId(other)]
    };
    let state = Arc::new(RwLock::new(Controller::default()));
    let remote = state.clone();
    let handler: Arc<ControllerHandler> = Arc::new(move |req| {
        let res = remote.write().request(&req.path, &req.body, ids);
        let (status, data) = match res {
            Ok(bytes) => (200, bytes),
            Err(err) => transport::http_json::encode_domain_error(&err),
        };
        Box::pin(async move { ControllerHttpResponse::json(status, data) })
    });
    let now = now_secs();
    let (_, ca) = CaAuthority::generate("generation-routing", now)?;
    let leaf = |serial, role, node_id| -> Result<_> {
        let kp = generate_keypair_and_pop(|pk| pk.to_vec())?;
        let cert = ca.sign_leaf(&LeafCertSpec {
            serial,
            role,
            node_id,
            dns_names: &["localhost".into()],
            ip_addrs: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
            pubkey_sec1: &kp.pubkey_sec1,
            ttl_secs: LEAF_CERT_TTL_SECS,
            now_unix_secs: now,
        })?;
        Ok((cert.cert_pem, kp.key_pem))
    };
    let (cert, key) = leaf(1, PeerRole::Agent, "generation-agent")?;
    let (ctrl, secret) = leaf(2, PeerRole::Controller, "generation-controller")?;
    let server = start_controller_tls(
        ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        MultiplexServices::default().with_controller_api(handler),
        ctrl.as_bytes(),
        secret.as_bytes(),
        ca.cert_pem().as_bytes(),
    )?;
    let client = ControllerClient::connect_mtls(
        vec![format!("https://{}", server.address())],
        ca.cert_pem().as_bytes(),
        cert.as_bytes(),
        key.as_bytes(),
    )?;
    let reader = Arc::new(InMemBucketReader::new());
    reader.put("docs", "a.txt", "etag", b"cluster backfill".to_vec());
    let branches: Arc<dyn AutoRagBranchReader> = Arc::new(EmptyBranchReader);
    let request = |provider: &str| {
        let mut req = put_req("docs", true);
        req.provider_id = Some(provider.into());
        AutoRagRpcReq::PutBucketAutoIndex(req)
    };
    // The controller fixture only serves generation operations. Use a real
    // platform table on a separate store for the provider registry.
    let platform = SingleNodeFixture::create(&dir.path().join("providers.img"), 32 << 20)?;
    for phase in 0..=6 {
        let mut f = K4BucketFixture::open(dir.path())?;
        let tables = Arc::new(
            MicroStoreTableRouter::new(
                f.router.clone(),
                TableRuntimeConfig {
                    enrolled: true,
                    ..Default::default()
                },
                f.slab.clone(),
                None,
            )
            .with_table_id_authority(Arc::new(UnreachableTableIdAuthority))
            .with_schema_authority(Arc::new(client.clone())),
        );
        tables.attach_publication_client(client.clone())?;
        let mut rpc = AgentAutoRagRpc::new(tables.clone());
        rpc.providers = Arc::new(contracts::table::PlatformTableClient::from_unified(
            Arc::new(platform.tr.engine().clone()),
        ));
        let rt = rpc.authority_engine()?;
        let rag = rt.auto_rag();
        rag.attach_object_reader(reader.clone());
        rag.seed_offline()?;
        rag.attach_branch_reader(Arc::downgrade(&branches));
        rag.set_generation_drain_ms(0);
        rag.set_reconcile_interval_ms(0);
        let worker = rag.zero_egress_worker();
        let cut = |path| state.write().cut = Some(path);
        match phase {
            0 => {
                cut(CREATE_BOUND_RAG_PATH);
                assert!(rpc.handle(request("p0")).is_err());
            }
            1 => {
                rag.drain_bucket_jobs(4)?;
                let job = worker.get_bucket_job("docs")?.unwrap();
                assert_eq!(
                    (job.active_table_id, job.backfill_indexed, job.activated_at),
                    (ids[0], 1, 100)
                );
                assert_eq!(
                    query_doc_chunks(
                        tables.engine_for_table(ids[0])?.engine(),
                        ids[0],
                        "docs",
                        "a.txt"
                    )?,
                    1
                );
                cut(CREATE_BOUND_RAG_PATH);
                assert!(rpc.handle(request("p1")).is_err());
            }
            2 if !cross_shard => {
                rag.step_bucket_jobs(4)?;
                assert_eq!(
                    worker.get_bucket_job("docs")?.unwrap().active_table_id,
                    ids[1]
                );
            }
            2 => {
                cut(SWAP_TABLE_GENERATION_PATH);
                assert!(rag.step_bucket_jobs(4).is_err());
                assert_eq!(
                    worker
                        .get_bucket_job("docs")?
                        .unwrap()
                        .pending_generation
                        .unwrap()
                        .generation,
                    1
                );
            }
            3 if !cross_shard => {}
            3 => {
                // Also interrupt the local projection after unbinding the source.
                // The controller already routes the name to the hidden destination.
                let name = TableName::parse("rag.docs")?;
                assert!(
                    tables
                        .engine_for_table(ids[0])?
                        .engine()
                        .unbind_table_name_if(&name, ids[0])?
                );
                assert_eq!(tables.get_table_schema_by_name(&name)?.id, ids[1]);
                assert!(tables.list_tables()?.is_empty());
            }
            4 => {
                if cross_shard {
                    rag.step_bucket_jobs(4)?;
                }
                let job = worker.get_bucket_job("docs")?.unwrap();
                assert_eq!(
                    (job.active_table_id, job.backfill_indexed, job.activated_at),
                    (ids[1], 1, 200)
                );
                assert_eq!(
                    tables
                        .list_tables()?
                        .into_iter()
                        .map(|s| s.id)
                        .collect::<Vec<_>>(),
                    vec![ids[1]]
                );
                assert_eq!(
                    query_doc_chunks(
                        tables.engine_for_table(ids[1])?.engine(),
                        ids[1],
                        "docs",
                        "a.txt"
                    )?,
                    1
                );
                cut(DROP_BOUND_RAG_PATH);
                assert!(rag.step_bucket_jobs(4).is_err());
            }
            5 => {
                rag.drain_bucket_jobs(4)?;
                assert!(matches!(
                    tables.get_table_schema(ids[0]),
                    Err(Error::NotFound)
                ));
                cut(DROP_BOUND_RAG_PATH);
                assert!(rag.delete_bucket_auto_index("docs").is_err());
            }
            _ => {
                rag.drain_bucket_jobs(4)?;
                assert!(worker.list_bucket_jobs()?.is_empty());
                assert!(worker.list_policies()?.is_empty());
                assert!(state.read().row.is_none());
                assert!(state.read().schemas.is_empty());
                assert!(worker.get_bucket_creation_intent("docs")?.is_none());
                for shard in f.router.shards().iter() {
                    let store = shard.owner.raw_store();
                    for id in ids {
                        assert_eq!(count_store_prefix(&store, &keys::table_prefix(id)?)?, 0);
                    }
                    for prefix in [
                        b"\x82rag_idx/bucket.docs/".as_slice(),
                        b"\x82rag_doc/bucket.docs/",
                        b"\x82rag_dirty/bucket.docs/",
                    ] {
                        assert_eq!(count_store_prefix(&store, prefix)?, 0);
                    }
                }
                for engine in tables.all_shard_engines()? {
                    assert!(engine.engine().list_tables()?.is_empty());
                    for id in ids {
                        assert!(matches!(engine.get_table_schema(id), Err(Error::NotFound)));
                        assert!(engine.engine().get_table_generation(id)?.is_none());
                    }
                }
            }
        }
        assert!(state.read().cut.is_none(), "phase {phase}");
        let _ = f.workers.shutdown();
    }
    server.shutdown()?;
    Ok(())
}
