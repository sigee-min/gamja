#![allow(clippy::disallowed_types)]
use crate::{
    admission::TableAdmissionController,
    auth_sigv4::{SigV4Credentials, SigV4Verifier, sign_v4},
    coordinator_2pc::PartitionExecutor,
    error::{DynamoError, DynamoErrorCode, DynamoErrorMapper},
    gateway::{GatewayApp, GatewayLimits, serve_http},
    mapper::TableControlPlane,
    vector::VectorGatewayBackend,
};
use contracts::{
    replication::ReplicaGroupId,
    table::{
        AbortTransactReq, AttributeType, AttributeValue, BatchGetReq, BatchGetResp, BatchWriteReq,
        BatchWriteResp, CommitTransactReq, CompactVectorsReq, CompactVectorsResp, DeleteItemReq,
        DeleteItemResp, GetItemReq, GetItemResp, Item, KeyAttribute, KeyScalar, KeySchema,
        PartitionDirectorySnapshot, PartitionId, PartitionRange, PrepareTransactReq,
        PrepareTransactResp, ProvisionedThroughput, PutItemReq, PutItemResp, QueryReq, QueryResp,
        ScanReq, ScanResp, TableId, TableIdCatalog, TableKey, TableMetricsSnapshot, TablePort,
        TableScanPort, TableSchema, TransactWriteReq, TransactWriteResp, UpdateItemReq,
        UpdateItemResp, VectorQueryReq, VectorQueryResp, VectorSearchPort,
    },
};
use model::{Error, Result as ModelResult};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    sync::{Arc, Condvar, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::watch,
};
use transport::{
    CreateTableReply, CreateTableRequest, DeleteTableReply, DescribeTableReply, ListTablesReply,
    ListTablesRequest,
};

pub const TEST_AK: &str = "AKIAIOSFODNN7EXAMPLE";
pub const TEST_SK: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";

pub trait TestTablePort: Send + Sync {
    fn put_item(&self, _: &PutItemReq) -> ModelResult<PutItemResp> {
        Err(Error::InvalidArgument("unused".into()))
    }
    fn get_item(&self, _: &GetItemReq) -> ModelResult<GetItemResp> {
        Err(Error::InvalidArgument("unused".into()))
    }
    fn update_item(&self, _: &UpdateItemReq) -> ModelResult<UpdateItemResp> {
        Err(Error::InvalidArgument("unused".into()))
    }
    fn delete_item(&self, _: &DeleteItemReq) -> ModelResult<DeleteItemResp> {
        Err(Error::InvalidArgument("unused".into()))
    }
    fn query(&self, _: &QueryReq) -> ModelResult<QueryResp> {
        Err(Error::InvalidArgument("unused".into()))
    }
    fn scan(&self, _: &ScanReq) -> ModelResult<ScanResp> {
        Err(Error::InvalidArgument("unused".into()))
    }
    fn batch_get(&self, _: &BatchGetReq) -> ModelResult<BatchGetResp> {
        Err(Error::InvalidArgument("unused".into()))
    }
    fn batch_write(&self, _: &BatchWriteReq) -> ModelResult<BatchWriteResp> {
        Err(Error::InvalidArgument("unused".into()))
    }
    fn transact_write(&self, _: &TransactWriteReq) -> ModelResult<TransactWriteResp> {
        Err(Error::InvalidArgument("unused".into()))
    }
    fn prepare_transact_item(&self, _: &PrepareTransactReq) -> ModelResult<PrepareTransactResp> {
        Err(Error::InvalidArgument("unused".into()))
    }
    fn commit_transact(&self, _: &CommitTransactReq) -> ModelResult<()> {
        Err(Error::InvalidArgument("unused".into()))
    }
    fn abort_transact(&self, _: &AbortTransactReq) -> ModelResult<()> {
        Err(Error::InvalidArgument("unused".into()))
    }
    fn table_metrics(&self, table_id: TableId) -> ModelResult<TableMetricsSnapshot> {
        Ok(TableMetricsSnapshot {
            table_id,
            ..Default::default()
        })
    }
    fn with_schema_fences(&self, _fences: &[(TableId, u64)]) -> Option<Arc<dyn TablePort>> {
        None
    }
    fn with_scan_schema_fences(
        &self,
        _fences: &[(TableId, u64)],
    ) -> Option<Arc<dyn TableScanPort>> {
        None
    }
}

macro_rules! impl_table_port {
    ($ty:ty) => {
        impl contracts::table::TablePort for $ty {
            fn put_item(
                &self,
                r: &contracts::table::PutItemReq,
            ) -> model::Result<contracts::table::PutItemResp> {
                crate::test_support::TestTablePort::put_item(self, r)
            }
            fn get_item(
                &self,
                r: &contracts::table::GetItemReq,
            ) -> model::Result<contracts::table::GetItemResp> {
                crate::test_support::TestTablePort::get_item(self, r)
            }
            fn update_item(
                &self,
                r: &contracts::table::UpdateItemReq,
            ) -> model::Result<contracts::table::UpdateItemResp> {
                crate::test_support::TestTablePort::update_item(self, r)
            }
            fn delete_item(
                &self,
                r: &contracts::table::DeleteItemReq,
            ) -> model::Result<contracts::table::DeleteItemResp> {
                crate::test_support::TestTablePort::delete_item(self, r)
            }
            fn query(
                &self,
                r: &contracts::table::QueryReq,
            ) -> model::Result<contracts::table::QueryResp> {
                crate::test_support::TestTablePort::query(self, r)
            }
            fn batch_get(
                &self,
                r: &contracts::table::BatchGetReq,
            ) -> model::Result<contracts::table::BatchGetResp> {
                crate::test_support::TestTablePort::batch_get(self, r)
            }
            fn batch_write(
                &self,
                r: &contracts::table::BatchWriteReq,
            ) -> model::Result<contracts::table::BatchWriteResp> {
                crate::test_support::TestTablePort::batch_write(self, r)
            }
            fn transact_write(
                &self,
                r: &contracts::table::TransactWriteReq,
            ) -> model::Result<contracts::table::TransactWriteResp> {
                crate::test_support::TestTablePort::transact_write(self, r)
            }
            fn prepare_transact_item(
                &self,
                r: &contracts::table::PrepareTransactReq,
            ) -> model::Result<contracts::table::PrepareTransactResp> {
                crate::test_support::TestTablePort::prepare_transact_item(self, r)
            }
            fn commit_transact(
                &self,
                r: &contracts::table::CommitTransactReq,
            ) -> model::Result<()> {
                crate::test_support::TestTablePort::commit_transact(self, r)
            }
            fn abort_transact(&self, r: &contracts::table::AbortTransactReq) -> model::Result<()> {
                crate::test_support::TestTablePort::abort_transact(self, r)
            }
            fn table_metrics(
                &self,
                id: contracts::table::TableId,
            ) -> model::Result<contracts::table::TableMetricsSnapshot> {
                crate::test_support::TestTablePort::table_metrics(self, id)
            }
            fn with_schema_fences(
                &self,
                fences: &[(contracts::table::TableId, u64)],
            ) -> Option<std::sync::Arc<dyn contracts::table::TablePort>> {
                crate::test_support::TestTablePort::with_schema_fences(self, fences)
            }
        }
        impl contracts::table::TableScanPort for $ty {
            fn scan(
                &self,
                r: &contracts::table::ScanReq,
            ) -> model::Result<contracts::table::ScanResp> {
                crate::test_support::TestTablePort::scan(self, r)
            }
            fn with_schema_fences(
                &self,
                fences: &[(contracts::table::TableId, u64)],
            ) -> Option<std::sync::Arc<dyn contracts::table::TableScanPort>> {
                crate::test_support::TestTablePort::with_scan_schema_fences(self, fences)
            }
        }
    };
}
pub(crate) use impl_table_port;

pub struct StubPort;
impl TestTablePort for StubPort {}
impl_table_port!(StubPort);
impl VectorSearchPort for StubPort {
    fn vector_query(&self, _: &VectorQueryReq) -> ModelResult<VectorQueryResp> {
        Err(Error::InvalidArgument("unused".into()))
    }
    fn compact_vectors(&self, _: &CompactVectorsReq) -> ModelResult<CompactVectorsResp> {
        Err(Error::InvalidArgument("unused".into()))
    }
}

pub fn make_schema(id: u64, name: &str, with_sk: bool, rcu: u64, wcu: u64) -> TableSchema {
    TableSchema {
        id: TableId(id),
        name: name.into(),
        ownership: contracts::table::TableOwnership::default(),
        key_schema: KeySchema {
            partition_key: KeyAttribute {
                name: "pk".into(),
                kind: AttributeType::String,
            },
            sort_key: with_sk.then(|| KeyAttribute {
                name: "sk".into(),
                kind: AttributeType::Number,
            }),
        },
        lsis: vec![],
        gsis: vec![],
        vector_indexes: vec![],
        sparse_indexes: vec![],
        payload_indexes: vec![],
        multi_vector_indexes: vec![],
        ttl: None,
        throughput: ProvisionedThroughput {
            read_capacity_units: rcu,
            write_capacity_units: wcu,
        },
        created_at_ms: 1_700_000_000_000,
        incarnation: 0,
        stream_specification: None,
        schema_version: 0,
    }
}

pub fn encode_pk(pk: &str) -> Vec<u8> {
    KeyScalar::String(pk.into()).encode_order_key().unwrap()
}

pub fn make_range(
    id: u64,
    table_id: TableId,
    start_key: Vec<u8>,
    end_key: Option<Vec<u8>>,
    epoch: u64,
) -> PartitionRange {
    PartitionRange {
        id: PartitionId(id),
        table_id,
        start_key,
        end_key,
        group_id: ReplicaGroupId([id as u8; 16]),
        epoch,
    }
}

pub fn split_dir(table_id: TableId, epoch: u64, splits: &[&str]) -> PartitionDirectorySnapshot {
    let enc: Vec<Vec<u8>> = splits.iter().map(|s| encode_pk(s)).collect();
    let partitions = (0..=enc.len())
        .map(|i| {
            make_range(
                (i + 1) as u64,
                table_id,
                if i == 0 { vec![] } else { enc[i - 1].clone() },
                enc.get(i).cloned(),
                epoch,
            )
        })
        .collect();
    PartitionDirectorySnapshot {
        table_id,
        epoch,
        partitions,
    }
}

pub fn pk_item(pk: &str, sk: Option<&str>) -> Item {
    let mut item = Item::from([("pk".into(), AttributeValue::S(pk.into()))]);
    if let Some(sk) = sk {
        item.insert("sk".into(), AttributeValue::N(sk.into()));
    }
    item
}

pub fn item_key(item: &Item) -> ModelResult<TableKey> {
    let pk = item
        .get("pk")
        .ok_or(Error::InvalidArgument("missing pk".into()))?
        .as_key_scalar(AttributeType::String)?;
    let sk = item
        .get("sk")
        .map(|v| v.as_key_scalar(AttributeType::Number))
        .transpose()?;
    Ok(TableKey { pk, sk })
}

pub fn test_adm() -> TableAdmissionController {
    TableAdmissionController::new(1024 * 1024, 0, 0, 1).unwrap()
}

pub struct ConcurrencyProbe {
    state: Mutex<(usize, usize)>,
    cv: Condvar,
    expected: usize,
}
impl ConcurrencyProbe {
    pub fn new(expected: usize) -> Self {
        Self {
            state: Mutex::new((0, 0)),
            cv: Condvar::new(),
            expected,
        }
    }
    pub fn enter_and_wait(&self) {
        let mut g = self.state.lock().unwrap();
        g.0 += 1;
        g.1 = g.1.max(g.0);
        self.cv.notify_all();
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while g.1 < self.expected {
            let rem = deadline.saturating_duration_since(std::time::Instant::now());
            if rem.is_zero() {
                break;
            }
            g = self.cv.wait_timeout(g, rem).unwrap().0;
        }
        g.0 -= 1;
    }
    pub fn peak(&self) -> usize {
        self.state.lock().unwrap().1
    }
}

pub struct MapCluster<P> {
    decisions: contracts::table::decision::TestDecisions,
    pub schemas: Mutex<BTreeMap<String, TableSchema>>,
    pub dirs: Mutex<BTreeMap<TableId, Arc<PartitionDirectorySnapshot>>>,
    pub refreshed_dir: Mutex<Option<Arc<PartitionDirectorySnapshot>>>,
    pub ports: Mutex<BTreeMap<PartitionId, Arc<P>>>,
    pub default_port: Option<Arc<P>>,
}
impl<P> MapCluster<P> {
    pub fn empty() -> Arc<Self> {
        Self::with_ports(None, None, BTreeMap::new())
    }
    pub fn with_ports(
        schema: Option<TableSchema>,
        dir: Option<PartitionDirectorySnapshot>,
        ports: BTreeMap<PartitionId, Arc<P>>,
    ) -> Arc<Self> {
        let default_port = ports.get(&PartitionId(1)).cloned();
        let (mut schemas, mut dirs) = (BTreeMap::new(), BTreeMap::new());
        if let Some(s) = schema {
            if let Some(d) = dir {
                dirs.insert(s.id, Arc::new(d));
            }
            schemas.insert(s.name.clone(), s);
        }
        Arc::new(Self {
            schemas: Mutex::new(schemas),
            decisions: Default::default(),
            dirs: Mutex::new(dirs),
            refreshed_dir: Mutex::new(None),
            ports: Mutex::new(ports),
            default_port,
        })
    }
    pub fn port(&self, pid: PartitionId) -> Arc<P> {
        self.ports.lock().unwrap()[&pid].clone()
    }
}

impl<P: Send + Sync + 'static> TableControlPlane for MapCluster<P> {
    fn region(&self) -> &str {
        "us-east-1"
    }
    fn update_table_schema(
        &self,
        name: &str,
        update: &contracts::table::TableSchemaUpdate,
    ) -> Result<DescribeTableReply, DynamoError> {
        {
            let mut schemas = self.schemas.lock().unwrap();
            let schema = schemas
                .get_mut(name)
                .ok_or_else(|| DynamoError::not_found("missing"))?;
            schema
                .apply_schema_update(schema.schema_version, update)
                .map_err(DynamoErrorMapper::from_model_error)?;
        }
        self.describe_table(name)
    }

    fn create_table(&self, req: &CreateTableRequest) -> Result<CreateTableReply, DynamoError> {
        let mut s = self.schemas.lock().unwrap();
        if s.contains_key(&req.spec.name) {
            return Err(DynamoError::new(
                DynamoErrorCode::ResourceInUseException,
                "table exists",
            ));
        }
        // Ids come from the single catalog allocator (#889), as in the controller.
        let mut dirs = self.dirs.lock().unwrap();
        let max_assigned = s.values().map(|t| t.id).chain(dirs.keys().copied()).max();
        let table_id = TableIdCatalog::next_id(0, max_assigned.map_or(0, TableId::get))
            .map_err(DynamoErrorMapper::from_model_error)?;
        let schema = req.spec.clone().into_schema(table_id);
        s.insert(schema.name.clone(), schema.clone());
        let dir = split_dir(table_id, 1, &[]);
        dirs.insert(table_id, Arc::new(dir.clone()));
        Ok(CreateTableReply {
            schema,
            directory: dir,
        })
    }
    fn describe_table(&self, name: &str) -> Result<DescribeTableReply, DynamoError> {
        let schema = self
            .schemas
            .lock()
            .unwrap()
            .get(name)
            .cloned()
            .ok_or_else(|| DynamoError::not_found("missing"))?;
        let directory = self
            .dirs
            .lock()
            .unwrap()
            .get(&schema.id)
            .cloned()
            .ok_or_else(|| DynamoError::not_found("missing"))?
            .as_ref()
            .clone();
        Ok(DescribeTableReply { schema, directory })
    }
    fn list_tables(&self, _: &ListTablesRequest) -> Result<ListTablesReply, DynamoError> {
        Ok(ListTablesReply {
            tables: self.schemas.lock().unwrap().values().cloned().collect(),
            last_evaluated_table_name: None,
        })
    }
    fn delete_table(&self, name: &str) -> Result<DeleteTableReply, DynamoError> {
        let s = self
            .schemas
            .lock()
            .unwrap()
            .remove(name)
            .ok_or_else(|| DynamoError::not_found("missing"))?;
        self.dirs.lock().unwrap().remove(&s.id);
        Ok(DeleteTableReply {
            deleted: true,
            table_id: s.id,
            table_name: s.name,
        })
    }
}

impl<P: TablePort + TableScanPort + Send + Sync + 'static> PartitionExecutor for MapCluster<P> {
    fn decisions(&self) -> model::Result<&dyn contracts::table::decision::DecisionPort> {
        Ok(&self.decisions)
    }
    fn resolve_schema(&self, name: &str) -> Result<Arc<TableSchema>, DynamoError> {
        self.schemas
            .lock()
            .unwrap()
            .get(name)
            .cloned()
            .map(Arc::new)
            .ok_or_else(|| DynamoError::not_found("missing"))
    }
    fn resolve_schema_by_id(&self, id: TableId) -> Result<Arc<TableSchema>, DynamoError> {
        self.schemas
            .lock()
            .unwrap()
            .values()
            .find(|s| s.id == id)
            .cloned()
            .map(Arc::new)
            .ok_or_else(|| DynamoError::not_found("missing"))
    }
    fn directory(&self, id: TableId) -> Result<Arc<PartitionDirectorySnapshot>, DynamoError> {
        self.dirs
            .lock()
            .unwrap()
            .get(&id)
            .cloned()
            .ok_or_else(|| DynamoError::not_found("missing"))
    }
    fn refresh_directory(
        &self,
        id: TableId,
    ) -> Result<Arc<PartitionDirectorySnapshot>, DynamoError> {
        if let Some(d) = self.refreshed_dir.lock().unwrap().take() {
            self.dirs.lock().unwrap().insert(id, d.clone());
            return Ok(d);
        }
        self.directory(id)
    }
    fn route_key(&self, id: TableId, pk: &[u8]) -> Result<PartitionRange, DynamoError> {
        self.directory(id)?
            .locate(pk)
            .cloned()
            .map_err(|_| DynamoError::not_found("route"))
    }
    fn port_for_partition(
        &self,
        _: TableId,
        pid: PartitionId,
    ) -> Result<Arc<dyn TablePort>, DynamoError> {
        self.ports
            .lock()
            .unwrap()
            .get(&pid)
            .cloned()
            .map(|p| p as Arc<dyn TablePort>)
            .ok_or_else(|| DynamoError::not_found("port"))
    }
    fn primary_port(&self) -> Result<Arc<dyn TablePort>, DynamoError> {
        self.default_port
            .clone()
            .map(|p| p as Arc<dyn TablePort>)
            .ok_or_else(|| DynamoError::not_found("port"))
    }
    fn scan_port_for_partition(
        &self,
        _: TableId,
        pid: PartitionId,
    ) -> Result<Arc<dyn TableScanPort>, DynamoError> {
        self.ports
            .lock()
            .unwrap()
            .get(&pid)
            .cloned()
            .map(|p| p as Arc<dyn TableScanPort>)
            .ok_or_else(|| DynamoError::not_found("port"))
    }
    fn primary_scan_port(&self) -> Result<Arc<dyn TableScanPort>, DynamoError> {
        self.default_port
            .clone()
            .map(|p| p as Arc<dyn TableScanPort>)
            .ok_or_else(|| DynamoError::not_found("port"))
    }
}

impl<P: VectorSearchPort + Send + Sync + 'static> VectorGatewayBackend for MapCluster<P> {
    fn vector_port_for_partition(
        &self,
        _: TableId,
        pid: PartitionId,
    ) -> Result<Arc<dyn VectorSearchPort>, DynamoError> {
        self.ports
            .lock()
            .unwrap()
            .get(&pid)
            .cloned()
            .map(|p| p as Arc<dyn VectorSearchPort>)
            .ok_or_else(|| DynamoError::not_found("port"))
    }
    fn primary_vector_port(&self) -> Result<Arc<dyn VectorSearchPort>, DynamoError> {
        self.default_port
            .clone()
            .map(|p| p as Arc<dyn VectorSearchPort>)
            .ok_or_else(|| DynamoError::not_found("port"))
    }
    fn compact_vectors_cluster(
        &self,
        req: &CompactVectorsReq,
    ) -> Result<CompactVectorsResp, DynamoError> {
        self.primary_vector_port()?
            .compact_vectors(req)
            .map_err(DynamoErrorMapper::from_model_error)
    }
}

const ALLOW_ALL_TABLE_POLICY: &str = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["dynamodb:*","gamjavector:*"],"Resource":"*"}]}"#;

static GATEWAY_TEST_CREDS: std::sync::LazyLock<Mutex<BTreeMap<SocketAddr, (String, String)>>> =
    std::sync::LazyLock::new(|| Mutex::new(BTreeMap::new()));

pub fn make_verifier(_auth_enabled: bool, _policy_json: Option<&str>) -> Arc<SigV4Verifier> {
    Arc::new(SigV4Verifier::new("us-east-1", 300, None).unwrap())
}

pub fn register_test_creds(addr: SocketAddr, ak: String, sk: String) {
    GATEWAY_TEST_CREDS.lock().unwrap().insert(addr, (ak, sk));
}

pub async fn make_auth_verifier(policy_json: Option<&str>) -> (Arc<SigV4Verifier>, String, String) {
    let tables = contracts::table::PlatformTableClient::from_unified(Arc::new(
        contracts::test_support::MemTable::new(),
    ));
    let mut cfg = auth::Config::new("http://127.0.0.1:8080").unwrap();
    cfg.network.allow_insecure_loopback = true;
    cfg.providers.bootstrap_admin_password =
        Some(zeroize::Zeroizing::new("GwTable-Test-Admin-1234!".into()));
    let authority = auth::Authority::new(tables, cfg).await.unwrap();
    let sess = authority
        .local_login(
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            "admin",
            zeroize::Zeroizing::new("GwTable-Test-Admin-1234!".into()),
        )
        .await
        .unwrap();
    let created = authority
        .create_static_key(
            &sess.cookie,
            &sess.csrf_token,
            auth::static_key::CreateStaticKeyRequest {
                name: "gw-table-test-key".into(),
                description: "gw-table unit test".into(),
                namespace: None,
                role_arn: None,
                policy_json: Some(policy_json.unwrap_or(ALLOW_ALL_TABLE_POLICY).to_owned()),
                expires_at: None,
            },
        )
        .await
        .unwrap();
    let ak = created.access_key;
    let sk = created.secret_access_key.expose_secret().to_owned();
    let ver = Arc::new(SigV4Verifier::new("us-east-1", 300, Some(authority)).unwrap());
    (ver, ak, sk)
}

pub async fn start_gateway<
    B: TableControlPlane + PartitionExecutor + VectorGatewayBackend + 'static,
>(
    backend: Arc<B>,
    _auth_enabled: bool,
    policy_json: Option<&str>,
) -> (SocketAddr, watch::Sender<bool>, tokio::task::JoinHandle<()>) {
    let (verifier, ak, sk) = make_auth_verifier(policy_json).await;
    let creds = Some((ak, sk));
    let adm = Arc::new(TableAdmissionController::new(4 << 20, 0, 0, 5).unwrap());
    let plane = gateway_kit::PlaneIsolation::new(
        gateway_kit::PlaneIsolationLimits::default_for_max_active(16),
    )
    .unwrap();
    let app = GatewayApp::new(
        backend.clone(),
        backend.clone(),
        backend,
        adm,
        plane,
        verifier,
        GatewayLimits::new(4 << 20, Duration::from_secs(10)),
    );
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    if let Some(pair) = creds {
        GATEWAY_TEST_CREDS.lock().unwrap().insert(addr, pair);
    }
    let (tx, rx) = watch::channel(false);
    let srv = tokio::spawn(async move {
        serve_http(l, None, app, 16, Duration::from_secs(5), rx)
            .await
            .unwrap();
    });
    (addr, tx, srv)
}

pub fn format_amz_date(secs: u64) -> String {
    let (sec, rem) = (secs % 60, secs / 60);
    let (min, rem) = (rem % 60, rem / 60);
    let (hr, z) = (rem % 24, (rem / 24) as i64 + 719_468);
    let (era, doe) = (z.div_euclid(146_097), z.rem_euclid(146_097) as u64);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let (d, m) = (
        doy - (153 * mp + 2) / 5 + 1,
        if mp < 10 { mp + 3 } else { mp - 9 },
    );
    format!(
        "{:04}{m:02}{d:02}T{hr:02}{min:02}{sec:02}Z",
        yoe as i64 + era * 400 + i64::from(m <= 2)
    )
}

pub async fn http_post_json(
    addr: SocketAddr,
    path: &str,
    target: Option<&str>,
    svc: Option<&str>,
    json_body: &Value,
) -> (u16, Value) {
    let (body, host) = (serde_json::to_vec(json_body).unwrap(), addr.to_string());
    let mut req = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        body.len()
    );
    if let Some(service) = svc {
        let (ak, sk) = GATEWAY_TEST_CREDS
            .lock()
            .unwrap()
            .get(&addr)
            .cloned()
            .unwrap_or_else(|| (TEST_AK.to_owned(), TEST_SK.to_owned()));
        let dt = format_amz_date(model::time::now_secs());
        let az = sign_v4(
            SigV4Credentials {
                access_key: &ak,
                secret_key: &sk,
                region: "us-east-1",
                service,
            },
            "POST",
            path,
            &host,
            &dt,
            target,
            &body,
        );
        req.push_str(&format!(
            "X-Amz-Date: {dt}\r\nX-Amz-Content-Sha256: {}\r\nAuthorization: {az}\r\n",
            crate::auth_sigv4::sha256_hex(&body)
        ));
    }
    if let Some(t) = target {
        req.push_str(&format!("X-Amz-Target: {t}\r\n"));
    }
    req.push_str("\r\n");
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(req.as_bytes()).await.unwrap();
    s.write_all(&body).await.unwrap();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).await.unwrap();
    let txt = String::from_utf8_lossy(&raw);
    let (head, bp) = txt.split_once("\r\n\r\n").unwrap();
    let st = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (st, serde_json::from_str(bp).unwrap_or(Value::Null))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stack_create_and_stream_reauthorize_at_each_attempt() -> ModelResult<()> {
    use contracts::stack_rpc::mutation::Action;
    gateway_kit::http::test_support::stack::exercise_json_gateway(pki::PeerRole::GatewayTable, [
    (Action::Create,"DynamoDB_20120810.CreateTable",br#"{"TableName":"orders","KeySchema":[{"AttributeName":"pk","KeyType":"HASH"}],"AttributeDefinitions":[{"AttributeName":"pk","AttributeType":"S"}],"BillingMode":"PAY_PER_REQUEST"}"#),
    (Action::Update("orders-1".into()),"DynamoDB_20120810.UpdateTable",br#"{"TableName":"orders","StreamSpecification":{"StreamEnabled":true,"StreamViewType":"NEW_IMAGE"}}"#),
    ],|authority,pool| {
    let backend=MapCluster::<StubPort>::empty();
    let verifier=Arc::new(SigV4Verifier::new("us-east-1",300,Some(authority)).unwrap().with_stack_pool(pool));
    let adm = Arc::new(TableAdmissionController::new(4 << 20, 0, 0, 5).unwrap());
    let plane = gateway_kit::PlaneIsolation::new(
        gateway_kit::PlaneIsolationLimits::default_for_max_active(16),
    )
    .unwrap();
    let app = GatewayApp::new(
        backend.clone(),
        backend.clone(),
        backend,
        adm,
        plane,
        verifier,
        GatewayLimits::new(4 << 20, Duration::from_secs(10)),
    );
    move |request|app.clone().handle_http_body(request)
    }).await
}
