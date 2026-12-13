use super::{
    LiveTableBackend,
    tests::{SchemaProbePort, live_probe_backend_with_services},
};
use crate::{
    admission::TableAdmissionController, error::DynamoErrorCode, test_support::test_adm,
    vector::handle_target_query_vectors,
};
use contracts::{
    branch::{BranchId, BranchRef, BranchScope, BranchStatus, DeleteBranchReq},
    branch_rpc::{BranchRpcReq, BranchRpcResp, StackBranchRpcReq, StackBranchRpcResp},
    table::{
        BranchRpcError, BranchTableRpcReq, BranchTableRpcResp, PartitionDirectoryPort, TableName,
        TableSchema, VectorQueryResp,
    },
};
use model::{Error, Result};
use parking_lot::Mutex;
use serde_json::{Value, json};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU16, AtomicU64, AtomicUsize, Ordering},
};
use transport::{BranchRpcExtension, BranchRpcHandler, MultiplexServices, ServerHandle};

struct BranchProbe {
    fork: Mutex<Option<(BranchRef, TableSchema)>>,
    descriptions: AtomicUsize,
    last_query: Mutex<Option<(u64, usize)>>,
    retired: AtomicBool,
}

impl BranchRpcHandler for BranchProbe {
    fn handle_branch(&self, req: BranchRpcReq) -> Result<BranchRpcResp> {
        let mut fork = self.fork.lock();
        match req {
            BranchRpcReq::GetBranch(id) => Ok(BranchRpcResp::Branch(
                fork.as_ref()
                    .filter(|(meta, _)| meta.branch_id == id)
                    .map(|(meta, _)| meta.clone()),
            )),
            BranchRpcReq::DeleteBranch(req)
                if fork
                    .as_ref()
                    .is_some_and(|(meta, _)| meta.branch_id == req.branch_id) =>
            {
                *fork = None;
                Ok(BranchRpcResp::Unit)
            }
            _ => Err(Error::NotFound),
        }
    }

    fn handle_stack_branch(&self, _: StackBranchRpcReq) -> Result<StackBranchRpcResp> {
        Err(Error::NotFound)
    }

    fn handle_table_branch(&self, req: BranchTableRpcReq) -> Result<BranchTableRpcResp> {
        let fork = self.fork.lock();
        let match_fork = |name: Option<&str>| {
            fork.as_ref()
                .filter(|(meta, _)| Some(meta.branch_id.as_str()) == name)
        };
        match req {
            BranchTableRpcReq::DescribeTable { ctx, table_name } => {
                self.descriptions.fetch_add(1, Ordering::Relaxed);
                if let Some((_, schema)) = match_fork(ctx.branch_name.as_deref())
                    && schema.name == table_name
                {
                    return Ok(BranchTableRpcResp::TableSchema(Box::new(schema.clone())));
                }
            }
            BranchTableRpcReq::VectorQuery { req, ctx } => {
                if let Some((_, schema)) = match_fork(ctx.branch_name.as_deref())
                    && req.table_id == schema.id
                {
                    if self.retired.load(Ordering::Acquire) {
                        return Ok(BranchTableRpcResp::Err(BranchRpcError::from_model(
                            &contracts::auto_rag::auto_index_generation_retired("orders", 0),
                        )));
                    }
                    *self.last_query.lock() = Some((req.table_id.get(), req.vector.len()));
                    return Ok(BranchTableRpcResp::VectorQuery(VectorQueryResp {
                        hits: Vec::new(),
                        probed_lists: 0,
                    }));
                }
            }
            _ => {}
        }
        Ok(BranchTableRpcResp::Err(BranchRpcError::from_model(
            &Error::NotFound,
        )))
    }
}

struct Fixture {
    main: Arc<SchemaProbePort>,
    branch: Arc<BranchProbe>,
    gateway: LiveTableBackend,
    admission: TableAdmissionController,
    server: ServerHandle,
}

impl Fixture {
    fn new() -> Self {
        let main = Arc::new(SchemaProbePort {
            next_id: AtomicU64::new(11),
            by_id_calls: AtomicUsize::new(0),
            by_name_calls: AtomicUsize::new(0),
            vector_dimension: AtomicU16::new(2),
            last_vector_query: AtomicU64::new(0),
        });
        let captured = main
            .get_table_schema_by_name(&TableName::parse("orders").unwrap())
            .unwrap();
        let branch = Arc::new(BranchProbe {
            fork: Mutex::new(Some((
                BranchRef {
                    branch_id: BranchId::parse("feature").unwrap(),
                    parent_branch: None,
                    scope: BranchScope::Table("orders".into()),
                    base_generation: 11,
                    base_timestamp_ms: 1,
                    created_at_ms: 2,
                    overlay_key_count: 0,
                    status: BranchStatus::Active,
                    owner: None,
                },
                captured,
            ))),
            descriptions: AtomicUsize::new(0),
            last_query: Mutex::new(None),
            retired: AtomicBool::new(false),
        });
        let services = MultiplexServices::default()
            .with_extension(&BranchRpcExtension::new(branch.clone()))
            .unwrap();
        let (gateway, server) = live_probe_backend_with_services(&main, services);
        Self {
            main,
            branch,
            gateway,
            admission: test_adm(),
            server,
        }
    }

    fn query(
        &self,
        table: &str,
        branch: Option<&str>,
        vector: &[f32],
    ) -> std::result::Result<Value, crate::error::DynamoError> {
        handle_target_query_vectors(
            &json!({
                "TableName": table, "BranchName": branch, "IndexName": "emb",
                "Vector": vector, "TopK": 5, "IncludeItem": false,
            }),
            &self.gateway,
            &self.gateway,
            &self.admission,
        )
    }
}

#[test]
fn branch_schema_preserves_fork_generation_after_warm_main_swap() {
    let fixture = Fixture::new();
    fixture.query("orders", None, &[1.0, 0.0]).unwrap();
    assert_eq!(fixture.main.last_vector_query.load(Ordering::Acquire), 11);
    fixture.main.next_id.store(22, Ordering::Release);
    fixture.main.vector_dimension.store(3, Ordering::Release);

    fixture
        .query("orders", Some("feature"), &[1.0, 0.0])
        .unwrap();
    assert_eq!(*fixture.branch.last_query.lock(), Some((11, 2)));
    fixture.query("orders", None, &[1.0, 0.0, 0.0]).unwrap();
    assert_eq!(fixture.main.last_vector_query.load(Ordering::Acquire), 22);
    fixture
        .query("orders", Some("feature"), &[1.0, 0.0])
        .unwrap();
    assert_eq!(fixture.branch.descriptions.load(Ordering::Relaxed), 1);
    fixture.server.shutdown().unwrap();
}

#[test]
fn retired_generation_surfaces_terminal_error_with_cached_branch_schema() {
    let fixture = Fixture::new();
    fixture
        .query("orders", Some("feature"), &[1.0, 0.0])
        .unwrap();
    fixture.branch.retired.store(true, Ordering::Release);
    let error = fixture
        .query("orders", Some("feature"), &[1.0, 0.0])
        .unwrap_err();
    assert_eq!(error.code, DynamoErrorCode::ValidationException);
    assert!(
        error
            .message
            .starts_with(contracts::auto_rag::AUTO_INDEX_GENERATION_RETIRED_CODE)
    );
    assert_eq!(fixture.branch.descriptions.load(Ordering::Relaxed), 1);
    fixture.server.shutdown().unwrap();
}

#[test]
fn branch_schema_rejects_unknown_table_and_branch() {
    let fixture = Fixture::new();
    for (table, branch) in [("absent", "feature"), ("orders", "absent")] {
        let err = fixture.query(table, Some(branch), &[1.0, 0.0]).unwrap_err();
        assert_eq!(err.code, DynamoErrorCode::ResourceNotFoundException);
    }
    assert_eq!(fixture.gateway.branch_schemas.len(), 0);
    assert_eq!(*fixture.branch.last_query.lock(), None);
    fixture.server.shutdown().unwrap();
}

#[test]
fn branch_schema_evicts_deleted_fork() {
    let fixture = Fixture::new();
    fixture
        .query("orders", Some("feature"), &[1.0, 0.0])
        .unwrap();
    assert_eq!(fixture.gateway.branch_schemas.len(), 1);
    let deleted = fixture
        .gateway
        .pool
        .branch_client()
        .unwrap()
        .call(&BranchRpcReq::DeleteBranch(DeleteBranchReq {
            branch_id: BranchId::parse("feature").unwrap(),
        }))
        .unwrap();
    assert!(matches!(deleted, BranchRpcResp::Unit));

    let err = fixture
        .query("orders", Some("feature"), &[1.0, 0.0])
        .unwrap_err();
    assert_eq!(err.code, DynamoErrorCode::ResourceNotFoundException);
    assert_eq!(fixture.gateway.branch_schemas.len(), 0);
    fixture.server.shutdown().unwrap();
}
