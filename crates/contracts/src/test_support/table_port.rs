//! Shared table test doubles. The scan capability requires an explicit opt-in.
use super::MemTable;
use crate::table::*;
use model::{Error, Result};
use std::sync::Arc;

/// Implement TablePort for a local TestTablePort fixture. Pass `scan` as
/// the second argument only for fixtures that also serve TableScanPort.
/// Use the empty invocation inside a TablePort impl to add optional methods.
#[macro_export]
macro_rules! impl_table_port {
    ($ty:ty, scan) => {
        $crate::impl_table_port!($ty);
        impl $crate::table::TableScanPort for $ty {
            fn scan(&self, req: &$crate::table::ScanReq) -> model::Result<$crate::table::ScanResp> {
                $crate::test_support::TestTablePort::scan(self, req)
            }
            fn with_schema_fences(
                &self,
                fences: &[($crate::table::TableId, u64)],
            ) -> Option<std::sync::Arc<dyn $crate::table::TableScanPort>> {
                $crate::test_support::TestTablePort::with_scan_schema_fences(self, fences)
            }
        }
    };
    ($ty:ty) => {
        impl $crate::table::TablePort for $ty {
            $crate::impl_table_port!();
        }
    };
    () => {
        $crate::impl_table_port!(@methods forward);
        fn table_metrics(&self, id: $crate::table::TableId) -> model::Result<$crate::table::TableMetricsSnapshot> {
            $crate::test_support::TestTablePort::table_metrics(self, id)
        }
        fn with_schema_fences(
            &self,
            fences: &[($crate::table::TableId, u64)],
        ) -> Option<std::sync::Arc<dyn $crate::table::TablePort>> {
            $crate::test_support::TestTablePort::with_schema_fences(self, fences)
        }
    };
    (@methods $mode:ident) => {
        $crate::impl_table_port!(@$mode
            put_item(PutItemReq) -> $crate::table::PutItemResp,
            get_item(GetItemReq) -> $crate::table::GetItemResp,
            update_item(UpdateItemReq) -> $crate::table::UpdateItemResp,
            delete_item(DeleteItemReq) -> $crate::table::DeleteItemResp,
            query(QueryReq) -> $crate::table::QueryResp,
            batch_get(BatchGetReq) -> $crate::table::BatchGetResp,
            batch_write(BatchWriteReq) -> $crate::table::BatchWriteResp,
            transact_write(TransactWriteReq) -> $crate::table::TransactWriteResp,
            prepare_transact_item(PrepareTransactReq) -> $crate::table::PrepareTransactResp,
            commit_transact(CommitTransactReq) -> (),
            abort_transact(AbortTransactReq) -> (),
        );
    };
    (@forward $($name:ident($req:ident) -> $resp:ty,)+) => {$(
        fn $name(&self, req: &$crate::table::$req) -> model::Result<$resp> {
            $crate::test_support::TestTablePort::$name(self, req)
        }
    )+};
    (@defaults $($name:ident($req:ident) -> $resp:ty,)+) => {$(
        fn $name(&self, req: &$crate::table::$req) -> model::Result<$resp> {
            self.delegate().ok_or_else(|| self.unexpected_call())?.$name(req)
        }
    )+};
}

/// Override only the interesting operations. Scripted fixtures without a
/// delegate reject unexpected calls. Optional production capabilities such as
/// settled reads and deadline writes keep their fail-closed port defaults.
pub trait TestTablePort: Send + Sync {
    fn delegate(&self) -> Option<&dyn TablePort> {
        None
    }
    fn unexpected_call(&self) -> Error {
        Error::InvalidArgument("unused".into())
    }
    impl_table_port!(@methods defaults);
    fn table_metrics(&self, table_id: TableId) -> Result<TableMetricsSnapshot> {
        match self.delegate() {
            Some(port) => port.table_metrics(table_id),
            None => Ok(TableMetricsSnapshot {
                table_id,
                ..Default::default()
            }),
        }
    }
    fn with_schema_fences(&self, _: &[(TableId, u64)]) -> Option<Arc<dyn TablePort>> {
        None
    }
    fn scan(&self, _: &ScanReq) -> Result<ScanResp> {
        Err(Error::InvalidArgument("unused".into()))
    }
    fn with_scan_schema_fences(&self, _: &[(TableId, u64)]) -> Option<Arc<dyn TableScanPort>> {
        None
    }
}

type Hook<Q, R> = Arc<dyn Fn(&dyn TablePort, &Q) -> Result<R> + Send + Sync>;
type MetricsHook =
    Arc<dyn Fn(&dyn TablePort, TableId) -> Result<TableMetricsSnapshot> + Send + Sync>;
type TransactBeforeHook =
    Arc<dyn Fn(&dyn TablePort, &TransactWriteReq, u64) -> Result<()> + Send + Sync>;
type ScanHook = Arc<dyn Fn(&dyn TableScanPort, &ScanReq) -> Result<ScanResp> + Send + Sync>;

struct NoScan;

impl TableScanPort for NoScan {
    fn scan(&self, _: &ScanReq) -> Result<ScanResp> {
        Err(Error::InvalidArgument("unused".into()))
    }
}

/// Fixture-local interceptors receive the underlying port so they can pause,
/// fail before delegation or observe the result without recursive calls.
#[derive(Clone)]
pub struct HookedTable {
    inner: Arc<dyn TablePort>,
    scan_inner: Arc<dyn TableScanPort>,
    put: Option<Hook<PutItemReq, PutItemResp>>,
    get: Option<Hook<GetItemReq, GetItemResp>>,
    get_settled: Option<Hook<GetItemReq, GetItemResp>>,
    update: Option<Hook<UpdateItemReq, UpdateItemResp>>,
    delete: Option<Hook<DeleteItemReq, DeleteItemResp>>,
    query: Option<Hook<QueryReq, QueryResp>>,
    batch_get: Option<Hook<BatchGetReq, BatchGetResp>>,
    batch_get_snapshot: Option<Hook<BatchGetTableKeys, BatchGetResp>>,
    batch_write: Option<Hook<BatchWriteReq, BatchWriteResp>>,
    transact_write: Option<Hook<TransactWriteReq, TransactWriteResp>>,
    transact_write_before: Option<TransactBeforeHook>,
    table_metrics: Option<MetricsHook>,
    scan: Option<ScanHook>,
}

impl Default for HookedTable {
    fn default() -> Self {
        Self::with_scan(Arc::new(MemTable::new()))
    }
}

impl HookedTable {
    pub fn new(inner: Arc<dyn TablePort>) -> Self {
        Self {
            inner,
            scan_inner: Arc::new(NoScan),
            put: None,
            get: None,
            get_settled: None,
            update: None,
            delete: None,
            query: None,
            batch_get: None,
            batch_get_snapshot: None,
            batch_write: None,
            transact_write: None,
            transact_write_before: None,
            table_metrics: None,
            scan: None,
        }
    }

    pub fn with_scan<T: TablePort + TableScanPort + 'static>(inner: Arc<T>) -> Self {
        let mut hooked = Self::new(inner.clone());
        hooked.scan_inner = inner;
        hooked
    }

    pub fn platform_client<M>(self, meta: Arc<M>) -> PlatformTableClient
    where
        M: PlatformTableEnsurePort + PartitionDirectoryPort + 'static,
    {
        PlatformTableClient::new(Arc::new(self), meta.clone()).with_directory(meta)
    }

    pub fn on_put(
        mut self,
        hook: impl Fn(&dyn TablePort, &PutItemReq) -> Result<PutItemResp> + Send + Sync + 'static,
    ) -> Self {
        self.put = Some(Arc::new(hook));
        self
    }

    pub fn on_get(
        mut self,
        hook: impl Fn(&dyn TablePort, &GetItemReq) -> Result<GetItemResp> + Send + Sync + 'static,
    ) -> Self {
        self.get = Some(Arc::new(hook));
        self
    }

    pub fn on_get_settled(
        mut self,
        hook: impl Fn(&dyn TablePort, &GetItemReq) -> Result<GetItemResp> + Send + Sync + 'static,
    ) -> Self {
        self.get_settled = Some(Arc::new(hook));
        self
    }

    pub fn on_update(
        mut self,
        hook: impl Fn(&dyn TablePort, &UpdateItemReq) -> Result<UpdateItemResp> + Send + Sync + 'static,
    ) -> Self {
        self.update = Some(Arc::new(hook));
        self
    }

    pub fn on_delete(
        mut self,
        hook: impl Fn(&dyn TablePort, &DeleteItemReq) -> Result<DeleteItemResp> + Send + Sync + 'static,
    ) -> Self {
        self.delete = Some(Arc::new(hook));
        self
    }

    pub fn on_query(
        mut self,
        hook: impl Fn(&dyn TablePort, &QueryReq) -> Result<QueryResp> + Send + Sync + 'static,
    ) -> Self {
        self.query = Some(Arc::new(hook));
        self
    }

    pub fn on_batch_get(
        mut self,
        hook: impl Fn(&dyn TablePort, &BatchGetReq) -> Result<BatchGetResp> + Send + Sync + 'static,
    ) -> Self {
        self.batch_get = Some(Arc::new(hook));
        self
    }

    pub fn on_batch_get_snapshot(
        mut self,
        hook: impl Fn(&dyn TablePort, &BatchGetTableKeys) -> Result<BatchGetResp>
        + Send
        + Sync
        + 'static,
    ) -> Self {
        self.batch_get_snapshot = Some(Arc::new(hook));
        self
    }

    pub fn on_batch_write(
        mut self,
        hook: impl Fn(&dyn TablePort, &BatchWriteReq) -> Result<BatchWriteResp> + Send + Sync + 'static,
    ) -> Self {
        self.batch_write = Some(Arc::new(hook));
        self
    }

    pub fn on_transact_write(
        mut self,
        hook: impl Fn(&dyn TablePort, &TransactWriteReq) -> Result<TransactWriteResp>
        + Send
        + Sync
        + 'static,
    ) -> Self {
        self.transact_write = Some(Arc::new(hook));
        self
    }

    pub fn on_transact_write_before(
        mut self,
        hook: impl Fn(&dyn TablePort, &TransactWriteReq, u64) -> Result<()> + Send + Sync + 'static,
    ) -> Self {
        self.transact_write_before = Some(Arc::new(hook));
        self
    }

    pub fn on_table_metrics(
        mut self,
        hook: impl Fn(&dyn TablePort, TableId) -> Result<TableMetricsSnapshot> + Send + Sync + 'static,
    ) -> Self {
        self.table_metrics = Some(Arc::new(hook));
        self
    }

    pub fn on_scan(
        mut self,
        hook: impl Fn(&dyn TableScanPort, &ScanReq) -> Result<ScanResp> + Send + Sync + 'static,
    ) -> Self {
        self.scan = Some(Arc::new(hook));
        self
    }
}

#[deny(clippy::missing_trait_methods)]
impl TablePort for HookedTable {
    fn kv_branches(&self) -> Option<Arc<dyn kv_branch::KvBranchPort>> {
        self.inner.kv_branches()
    }

    fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
        match &self.put {
            Some(hook) => hook(self.inner.as_ref(), req),
            None => self.inner.put_item(req),
        }
    }

    fn get_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
        match &self.get {
            Some(hook) => hook(self.inner.as_ref(), req),
            None => self.inner.get_item(req),
        }
    }

    fn update_item(&self, req: &UpdateItemReq) -> Result<UpdateItemResp> {
        match &self.update {
            Some(hook) => hook(self.inner.as_ref(), req),
            None => self.inner.update_item(req),
        }
    }

    fn delete_item(&self, req: &DeleteItemReq) -> Result<DeleteItemResp> {
        match &self.delete {
            Some(hook) => hook(self.inner.as_ref(), req),
            None => self.inner.delete_item(req),
        }
    }

    fn query(&self, req: &QueryReq) -> Result<QueryResp> {
        match &self.query {
            Some(hook) => hook(self.inner.as_ref(), req),
            None => self.inner.query(req),
        }
    }

    fn get_settled_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
        match &self.get_settled {
            Some(hook) => hook(self.inner.as_ref(), req),
            None => self.inner.get_settled_item(req),
        }
    }

    fn query_settled(&self, req: &QueryReq) -> Result<QueryResp> {
        self.inner.query_settled(req)
    }

    fn batch_get_snapshot(&self, entry: &BatchGetTableKeys) -> Result<BatchGetResp> {
        match &self.batch_get_snapshot {
            Some(hook) => hook(self.inner.as_ref(), entry),
            None => self.inner.batch_get_snapshot(entry),
        }
    }

    fn batch_get(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
        match &self.batch_get {
            Some(hook) => hook(self.inner.as_ref(), req),
            None => self.inner.batch_get(req),
        }
    }

    fn batch_write(&self, req: &BatchWriteReq) -> Result<BatchWriteResp> {
        match &self.batch_write {
            Some(hook) => hook(self.inner.as_ref(), req),
            None => self.inner.batch_write(req),
        }
    }

    fn transact_write(&self, req: &TransactWriteReq) -> Result<TransactWriteResp> {
        match &self.transact_write {
            Some(hook) => hook(self.inner.as_ref(), req),
            None => self.inner.transact_write(req),
        }
    }

    fn transact_write_before(&self, req: &TransactWriteReq, before_ms: u64) -> Result<()> {
        match &self.transact_write_before {
            Some(hook) => hook(self.inner.as_ref(), req, before_ms),
            None => self.inner.transact_write_before(req, before_ms),
        }
    }

    fn put_decision_before(
        &self,
        req: &PutItemReq,
        deadline: model::KvCommitDeadline,
    ) -> Result<()> {
        self.inner.put_decision_before(req, deadline)
    }

    fn prepare_transact_item(&self, req: &PrepareTransactReq) -> Result<PrepareTransactResp> {
        self.inner.prepare_transact_item(req)
    }

    fn commit_transact(&self, req: &CommitTransactReq) -> Result<()> {
        self.inner.commit_transact(req)
    }

    fn abort_transact(&self, req: &AbortTransactReq) -> Result<()> {
        self.inner.abort_transact(req)
    }

    fn table_metrics(&self, table_id: TableId) -> Result<TableMetricsSnapshot> {
        match &self.table_metrics {
            Some(hook) => hook(self.inner.as_ref(), table_id),
            None => self.inner.table_metrics(table_id),
        }
    }

    fn with_schema_fences(&self, fences: &[(TableId, u64)]) -> Option<Arc<dyn TablePort>> {
        let fenced = self.inner.with_schema_fences(fences)?;
        Some(Arc::new(Self {
            inner: fenced,
            ..self.clone()
        }))
    }
}

#[deny(clippy::missing_trait_methods)]
impl TableScanPort for HookedTable {
    fn scan(&self, req: &ScanReq) -> Result<ScanResp> {
        match &self.scan {
            Some(hook) => hook(self.scan_inner.as_ref(), req),
            None => self.scan_inner.scan(req),
        }
    }

    fn with_schema_fences(&self, fences: &[(TableId, u64)]) -> Option<Arc<dyn TableScanPort>> {
        let fenced = self.scan_inner.with_schema_fences(fences)?;
        Some(Arc::new(Self {
            scan_inner: fenced,
            ..self.clone()
        }))
    }
}

crate::reject_vector_search!(HookedTable);

#[test]
fn hooks_order_faults_and_isolate_delegates() -> Result<()> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let id = TableId(1);
    let rows = Arc::new(MemTable::new());
    rows.create_table(&platform_specs::auth_sessions_spec().to_table_schema(id, 1)?)?;
    let req = GetItemReq {
        table_id: id,
        key: TableKey {
            pk: KeyScalar::String("p".into()),
            sk: Some(KeyScalar::String("s".into())),
        },
        consistent_read: true,
        projection_expr: None,
        expr_attr_names: Default::default(),
    };
    let order = Arc::new(AtomicUsize::new(0));
    let before = order.clone();
    let after = order.clone();
    let inner = HookedTable::new(rows.clone()).on_get(move |port, req| {
        assert_eq!(before.fetch_add(1, Ordering::SeqCst), 1);
        assert!(port.get_item(req)?.item.is_none());
        Err(Error::Unauthorized)
    });
    let outer = HookedTable::new(Arc::new(inner)).on_get(move |port, req| {
        assert_eq!(after.fetch_add(1, Ordering::SeqCst), 0);
        let result = port.get_item(req);
        assert_eq!(after.fetch_add(1, Ordering::SeqCst), 2);
        result
    });
    assert!(matches!(
        TablePort::get_item(&outer, &req),
        Err(Error::Unauthorized)
    ));
    assert_eq!(order.load(Ordering::SeqCst), 3);
    let item = Item::from([
        ("pk".into(), AttributeValue::S("p".into())),
        ("sk".into(), AttributeValue::S("s".into())),
    ]);
    TablePort::put_item(
        &outer,
        &PutItemReq {
            table_id: id,
            item: item.clone(),
            condition: None,
            return_values: ReturnValues::None,
        },
    )?;
    assert_eq!(TablePort::table_metrics(&outer, id)?.item_count, 1);
    assert_eq!(
        TablePort::get_item(&HookedTable::new(rows), &req)?.item,
        Some(item)
    );
    let independent = Arc::new(MemTable::new());
    independent.create_table(&platform_specs::auth_sessions_spec().to_table_schema(id, 1)?)?;
    assert!(
        TablePort::get_item(&HookedTable::new(independent), &req)?
            .item
            .is_none()
    );
    assert_eq!(order.load(Ordering::SeqCst), 3);
    Ok(())
}

/// A test interceptor of data operations leaves the real directory and
/// platform schema owner in charge of every metadata operation.
#[macro_export]
macro_rules! delegate_table_metadata {
    ($ty:ty, $inner:ident $(.$access:ident())?) => {
        impl $crate::table::PartitionDirectoryPort for $ty {
            fn get_table_schema(
                &self,
                id: $crate::table::TableId,
            ) -> model::Result<$crate::table::TableSchema> {
                self.$inner$(.$access())?.get_table_schema(id)
            }
            fn get_table_schema_by_name(
                &self,
                n: &$crate::table::TableName,
            ) -> model::Result<$crate::table::TableSchema> {
                self.$inner$(.$access())?.get_table_schema_by_name(n)
            }
            fn get_directory(
                &self,
                id: $crate::table::TableId,
            ) -> model::Result<$crate::table::PartitionDirectorySnapshot> {
                self.$inner$(.$access())?.get_directory(id)
            }
            fn route_key(
                &self,
                id: $crate::table::TableId,
                pk: &[u8],
            ) -> model::Result<$crate::table::PartitionRange> {
                self.$inner$(.$access())?.route_key(id, pk)
            }
            fn is_platform_managed_table(&self, id: $crate::table::TableId) -> Option<bool> {
                self.$inner$(.$access())?.is_platform_managed_table(id)
            }
        }
        $crate::delegate_platform_ensure!($ty, $inner$(.$access())?);
    }
}

#[macro_export]
macro_rules! delegate_platform_ensure {
    ($ty:ty, $inner:tt $(.$access:ident())?) => {
        impl $crate::table::PlatformTableEnsurePort for $ty {
            fn ensure_platform_tables(
                &self,
                req: &$crate::table::EnsurePlatformTablesRequest,
            ) -> model::Result<$crate::table::EnsurePlatformTablesReply> {
                self.$inner$(.$access())?.ensure_platform_tables(req)
            }
        }
    }
}

/// Bind the transport's mandatory search capability for tests which
/// must complete without dispatching any search.
#[macro_export]
macro_rules! reject_vector_search {
    ($ty:ty) => {
        impl $crate::table::VectorSearchPort for $ty {
            $crate::reject_vector_search!(@methods
                vector_query(VectorQueryReq) -> VectorQueryResp,
                compact_vectors(CompactVectorsReq) -> CompactVectorsResp,
                hybrid_query(HybridQueryReq) -> HybridQueryResp,
                multi_vector_query(MultiVectorQueryReq) -> MultiVectorQueryResp,
            );
        }
    };
    (@methods $($method:ident($req:ident) -> $resp:ident,)+) => {$(
        fn $method(&self, _: &$crate::table::$req) -> model::Result<$crate::table::$resp> {
            panic!("unexpected vector operation {}", stringify!($method))
        }
    )+};
}
