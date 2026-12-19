//! Shared table test doubles. The scan capability requires an explicit opt-in.
use contracts::table::*;
use model::{Error, Result};
use std::sync::Arc;

/// Implement TablePort for a local TestTablePort fixture. Pass `scan` as
/// the second argument only for fixtures that also serve TableScanPort.
/// Use the empty invocation inside a TablePort impl to add optional methods.
#[macro_export]
macro_rules! impl_table_port {
    ($ty:ty, scan) => {
        $crate::impl_table_port!($ty);
        impl $crate::contracts::table::TableScanPort for $ty {
            fn scan(&self, req: &$crate::contracts::table::ScanReq) -> $crate::model::Result<$crate::contracts::table::ScanResp> {
                $crate::TestTablePort::scan(self, req)
            }
            fn with_schema_fences(
                &self,
                fences: &[($crate::contracts::table::TableId, u64)],
            ) -> Option<std::sync::Arc<dyn $crate::contracts::table::TableScanPort>> {
                $crate::TestTablePort::with_scan_schema_fences(self, fences)
            }
        }
    };
    ($ty:ty) => {
        impl $crate::contracts::table::TablePort for $ty {
            $crate::impl_table_port!();
        }
    };
    () => {
        $crate::impl_table_port!(@methods forward);
        fn table_metrics(&self, id: $crate::contracts::table::TableId) -> $crate::model::Result<$crate::contracts::table::TableMetricsSnapshot> {
            $crate::TestTablePort::table_metrics(self, id)
        }
        fn with_schema_fences(
            &self,
            fences: &[($crate::contracts::table::TableId, u64)],
        ) -> Option<std::sync::Arc<dyn $crate::contracts::table::TablePort>> {
            $crate::TestTablePort::with_schema_fences(self, fences)
        }
    };
    (@methods $mode:ident) => {
        $crate::impl_table_port!(@$mode
            put_item(PutItemReq) -> $crate::contracts::table::PutItemResp,
            get_item(GetItemReq) -> $crate::contracts::table::GetItemResp,
            update_item(UpdateItemReq) -> $crate::contracts::table::UpdateItemResp,
            delete_item(DeleteItemReq) -> $crate::contracts::table::DeleteItemResp,
            query(QueryReq) -> $crate::contracts::table::QueryResp,
            batch_get(BatchGetReq) -> $crate::contracts::table::BatchGetResp,
            batch_write(BatchWriteReq) -> $crate::contracts::table::BatchWriteResp,
            transact_write(TransactWriteReq) -> $crate::contracts::table::TransactWriteResp,
            prepare_transact_item(PrepareTransactReq) -> $crate::contracts::table::PrepareTransactResp,
            commit_transact(CommitTransactReq) -> (),
            abort_transact(AbortTransactReq) -> (),
        );
    };
    (@forward $($name:ident($req:ident) -> $resp:ty,)+) => {$(
        fn $name(&self, req: &$crate::contracts::table::$req) -> $crate::model::Result<$resp> {
            $crate::TestTablePort::$name(self, req)
        }
    )+};
    (@defaults $($name:ident($req:ident) -> $resp:ty,)+) => {$(
        fn $name(&self, req: &$crate::contracts::table::$req) -> $crate::model::Result<$resp> {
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
type TransactBeforeHook =
    Arc<dyn Fn(&dyn TablePort, &TransactWriteReq, u64) -> Result<()> + Send + Sync>;

macro_rules! hooked_table_builders {
    ($($method:ident -> $field:ident($req:ty) -> $resp:ty,)+) => {$(
        pub fn $method(
            mut self,
            hook: impl Fn(&dyn TablePort, &$req) -> Result<$resp> + Send + Sync + 'static,
        ) -> Self {
            self.$field = Some(Arc::new(hook));
            self
        }
    )+};
}

macro_rules! hooked_table_dispatch {
    ($($trait_fn:ident($req:ty) -> $resp:ty => $field:ident,)+) => {$(
        fn $trait_fn(&self, req: &$req) -> Result<$resp> {
            match &self.$field {
                Some(hook) => hook(self.inner.as_ref(), req),
                None => self.inner.$trait_fn(req),
            }
        }
    )+};
}

/// Fixture-local interceptors receive the underlying port so they can pause,
/// fail before delegation or observe the result without recursive calls.
#[derive(Clone)]
pub struct HookedTable {
    inner: Arc<dyn TablePort>,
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
}

impl HookedTable {
    pub fn new(inner: Arc<dyn TablePort>) -> Self {
        Self {
            inner,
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
        }
    }

    pub fn platform_client<M>(self, meta: Arc<M>) -> PlatformTableClient
    where
        M: PlatformTableEnsurePort + PartitionDirectoryPort + 'static,
    {
        PlatformTableClient::new(Arc::new(self), meta.clone()).with_directory(meta)
    }

    hooked_table_builders! {
        on_put -> put(PutItemReq) -> PutItemResp,
        on_get -> get(GetItemReq) -> GetItemResp,
        on_get_settled -> get_settled(GetItemReq) -> GetItemResp,
        on_update -> update(UpdateItemReq) -> UpdateItemResp,
        on_delete -> delete(DeleteItemReq) -> DeleteItemResp,
        on_query -> query(QueryReq) -> QueryResp,
        on_batch_get -> batch_get(BatchGetReq) -> BatchGetResp,
        on_batch_get_snapshot -> batch_get_snapshot(BatchGetTableKeys) -> BatchGetResp,
        on_batch_write -> batch_write(BatchWriteReq) -> BatchWriteResp,
        on_transact_write -> transact_write(TransactWriteReq) -> TransactWriteResp,
    }

    pub fn on_transact_write_before(
        mut self,
        hook: impl Fn(&dyn TablePort, &TransactWriteReq, u64) -> Result<()> + Send + Sync + 'static,
    ) -> Self {
        self.transact_write_before = Some(Arc::new(hook));
        self
    }
}

#[deny(clippy::missing_trait_methods)]
impl TablePort for HookedTable {
    fn kv_branches(&self) -> Option<Arc<dyn kv_branch::KvBranchPort>> {
        self.inner.kv_branches()
    }

    hooked_table_dispatch! {
        put_item(PutItemReq) -> PutItemResp => put,
        get_item(GetItemReq) -> GetItemResp => get,
        update_item(UpdateItemReq) -> UpdateItemResp => update,
        delete_item(DeleteItemReq) -> DeleteItemResp => delete,
        query(QueryReq) -> QueryResp => query,
        get_settled_item(GetItemReq) -> GetItemResp => get_settled,
        batch_get_snapshot(BatchGetTableKeys) -> BatchGetResp => batch_get_snapshot,
        batch_get(BatchGetReq) -> BatchGetResp => batch_get,
        batch_write(BatchWriteReq) -> BatchWriteResp => batch_write,
        transact_write(TransactWriteReq) -> TransactWriteResp => transact_write,
    }

    fn query_settled(&self, req: &QueryReq) -> Result<QueryResp> {
        self.inner.query_settled(req)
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
        self.inner.table_metrics(table_id)
    }

    fn with_schema_fences(&self, fences: &[(TableId, u64)]) -> Option<Arc<dyn TablePort>> {
        let fenced = self.inner.with_schema_fences(fences)?;
        Some(Arc::new(Self {
            inner: fenced,
            ..self.clone()
        }))
    }
}

crate::reject_vector_search!(HookedTable);

/// A test interceptor of data operations leaves the real directory and
/// platform schema owner in charge of every metadata operation.
#[macro_export]
macro_rules! delegate_table_metadata {
    ($ty:ty, $inner:ident $(.$access:ident())?) => {
        impl $crate::contracts::table::PartitionDirectoryPort for $ty {
            fn get_table_schema(
                &self,
                id: $crate::contracts::table::TableId,
            ) -> $crate::model::Result<$crate::contracts::table::TableSchema> {
                self.$inner$(.$access())?.get_table_schema(id)
            }
            fn get_table_schema_by_name(
                &self,
                n: &$crate::contracts::table::TableName,
            ) -> $crate::model::Result<$crate::contracts::table::TableSchema> {
                self.$inner$(.$access())?.get_table_schema_by_name(n)
            }
            fn get_directory(
                &self,
                id: $crate::contracts::table::TableId,
            ) -> $crate::model::Result<$crate::contracts::table::PartitionDirectorySnapshot> {
                self.$inner$(.$access())?.get_directory(id)
            }
            fn route_key(
                &self,
                id: $crate::contracts::table::TableId,
                pk: &[u8],
            ) -> $crate::model::Result<$crate::contracts::table::PartitionRange> {
                self.$inner$(.$access())?.route_key(id, pk)
            }
            fn is_platform_managed_table(&self, id: $crate::contracts::table::TableId) -> Option<bool> {
                self.$inner$(.$access())?.is_platform_managed_table(id)
            }
        }
        $crate::delegate_platform_ensure!($ty, $inner$(.$access())?);
    }
}

#[macro_export]
macro_rules! delegate_platform_ensure {
    ($ty:ty, $inner:tt $(.$access:ident())?) => {
        impl $crate::contracts::table::PlatformTableEnsurePort for $ty {
            fn ensure_platform_tables(
                &self,
                req: &$crate::contracts::table::EnsurePlatformTablesRequest,
            ) -> $crate::model::Result<$crate::contracts::table::EnsurePlatformTablesReply> {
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
        impl $crate::contracts::table::VectorSearchPort for $ty {
            $crate::reject_vector_search!(@methods
                vector_query(VectorQueryReq) -> VectorQueryResp,
                compact_vectors(CompactVectorsReq) -> CompactVectorsResp,
                hybrid_query(HybridQueryReq) -> HybridQueryResp,
                multi_vector_query(MultiVectorQueryReq) -> MultiVectorQueryResp,
            );
        }
    };
    (@methods $($method:ident($req:ident) -> $resp:ident,)+) => {$(
        fn $method(&self, _: &$crate::contracts::table::$req) -> $crate::model::Result<$crate::contracts::table::$resp> {
            panic!("unexpected vector operation {}", stringify!($method))
        }
    )+};
}
