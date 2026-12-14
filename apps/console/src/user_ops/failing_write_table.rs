use contracts::{
    table::{
        AbortTransactReq, BatchGetReq, BatchGetResp, BatchWriteReq, BatchWriteResp,
        CommitTransactReq, DeleteItemReq, DeleteItemResp, EnsurePlatformTablesReply,
        EnsurePlatformTablesRequest, GetItemReq, GetItemResp, PlatformTableClient,
        PlatformTableEnsurePort, PrepareTransactReq, PrepareTransactResp, PutItemReq, PutItemResp,
        QueryReq, QueryResp, TableId, TableMetricsSnapshot, TablePort, TransactWriteReq,
        TransactWriteResp, UpdateItemReq, UpdateItemResp,
    },
    test_support::MemTable,
};
use model::{Error, Result};
use std::sync::Arc;
struct FailingWriteTable(MemTable);

impl PlatformTableEnsurePort for FailingWriteTable {
    fn ensure_platform_tables(
        &self,
        req: &EnsurePlatformTablesRequest,
    ) -> Result<EnsurePlatformTablesReply> {
        self.0.ensure_platform_tables(req)
    }
}

impl TablePort for FailingWriteTable {
    fn put_item(&self, _req: &PutItemReq) -> Result<PutItemResp> {
        Err(Error::Io(std::io::Error::other("injected write failure")))
    }
    fn get_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
        self.0.get_item(req)
    }
    fn update_item(&self, _req: &UpdateItemReq) -> Result<UpdateItemResp> {
        Err(Error::Io(std::io::Error::other("injected write failure")))
    }
    fn delete_item(&self, _req: &DeleteItemReq) -> Result<DeleteItemResp> {
        Err(Error::Io(std::io::Error::other("injected write failure")))
    }
    fn query(&self, req: &QueryReq) -> Result<QueryResp> {
        self.0.query(req)
    }
    fn batch_get(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
        self.0.batch_get(req)
    }
    fn batch_write(&self, _req: &BatchWriteReq) -> Result<BatchWriteResp> {
        Err(Error::Io(std::io::Error::other("injected write failure")))
    }
    fn transact_write(&self, _req: &TransactWriteReq) -> Result<TransactWriteResp> {
        Err(Error::Io(std::io::Error::other("injected write failure")))
    }
    fn prepare_transact_item(&self, _req: &PrepareTransactReq) -> Result<PrepareTransactResp> {
        Err(Error::Io(std::io::Error::other("injected write failure")))
    }
    fn commit_transact(&self, _req: &CommitTransactReq) -> Result<()> {
        Err(Error::Io(std::io::Error::other("injected write failure")))
    }
    fn abort_transact(&self, _req: &AbortTransactReq) -> Result<()> {
        Err(Error::Io(std::io::Error::other("injected write failure")))
    }
    fn table_metrics(&self, table_id: TableId) -> Result<TableMetricsSnapshot> {
        self.0.table_metrics(table_id)
    }
}

pub(super) fn test_failing_write_tables() -> PlatformTableClient {
    let inner = Arc::new(FailingWriteTable(MemTable::new()));
    PlatformTableClient::new(inner.clone(), inner)
}
