use contracts::{
    table::{
        AbortTransactReq, BatchWriteReq, BatchWriteResp, CommitTransactReq, DeleteItemReq,
        DeleteItemResp, EnsurePlatformTablesReply, EnsurePlatformTablesRequest,
        PlatformTableClient, PlatformTableEnsurePort, PrepareTransactReq, PrepareTransactResp,
        PutItemReq, PutItemResp, TransactWriteReq, TransactWriteResp, UpdateItemReq,
        UpdateItemResp,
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

impl contracts::test_support::TestTablePort for FailingWriteTable {
    fn delegate(&self) -> Option<&dyn contracts::table::TablePort> {
        Some(&self.0)
    }
    fn put_item(&self, _req: &PutItemReq) -> Result<PutItemResp> {
        Err(Error::Io(std::io::Error::other("injected write failure")))
    }
    fn update_item(&self, _req: &UpdateItemReq) -> Result<UpdateItemResp> {
        Err(Error::Io(std::io::Error::other("injected write failure")))
    }
    fn delete_item(&self, _req: &DeleteItemReq) -> Result<DeleteItemResp> {
        Err(Error::Io(std::io::Error::other("injected write failure")))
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
}
contracts::test_support::impl_table_port!(FailingWriteTable);

pub(super) fn test_failing_write_tables() -> PlatformTableClient {
    let inner = Arc::new(FailingWriteTable(MemTable::new()));
    PlatformTableClient::new(inner.clone(), inner)
}
