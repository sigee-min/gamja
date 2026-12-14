//! `TableSplitPort` implementation for [`TableRuntime`].

use super::TableRuntime;
use contracts::table::{TableId, TableSchema};
use model::{Error, Result};
use table::engine::split::SplitSnapshotHeader;
use transport::TableSplitPort;

impl TableSplitPort for TableRuntime {
    fn find_median_split_key(
        &self,
        table_id: TableId,
        start_pk: &[u8],
        end_pk: Option<&[u8]>,
    ) -> Result<Option<Vec<u8>>> {
        self.runtime.require_healthy()?;
        self.timed_read(|| {
            self.engine
                .find_median_split_key(table_id, start_pk, end_pk)
        })
    }

    fn export_range_snapshot(
        &self,
        table_id: TableId,
        start_pk: &[u8],
        end_pk: Option<&[u8]>,
    ) -> Result<Vec<u8>> {
        self.runtime.require_healthy()?;
        self.timed_read(|| {
            self.engine
                .export_range_snapshot(table_id, start_pk, end_pk)
        })
    }

    fn export_range_snapshot_page(
        &self,
        table_id: TableId,
        start_pk: &[u8],
        end_pk: Option<&[u8]>,
        after_key: Option<&[u8]>,
        max_page_bytes: usize,
    ) -> Result<(Vec<u8>, Option<Vec<u8>>)> {
        self.runtime.require_healthy()?;
        self.timed_read(|| {
            self.engine.export_range_snapshot_page(
                table_id,
                start_pk,
                end_pk,
                after_key,
                max_page_bytes,
            )
        })
    }

    fn import_range_snapshot(&self, bytes: &[u8], op_id: u64) -> Result<usize> {
        self.timed_import(|| self.engine.import_range_snapshot_for_op(bytes, op_id))
    }

    fn split_gsi(
        &self,
        req: &contracts::table::SplitGsiRequest,
    ) -> Result<contracts::table::SplitGsiReply> {
        self.timed_write(|| self.engine.split_gsi(req))
    }
    fn seal_split_range(&self, req: &contracts::table::SplitSealReq) -> Result<u64> {
        let res = self.timed_write(|| self.engine.seal_split_range(req));
        if res.is_ok() {
            self.metrics.record_split();
        }
        res
    }

    fn purge_fenced_out_split_range(
        &self,
        req: &contracts::table::SplitPurgeReq,
    ) -> Result<contracts::table::SplitPurgePage> {
        let res = self.timed_write(|| self.engine.purge_fenced_out_split_range(req));
        if res.is_ok() {
            self.metrics.refresh_inventory(&self.engine);
        }
        res
    }

    fn sync_table_schema(&self, schema: &TableSchema) -> Result<()> {
        schema.validate()?;
        self.runtime.require_healthy()?;
        // Descriptor installation belongs to the router, which holds the
        // lifecycle lock and checks the authoritative catalog before pinning.
        self.timed_write(|| self.engine.sync_table_schema_revision(schema))
            .map(|_| ())
    }

    fn drop_table_schema(&self, table_id: TableId) -> Result<()> {
        table_id.validate()?;
        match self.delete_table(table_id) {
            Ok(()) | Err(Error::NotFound) => Ok(()),
            Err(err) => Err(err),
        }
    }
}

impl TableRuntime {
    pub(crate) fn import_routed_snapshot(
        &self,
        header: SplitSnapshotHeader<'_>,
        op_id: u64,
        pin_route: impl FnOnce() -> Result<()>,
    ) -> Result<usize> {
        self.timed_import(|| self.engine.import_routed_snapshot(header, op_id, pin_route))
    }

    fn timed_import(&self, import: impl FnOnce() -> Result<usize>) -> Result<usize> {
        let res = self.timed_write(import);
        if res.is_ok() {
            self.metrics.refresh_inventory(&self.engine);
        }
        res
    }
}
