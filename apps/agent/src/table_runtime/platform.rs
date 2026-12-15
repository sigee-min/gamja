use super::TableRuntime;
use contracts::table::{
    EnsurePlatformTablesReply, EnsurePlatformTablesRequest, PlatformTableEnsurePort,
};
use model::Result;

impl PlatformTableEnsurePort for TableRuntime {
    fn ensure_platform_tables(
        &self,
        req: &EnsurePlatformTablesRequest,
    ) -> Result<EnsurePlatformTablesReply> {
        req.validate()?;
        self.runtime.require_healthy()?;

        let _guard = self.ensure_lock.lock();
        let reply = self.engine.ensure_platform_tables(req)?;
        self.metrics.refresh_inventory(&self.engine);
        Ok(reply)
    }
}
