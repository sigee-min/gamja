use crate::Gateway;
use model::{Error, Result};
use s3s::S3Result;
use std::time::Duration;
use tokio::sync::OwnedSemaphorePermit;

impl Gateway {
    pub(crate) async fn acquire_worker(&self, read: bool) -> S3Result<OwnedSemaphorePermit> {
        if self.state.is_closing() {
            return Err(s3s::s3_error!(ServiceUnavailable));
        }
        let pool = if self.background && !read {
            &self.state.web_workers
        } else if read {
            &self.state.read_workers
        } else {
            &self.state.workers
        };
        let permit = pool
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| s3s::s3_error!(ServiceUnavailable))?;
        if self.state.is_closing() {
            return Err(s3s::s3_error!(ServiceUnavailable));
        }
        Ok(permit)
    }

    /// Permanently stop new storage work and wait for actual blocking workers, including tasks
    /// whose HTTP futures were canceled. Call after listener shutdown; timeout keeps admission shut.
    pub async fn quiesce(&self, timeout: Duration) -> Result<()> {
        self.state.begin_closing();
        tokio::time::timeout(timeout, async {
            self.state.web_jobs.drain().await?;
            let _web_worker = self
                .state
                .web_workers
                .clone()
                .acquire_owned()
                .await
                .map_err(|_| Error::Conflict("upload completion workers closed".into()))?;
            let _workers = self
                .state
                .workers
                .clone()
                .acquire_many_owned(self.state.config.limits.storage_workers as u32)
                .await
                .map_err(|_| Error::Conflict("S3 workers closed".into()))?;
            let _readers = self
                .state
                .read_workers
                .clone()
                .acquire_many_owned(self.state.config.limits.read_workers as u32)
                .await
                .map_err(|_| Error::Conflict("S3 read workers closed".into()))?;
            Ok(())
        })
        .await
        .map_err(|_| {
            Error::ResourceExhausted("S3 blocking workers did not quiesce before deadline".into())
        })?
    }
}

