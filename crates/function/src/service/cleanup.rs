//! Bounded retries of durable code reclamation intents across gateway restarts.

use super::FunctionService;
use crate::{
    FunctionResult,
    ports::{CleanupIntent, FunctionRuntime},
};

const CLEANUP_PAGE_SIZE: usize = 16;

impl<R: FunctionRuntime> FunctionService<R> {
    /// Process one bounded page. Failed entries stay eligible on the next full pass.
    pub async fn reconcile_pending_cleanups(&self) -> FunctionResult<()> {
        let mut cursor = self.cleanup_cursor.lock().await;
        let page = self
            .metadata
            .cleanup_page(cursor.as_deref(), CLEANUP_PAGE_SIZE)
            .await?;
        *cursor = if page.has_more {
            page.items.last().map(|intent| intent.id.clone())
        } else {
            None
        };
        let mut result = Ok(());
        for intent in page.items {
            if let Err(error) = self.finish_cleanup(&intent).await {
                result = Err(error);
            }
        }
        result
    }

    pub(super) async fn try_cleanup(&self, intent: &CleanupIntent) {
        if let Err(error) = self.finish_cleanup(intent).await {
            model::log::warn(
                "function",
                "code cleanup deferred",
                &[model::log::Field::str("error", error.detail())],
            );
        }
    }

    async fn finish_cleanup(&self, intent: &CleanupIntent) -> FunctionResult<()> {
        // The coordinator can make the intent visible before the other participants.
        if !self.metadata.cleanup_unreferenced(intent.clone()).await? {
            return Ok(());
        }
        if let Some(partition) = intent.deleted_invocation_partition.as_deref()
            && self.metadata.purge_invocation_partition(partition).await?
        {
            // Additional invocation rows remain; keep the durable intent for the next pass.
            return Ok(());
        }
        self.bundles
            .delete_bundles(&intent.deleted_blob_keys)
            .await?;
        self.metadata.remove_cleanup(&intent.id).await
    }

    /// Remove a freshly written bundle if its metadata commit was rejected. After an ambiguous
    /// failure the commit may have landed, so the bundle is kept.
    pub(super) async fn discard_if_rejected<T>(
        &self,
        result: FunctionResult<T>,
        blob_key: String,
    ) -> FunctionResult<T> {
        if let Err(error) = &result
            && error.is_definite_rejection()
        {
            self.reclaim(&[blob_key]).await;
        }
        result
    }

    /// Delete unreferenced bundles. The metadata commit already decided the request's outcome, so a
    /// persistent failure is logged with the leaked keys rather than returned.
    pub(super) async fn reclaim(&self, blob_keys: &[String]) {
        let mut attempt = 1;
        while let Err(error) = self.bundles.delete_bundles(blob_keys).await {
            if attempt == super::RECLAIM_ATTEMPTS {
                model::log::error(
                    "function",
                    "unreferenced code bundles were not deleted",
                    &[
                        model::log::Field::str("blob_keys", &blob_keys.join(",")),
                        model::log::Field::str("error", error.detail()),
                    ],
                );
                return;
            }
            attempt += 1;
        }
    }
}
