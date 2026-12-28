//! Delegate collection publication as one native transaction, not a delete-then-copy sequence.
use super::*;

impl Files {
    pub(super) fn deferred_destination(&self, p: &str) -> bool {
        self.0.deferred_destination(p)
    }

    pub(super) async fn copy_collection(&self, to: String) -> FsResult<()> {
        let source = self.0.source().to_owned();
        let node = self.0.source_node().cloned().ok_or(FsError::NotFound)?;
        self.require(&source, "get")?;
        self.require(&to, "put")?;
        let epoch = self
            .0
            .operation()
            .collection_epoch()
            .ok_or(FsError::GeneralFailure)?;
        let scope = self.0.clone();
        let target = scope.operation().target_version_for(&to);
        let permit = scope
            .state()
            .transfers
            .clone()
            .try_acquire_owned()
            .map_err(|_| FsError::InsufficientStorage)?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let result = execute_copy_collection(
                &scope,
                &source,
                &node.version,
                &to,
                target.as_deref(),
                epoch,
            );
            if result.is_ok() {
                scope.complete_collection();
            }
            result
        })
        .await
        .map_err(|_| FsError::GeneralFailure)?
        .map(|_| ())
        .map_err(|e| error(&self.0, e))
    }
}

fn execute_copy_collection(
    scope: &Scope,
    source: &str,
    source_version: &str,
    target: &str,
    target_version: Option<&str>,
    epoch: u64,
) -> Result<auth::user::storage::Node> {
    let collections = scope
        .state()
        .files
        .as_collection()
        .ok_or(model::Error::InvalidArgument(
            "collection transactions unsupported".into(),
        ))?;
    collections.copy_collection(
        auth::user::storage::Collection {
            share: scope.share(),
            source,
            source_version,
            target,
            target_version,
            epoch,
            recursive: scope.operation().is_recursive_copy(),
        },
        scope.cancel_signal(),
    )
}
