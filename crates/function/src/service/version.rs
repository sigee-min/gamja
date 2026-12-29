//! Version publishing and listing.

use super::{FunctionService, next_marker, retry_commit};
use crate::{
    aws::{
        error::{FunctionError, FunctionResult},
        router::ListPage,
        types::{FunctionConfiguration, ListVersionsByFunctionResponse, PublishVersionRequest},
        validation::validate_description,
    },
    ports::FunctionRuntime,
    record::{FunctionVersionRecord, VersionPublish, VersionRef},
};
use model::time::now_ms;

impl<R: FunctionRuntime> FunctionService<R> {
    pub(super) async fn committed_configuration(
        &self,
        ns: &str,
        name: &str,
        committed: crate::record::FunctionRecord,
        publish: bool,
    ) -> FunctionResult<FunctionConfiguration> {
        if !publish {
            return Ok(self.configuration(ns, name, None, committed.into()));
        }
        self.publish_version(
            &committed.namespace,
            &committed.name,
            PublishVersionRequest {
                revision_id: Some(committed.revision_id),
                code_sha256: Some(committed.code.sha256_base64),
                description: None,
            },
        )
        .await
        .map_err(|error| match error {
            FunctionError::ResourceNotFound(_) => FunctionError::PreconditionFailed(
                "The function was deleted before its committed revision could be published".into(),
            ),
            error => error,
        })
    }

    /// Publish `$LATEST`, or return the last version if nothing changed since it was published.
    pub(crate) async fn publish_version(
        &self,
        ns: &str,
        name: &str,
        request: PublishVersionRequest,
    ) -> FunctionResult<FunctionConfiguration> {
        if let Some(description) = &request.description {
            validate_description(description)?;
        }
        let expected = request.revision_id.as_deref();
        let version = retry_commit(name, expected.is_none(), || async {
            let current = self.load_at_revision(ns, name, expected).await?;
            if let Some(sha) = &request.code_sha256
                && *sha != current.code.sha256_base64
            {
                return Err(FunctionError::invalid(format!(
                    "CodeSHA256 ({sha}) is different from current CodeSHA256 in $LATEST ({}). Please try again with the CodeSHA256 in $LATEST.",
                    current.code.sha256_base64
                )));
            }
            if current.published_revision_id.as_deref() == Some(current.revision_id.as_str())
                && let Some(last) = self
                    .metadata
                    .get_version(ns, name, current.last_version)
                    .await?
            {
                return Ok(last);
            }
            let bundle = match self.bundles.get_bundle(&current.code.blob_key).await {
                Ok(bundle) => bundle,
                // A concurrent code update replaced this bundle; reload the record.
                Err(error @ FunctionError::ResourceNotFound(_)) => {
                    if expected.is_none() {
                        return Err(FunctionError::PreconditionFailed(String::new()));
                    }
                    self.load_at_revision(ns, name, expected).await?;
                    return Err(error);
                }
                Err(error) => return Err(error),
            };
            let version_revision_id = crate::new_uuid_v4()?;
            let code = self
                .bundles.put_bundle(ns, name, &version_revision_id, bundle)
                .await?;
            let blob_key = code.blob_key.clone();
            let publish = VersionPublish {
                description: request.description.clone(),
                code,
                version_revision_id,
                function_revision_id: crate::new_uuid_v4()?,
                last_modified_ms: now_ms(),
            };
            let published = self
                .metadata
                .publish_version(ns, name, publish, &current.revision_id)
                .await;
            self.discard_if_rejected(published, blob_key).await
        })
        .await?;
        Ok(self.version_configuration(ns, name, version))
    }

    /// List `$LATEST` followed by published versions.
    pub(crate) async fn list_versions(
        &self,
        ns: &str,
        name: &str,
        page: ListPage<VersionRef>,
    ) -> FunctionResult<ListVersionsByFunctionResponse> {
        let latest = self.load(ns, name).await?;
        let mut versions = Vec::new();
        let after = match page.marker {
            None => {
                let qualifier = VersionRef::Latest;
                versions.push(self.configuration(ns, name, Some(&qualifier), latest.into()));
                None
            }
            Some(VersionRef::Latest) => None,
            Some(VersionRef::Published(version)) => Some(version),
        };
        let remaining = page.max_items - versions.len();
        // With no room left after `$LATEST`, probe for one version to decide on a next page.
        let found = self
            .metadata
            .list_versions(ns, name, after, remaining.max(1))
            .await?;
        let next_marker = if remaining == 0 {
            (!found.items.is_empty()).then(|| VersionRef::Latest.to_string())
        } else {
            let marker = next_marker(found.has_more, found.items.last(), |v| {
                v.version.to_string()
            });
            versions.extend(
                found
                    .items
                    .into_iter()
                    .map(|version| self.version_configuration(ns, name, version)),
            );
            marker
        };
        Ok(ListVersionsByFunctionResponse {
            versions,
            next_marker,
        })
    }

    fn version_configuration(
        &self,
        ns: &str,
        name: &str,
        version: FunctionVersionRecord,
    ) -> FunctionConfiguration {
        let qualifier = VersionRef::Published(version.version);
        self.configuration(ns, name, Some(&qualifier), version.into())
    }
}
