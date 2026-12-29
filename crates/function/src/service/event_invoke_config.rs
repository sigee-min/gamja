//! `EventInvokeConfig` CRUD and effective-config resolution.

use super::{COMMIT_ATTEMPTS, FunctionService, next_marker, update_in_progress};
use crate::{
    aws::{
        error::{FunctionError, FunctionResult},
        router::ListPage,
        types::{
            FunctionEventInvokeConfigResponse, ListFunctionEventInvokeConfigsResponse,
            PutFunctionEventInvokeConfigRequest, UpdateFunctionEventInvokeConfigRequest,
        },
        validation::{
            FunctionTarget, function_arn, validate_destination_config, validate_event_invoke_bounds,
        },
    },
    ports::FunctionRuntime,
    record::{
        DEFAULT_MAX_EVENT_AGE_SECS, DEFAULT_MAX_RETRY_ATTEMPTS, DestinationConfig,
        EventInvokeConfigRecord, LATEST,
    },
};
use model::time::now_ms;

/// Effective async invocation policy resolved for a `(namespace, function, qualifier)` target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EffectiveEventInvokeConfig {
    pub maximum_retry_attempts: u32,
    pub maximum_event_age_in_seconds: u32,
    pub destination_config: DestinationConfig,
}

impl Default for EffectiveEventInvokeConfig {
    fn default() -> Self {
        Self {
            maximum_retry_attempts: DEFAULT_MAX_RETRY_ATTEMPTS,
            maximum_event_age_in_seconds: DEFAULT_MAX_EVENT_AGE_SECS,
            destination_config: DestinationConfig::default(),
        }
    }
}

impl<R: FunctionRuntime> FunctionService<R> {
    pub(crate) async fn put_event_invoke_config(
        &self,
        ns: &str,
        target: &FunctionTarget,
        request: PutFunctionEventInvokeConfigRequest,
    ) -> FunctionResult<FunctionEventInvokeConfigResponse> {
        let max_retries = request
            .maximum_retry_attempts
            .unwrap_or(DEFAULT_MAX_RETRY_ATTEMPTS);
        let max_age = request
            .maximum_event_age_in_seconds
            .unwrap_or(DEFAULT_MAX_EVENT_AGE_SECS);
        validate_event_invoke_bounds(max_retries, max_age)?;
        let destination_config = validate_destination_config(
            &request.destination_config.unwrap_or_default(),
            &self.region,
            ns,
        )?;
        self.resolve(ns, target).await?;
        let qualifier = qualifier_key(target);
        let record = EventInvokeConfigRecord {
            namespace: ns.to_owned(),
            function_name: target.name.clone(),
            qualifier,
            maximum_retry_attempts: max_retries,
            maximum_event_age_in_seconds: max_age,
            destination_config,
            revision_id: crate::new_uuid_v4()?,
            last_modified_ms: now_ms(),
        };
        let saved = self.metadata.put_event_invoke_config(record).await?;
        Ok(self.event_invoke_response(ns, saved))
    }

    pub(crate) async fn get_event_invoke_config(
        &self,
        ns: &str,
        target: &FunctionTarget,
    ) -> FunctionResult<FunctionEventInvokeConfigResponse> {
        self.resolve(ns, target).await?;
        let qualifier = qualifier_key(target);
        let record = self
            .metadata
            .get_event_invoke_config(ns, &target.name, &qualifier)
            .await?
            .ok_or_else(|| self.config_not_found(ns, &target.name, &qualifier))?;
        Ok(self.event_invoke_response(ns, record))
    }

    pub(crate) async fn update_event_invoke_config(
        &self,
        ns: &str,
        target: &FunctionTarget,
        request: UpdateFunctionEventInvokeConfigRequest,
    ) -> FunctionResult<FunctionEventInvokeConfigResponse> {
        self.resolve(ns, target).await?;
        let qualifier = qualifier_key(target);
        for _ in 0..COMMIT_ATTEMPTS {
            let current = self
                .metadata
                .get_event_invoke_config(ns, &target.name, &qualifier)
                .await?
                .ok_or_else(|| self.config_not_found(ns, &target.name, &qualifier))?;
            let max_retries = request
                .maximum_retry_attempts
                .unwrap_or(current.maximum_retry_attempts);
            let max_age = request
                .maximum_event_age_in_seconds
                .unwrap_or(current.maximum_event_age_in_seconds);
            validate_event_invoke_bounds(max_retries, max_age)?;
            let merged_dest = match &request.destination_config {
                Some(patch) => DestinationConfig {
                    on_success: patch
                        .on_success
                        .clone()
                        .or_else(|| current.destination_config.on_success.clone()),
                    on_failure: patch
                        .on_failure
                        .clone()
                        .or_else(|| current.destination_config.on_failure.clone()),
                },
                None => current.destination_config.clone(),
            };
            let destination_config = validate_destination_config(&merged_dest, &self.region, ns)?;
            let next = EventInvokeConfigRecord {
                namespace: ns.to_owned(),
                function_name: target.name.clone(),
                qualifier: qualifier.clone(),
                maximum_retry_attempts: max_retries,
                maximum_event_age_in_seconds: max_age,
                destination_config,
                revision_id: crate::new_uuid_v4()?,
                last_modified_ms: now_ms(),
            };
            match self
                .metadata
                .update_event_invoke_config(next, &current.revision_id)
                .await
            {
                Ok(saved) => return Ok(self.event_invoke_response(ns, saved)),
                Err(FunctionError::PreconditionFailed(_)) => {}
                Err(error) => return Err(error),
            }
        }
        Err(update_in_progress(&target.name))
    }

    pub(crate) async fn delete_event_invoke_config(
        &self,
        ns: &str,
        target: &FunctionTarget,
    ) -> FunctionResult<()> {
        self.resolve(ns, target).await?;
        let qualifier = qualifier_key(target);
        self.metadata
            .delete_event_invoke_config(ns, &target.name, &qualifier)
            .await
    }

    pub(crate) async fn list_event_invoke_configs(
        &self,
        ns: &str,
        name: &str,
        page: ListPage<String>,
    ) -> FunctionResult<ListFunctionEventInvokeConfigsResponse> {
        let found = self
            .metadata
            .list_event_invoke_configs(ns, name, page.marker.as_deref(), page.max_items)
            .await?;
        let next_marker = next_marker(found.has_more, found.items.last(), |c| c.qualifier.clone());
        Ok(ListFunctionEventInvokeConfigsResponse {
            function_event_invoke_configs: found
                .items
                .into_iter()
                .map(|record| self.event_invoke_response(ns, record))
                .collect(),
            next_marker,
        })
    }

    /// Resolve the effective async config for `(ns, name, qualifier)`, falling back to AWS defaults
    /// when no explicit config row exists.
    pub async fn effective_event_invoke_config(
        &self,
        ns: &str,
        name: &str,
        qualifier: Option<&str>,
    ) -> FunctionResult<EffectiveEventInvokeConfig> {
        let key = qualifier.unwrap_or(LATEST);
        let Some(record) = self.metadata.get_event_invoke_config(ns, name, key).await? else {
            return Ok(EffectiveEventInvokeConfig::default());
        };
        Ok(EffectiveEventInvokeConfig {
            maximum_retry_attempts: record.maximum_retry_attempts,
            maximum_event_age_in_seconds: record.maximum_event_age_in_seconds,
            destination_config: record.destination_config,
        })
    }

    fn event_invoke_response(
        &self,
        ns: &str,
        record: EventInvokeConfigRecord,
    ) -> FunctionEventInvokeConfigResponse {
        FunctionEventInvokeConfigResponse {
            last_modified: record.last_modified_ms as f64 / 1_000.0,
            function_arn: function_arn(
                &self.region,
                ns,
                &record.function_name,
                Some(&record.qualifier),
            )
            .to_aws_arn(),
            maximum_retry_attempts: record.maximum_retry_attempts,
            maximum_event_age_in_seconds: record.maximum_event_age_in_seconds,
            destination_config: record.destination_config,
        }
    }

    fn config_not_found(&self, ns: &str, name: &str, qualifier: &str) -> FunctionError {
        FunctionError::ResourceNotFound(format!(
            "The function {} doesn't have an EventInvokeConfig",
            function_arn(&self.region, ns, name, Some(&qualifier)).to_aws_arn()
        ))
    }
}

fn qualifier_key(target: &FunctionTarget) -> String {
    target
        .qualifier
        .as_ref()
        .map_or_else(|| LATEST.to_owned(), ToString::to_string)
}
