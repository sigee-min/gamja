//! Event Source Mapping (ESM) control-plane CRUD and function-deletion hygiene.

use super::{COMMIT_ATTEMPTS, FunctionService, next_marker, update_in_progress};
use crate::{
    aws::{
        error::{FunctionError, FunctionResult},
        esm_router::EsmListFilter,
        esm_types::{
            CreateEventSourceMappingRequest, EventSourceMappingConfiguration,
            ListEventSourceMappingsResponse, UpdateEventSourceMappingRequest,
            normalize_response_types, validate_esm_bounds,
        },
        validation::{FunctionTarget, function_arn},
    },
    esm::record::{
        DEFAULT_ESM_BATCH_SIZE, ESM_RESULT_FUNCTION_NOT_FOUND, ESM_RESULT_NO_RECORDS,
        ESM_STATE_REASON_FUNCTION_DELETED, ESM_STATE_REASON_USER, EventSource,
        EventSourceMappingRecord, EventSourceMappingState, Schedule,
    },
    ports::{CodeBundleStore, EsmListQuery, FunctionMetadataStore, FunctionRuntime},
};
use model::time::now_ms;

fn destination(
    config: Option<&crate::record::DestinationConfig>,
    region: &str,
    ns: &str,
) -> FunctionResult<Option<Option<crate::record::DestinationConfig>>> {
    let Some(config) = config else {
        return Ok(None);
    };
    if config.on_success.is_some() {
        return Err(FunctionError::invalid(
            "Only OnFailure is supported for event source mappings",
        ));
    }
    let validated = crate::aws::validation::validate_destination_config(config, region, ns)?;
    Ok(Some(validated.on_failure.is_some().then_some(validated)))
}

impl<M, C, R> FunctionService<M, C, R>
where
    M: FunctionMetadataStore,
    C: CodeBundleStore,
    R: FunctionRuntime,
{
    pub fn metadata(&self) -> &M {
        &self.metadata
    }

    fn build_esm_create_record(
        &self,
        ns: &str,
        source_arn: String,
        target: FunctionTarget,
        request: CreateEventSourceMappingRequest,
    ) -> FunctionResult<EventSourceMappingRecord> {
        let now = now_ms();
        let is_schedule = source_arn.starts_with("arn:gamja:scheduler:");
        let is_stream = source_arn.starts_with("arn:gamja:table:");
        let stream = crate::aws::esm_types::stream_options(
            None,
            request.starting_position,
            request.maximum_retry_attempts,
            request.bisect_batch_on_function_error,
            request.scaling_config.is_some(),
            is_stream,
        )?;
        let source = if is_schedule {
            if request.batch_size.is_some()
                || request.maximum_batching_window_in_seconds.is_some()
                || request.scaling_config.is_some()
                || request.function_response_types.is_some()
            {
                return Err(FunctionError::invalid(
                    "SQS batching and scaling options do not apply to schedules",
                ));
            }
            EventSource::Schedule(Schedule::new(
                request
                    .schedule_expression
                    .ok_or_else(|| FunctionError::invalid("ScheduleExpression is required"))?,
                request.schedule_expression_timezone,
                request.input,
                request.flexible_time_window_minutes,
                now,
            )?)
        } else {
            if request.schedule_expression.is_some()
                || request.schedule_expression_timezone.is_some()
                || request.input.is_some()
                || request.flexible_time_window_minutes.is_some()
            {
                return Err(FunctionError::invalid(
                    "Schedule options require a schedule EventSourceArn",
                ));
            }
            stream.map_or(EventSource::Sqs, EventSource::TableStream)
        };
        let enabled = request.enabled.unwrap_or(true);
        let batch_size = request.batch_size.unwrap_or(if is_stream {
            100
        } else if is_schedule {
            1
        } else {
            DEFAULT_ESM_BATCH_SIZE
        });
        let batching_window = request.maximum_batching_window_in_seconds.unwrap_or(0);
        let max_concurrency = request
            .scaling_config
            .as_ref()
            .and_then(|cfg| cfg.maximum_concurrency);
        validate_esm_bounds(batch_size, batching_window, max_concurrency, is_stream)?;
        let response_types = normalize_response_types(request.function_response_types);
        let fn_arn = function_arn(
            &self.region,
            ns,
            &target.name,
            target
                .qualifier
                .as_ref()
                .map(|q| q as &dyn std::fmt::Display),
        )
        .to_gamja_arn();
        let state = if enabled {
            EventSourceMappingState::Enabled
        } else {
            EventSourceMappingState::Disabled
        };
        let record = EventSourceMappingRecord {
            destination_config: destination(request.destination_config.as_ref(), &self.region, ns)?
                .flatten(),
            uuid: crate::new_uuid_v4()?,
            namespace: ns.to_owned(),
            event_source_arn: source_arn,
            source,
            function_name: target.name,
            qualifier: target.qualifier.map(|q| q.to_string()),
            function_arn: fn_arn,
            enabled,
            batch_size,
            maximum_batching_window_in_seconds: batching_window,
            function_response_types: response_types,
            maximum_concurrency: max_concurrency,
            state,
            state_transition_reason: ESM_STATE_REASON_USER.to_owned(),
            last_processing_result: ESM_RESULT_NO_RECORDS.to_owned(),
            last_modified_ms: now,
            revision_id: crate::new_uuid_v4()?,
        };
        if let EventSource::Schedule(schedule) = &record.source {
            schedule.validate_payload(
                &record.uuid,
                &record.event_source_arn,
                self.async_payload_limit(),
            )?;
        }
        Ok(record)
    }

    pub(crate) async fn create_event_source_mapping(
        &self,
        ns: &str,
        source_arn: String,
        target: FunctionTarget,
        request: CreateEventSourceMappingRequest,
    ) -> FunctionResult<EventSourceMappingConfiguration> {
        let record = self.build_esm_create_record(ns, source_arn, target.clone(), request)?;
        // Verify target function (and qualifier, if any) exists.
        self.resolve(ns, &target).await?;
        let saved = self.metadata.create_event_source_mapping(record).await?;
        EventSourceMappingConfiguration::from_record(&self.region, saved)
    }

    pub(crate) async fn get_event_source_mapping(
        &self,
        ns: &str,
        uuid: &str,
    ) -> FunctionResult<EventSourceMappingConfiguration> {
        let record = self
            .metadata
            .get_event_source_mapping(ns, uuid)
            .await?
            .ok_or_else(|| esm_not_found(uuid))?;
        EventSourceMappingConfiguration::from_record(&self.region, record)
    }

    fn build_esm_update_record(
        region: &str,
        async_payload_limit: usize,
        ns: &str,
        current: EventSourceMappingRecord,
        target: Option<&FunctionTarget>,
        request: &UpdateEventSourceMappingRequest,
    ) -> FunctionResult<EventSourceMappingRecord> {
        let (source_arn, current_target) = current.parsed_arns()?;
        if current_target.region != region {
            return Err(FunctionError::Service("corrupt stored FunctionArn".into()));
        }
        if matches!(current.source, EventSource::Schedule(_))
            && (request.batch_size.is_some()
                || request.maximum_batching_window_in_seconds.is_some()
                || request.scaling_config.is_some()
                || request.function_response_types.is_some())
        {
            return Err(FunctionError::invalid(
                "SQS batching and scaling options do not apply to schedules",
            ));
        }
        let old_stream = match &current.source {
            EventSource::TableStream(s) => Some(s),
            _ => None,
        };
        let is_stream = old_stream.is_some();
        let stream = crate::aws::esm_types::stream_options(
            old_stream,
            request.starting_position,
            request.maximum_retry_attempts,
            request.bisect_batch_on_function_error,
            request.scaling_config.is_some(),
            is_stream,
        )?;
        let enabled = request.enabled.unwrap_or(current.enabled);
        let batch_size = request.batch_size.unwrap_or(current.batch_size);
        let batching_window = request
            .maximum_batching_window_in_seconds
            .unwrap_or(current.maximum_batching_window_in_seconds);
        let max_concurrency = match &request.scaling_config {
            Some(cfg) => cfg.maximum_concurrency,
            None => current.maximum_concurrency,
        };
        validate_esm_bounds(batch_size, batching_window, max_concurrency, is_stream)?;
        let response_types = match &request.function_response_types {
            Some(types) => normalize_response_types(Some(types.clone())),
            None => current.function_response_types.clone(),
        };
        let (function_name, qualifier, fn_arn) = match target {
            Some(t) => (
                t.name.clone(),
                t.qualifier.as_ref().map(ToString::to_string),
                function_arn(
                    region,
                    ns,
                    &t.name,
                    t.qualifier.as_ref().map(|q| q as &dyn std::fmt::Display),
                )
                .to_gamja_arn(),
            ),
            None => (
                current.function_name.clone(),
                current.qualifier.clone(),
                current_target.to_gamja_arn(),
            ),
        };
        let (state, reason) = if enabled {
            (
                EventSourceMappingState::Enabled,
                ESM_STATE_REASON_USER.to_owned(),
            )
        } else {
            (
                EventSourceMappingState::Disabled,
                ESM_STATE_REASON_USER.to_owned(),
            )
        };
        let source_arn = source_arn.to_gamja_arn();
        let mut source = stream.map_or_else(|| current.source.clone(), EventSource::TableStream);
        match &mut source {
            EventSource::Schedule(schedule) => {
                if let Some(input) = &request.input {
                    schedule.input = input.clone();
                }
                if let Some(expr) = &request.schedule_expression
                    && expr != &schedule.expression
                {
                    *schedule = Schedule::new(
                        expr.clone(),
                        Some(schedule.timezone.clone()),
                        Some(schedule.input.clone()),
                        Some(schedule.flexible_time_window_minutes),
                        now_ms(),
                    )?;
                }
                schedule.validate_payload(&current.uuid, &source_arn, async_payload_limit)?;
            }
            _ if request.input.is_some() || request.schedule_expression.is_some() => {
                return Err(FunctionError::invalid(
                    "Schedule options require a schedule EventSourceArn",
                ));
            }
            _ => {}
        }
        let destination_config = match destination(request.destination_config.as_ref(), region, ns)?
        {
            Some(next) => next,
            None => current.destination_config,
        };
        Ok(EventSourceMappingRecord {
            destination_config,
            uuid: current.uuid,
            namespace: current.namespace,
            event_source_arn: source_arn,
            source,
            function_name,
            qualifier,
            function_arn: fn_arn,
            enabled,
            batch_size,
            maximum_batching_window_in_seconds: batching_window,
            function_response_types: response_types,
            maximum_concurrency: max_concurrency,
            state,
            state_transition_reason: reason,
            last_processing_result: current.last_processing_result,
            last_modified_ms: now_ms(),
            revision_id: crate::new_uuid_v4()?,
        })
    }

    pub(crate) async fn update_event_source_mapping(
        &self,
        ns: &str,
        uuid: &str,
        target: Option<FunctionTarget>,
        request: UpdateEventSourceMappingRequest,
    ) -> FunctionResult<EventSourceMappingConfiguration> {
        if let Some(t) = &target {
            self.resolve(ns, t).await?;
        }
        for _ in 0..COMMIT_ATTEMPTS {
            let current = self
                .metadata
                .get_event_source_mapping(ns, uuid)
                .await?
                .ok_or_else(|| esm_not_found(uuid))?;
            let current_rev = current.revision_id.clone();
            let next = Self::build_esm_update_record(
                &self.region,
                self.async_payload_limit(),
                ns,
                current,
                target.as_ref(),
                &request,
            )?;
            match self
                .metadata
                .update_event_source_mapping(next, &current_rev)
                .await
            {
                Ok(saved) => {
                    return EventSourceMappingConfiguration::from_record(&self.region, saved);
                }
                Err(FunctionError::PreconditionFailed(_)) => {}
                Err(error) => return Err(error),
            }
        }
        Err(update_in_progress(uuid))
    }

    pub(crate) async fn delete_event_source_mapping(
        &self,
        ns: &str,
        uuid: &str,
    ) -> FunctionResult<EventSourceMappingConfiguration> {
        let mut deleted = self.metadata.delete_event_source_mapping(ns, uuid).await?;
        deleted.state = EventSourceMappingState::Deleting;
        deleted.state_transition_reason = ESM_STATE_REASON_USER.to_owned();
        deleted.last_modified_ms = now_ms();
        EventSourceMappingConfiguration::from_record(&self.region, deleted)
    }

    pub(crate) async fn list_event_source_mappings(
        &self,
        ns: &str,
        filter: EsmListFilter,
    ) -> FunctionResult<ListEventSourceMappingsResponse> {
        let target_fn_arn = filter.function_target.as_ref().map(|t| {
            function_arn(
                &self.region,
                ns,
                &t.name,
                t.qualifier.as_ref().map(|q| q as &dyn std::fmt::Display),
            )
            .to_gamja_arn()
        });
        let target_fn_name = filter
            .function_target
            .as_ref()
            .filter(|t| t.qualifier.is_none())
            .map(|t| t.name.as_str());
        let found = self
            .metadata
            .list_event_source_mappings(EsmListQuery {
                namespace: ns,
                event_source_arn: filter.event_source_arn.as_deref(),
                function_arn: target_fn_arn.as_deref(),
                function_name: target_fn_name,
                marker: filter.page.marker.as_deref(),
                max_items: filter.page.max_items,
            })
            .await?;
        let next_marker = next_marker(found.has_more, found.items.last(), |r| r.uuid.clone());
        Ok(ListEventSourceMappingsResponse {
            event_source_mappings: found
                .items
                .into_iter()
                .map(|r| EventSourceMappingConfiguration::from_record(&self.region, r))
                .collect::<FunctionResult<_>>()?,
            next_marker,
        })
    }

    /// Resolve a pinned target function snapshot for ESM queue access and invocation.
    pub(crate) async fn resolve_esm_snapshot(
        &self,
        ns: &str,
        target: &FunctionTarget,
    ) -> FunctionResult<super::FunctionSnapshot> {
        self.resolve(ns, target).await
    }

    /// Best-effort hygiene on `DeleteFunction`: transition enabled ESMs targeting the deleted
    /// function to `Disabled` with `PROBLEM: Function not found` so pollers stop promptly.
    pub(crate) async fn disable_esms_for_deleted_function(&self, ns: &str, function_name: &str) {
        let mut marker: Option<String> = None;
        loop {
            let Ok(page) = self
                .metadata
                .list_event_source_mappings(EsmListQuery {
                    namespace: ns,
                    event_source_arn: None,
                    function_arn: None,
                    function_name: Some(function_name),
                    marker: marker.as_deref(),
                    max_items: 50,
                })
                .await
            else {
                return;
            };
            let next = if page.has_more {
                page.items.last().map(|r| r.uuid.clone())
            } else {
                None
            };
            for current in page.items {
                if current.state == EventSourceMappingState::Disabled
                    && current.last_processing_result == ESM_RESULT_FUNCTION_NOT_FOUND
                {
                    continue;
                }
                let Ok(rev) = crate::new_uuid_v4() else {
                    continue;
                };
                let mut updated = current.clone();
                updated.enabled = false;
                updated.state = EventSourceMappingState::Disabled;
                updated.state_transition_reason = ESM_STATE_REASON_FUNCTION_DELETED.to_owned();
                updated.last_processing_result = ESM_RESULT_FUNCTION_NOT_FOUND.to_owned();
                updated.last_modified_ms = now_ms();
                updated.revision_id = rev;
                let _ = self
                    .metadata
                    .update_event_source_mapping(updated, &current.revision_id)
                    .await;
            }
            match next {
                Some(m) => marker = Some(m),
                None => break,
            }
        }
    }
}

fn esm_not_found(uuid: &str) -> FunctionError {
    FunctionError::ResourceNotFound(format!("The resource you requested does not exist: {uuid}"))
}

impl<C: CodeBundleStore, R: FunctionRuntime>
    FunctionService<crate::store::PlatformFunctionMetadataStore, C, R>
{
    /// Plan a signed stack Event Source Mapping mutation using the same request
    /// validators as ordinary Lambda ESM CRUD, then hand the projection to the
    /// lease-fenced Agent publication commit.
    pub async fn publish_stack_esm<F, Fut>(
        &self,
        request: crate::aws::router::ClassifiedLambdaRequest,
        context: &contracts::stack_rpc::mutation::MutationContext,
        publish: F,
    ) -> FunctionResult<String>
    where
        F: FnOnce(contracts::stack_rpc::function::EsmProjection) -> Fut,
        Fut: Future<Output = FunctionResult<String>>,
    {
        use crate::aws::{esm_router::EsmRoute, router::LambdaRoute};
        use contracts::stack_rpc::mutation::{Action, Kind};
        if context.kind != Kind::EventSourceMapping {
            return Err(FunctionError::invalid("expected EventSourceMapping kind"));
        }
        let ns = &context.target.account;
        let fn_name = &context.name;
        let expected_source_arn = context
            .dependencies
            .get("sourceArn")
            .ok_or_else(|| FunctionError::invalid("missing sourceArn dependency"))?;
        let route = request.into_stack_route(self.policy(), context)?;
        let image = match (route, &context.action) {
            (
                LambdaRoute::EventSourceMapping(EsmRoute::Create {
                    source_arn,
                    target,
                    request,
                }),
                Action::Create,
            ) => {
                if source_arn != *expected_source_arn
                    || target.name != *fn_name
                    || target.qualifier.is_some()
                {
                    return Err(FunctionError::invalid(
                        "signed ESM create does not match bound source or function",
                    ));
                }
                let expected_fn_id = context
                    .dependencies
                    .get("functionId")
                    .ok_or_else(|| FunctionError::invalid("missing functionId dependency"))?;
                let record = self.build_esm_create_record(ns, source_arn, target, request)?;
                self.metadata
                    .stack_plan_esm_create(record, expected_fn_id.clone())
                    .await?
            }
            (
                LambdaRoute::EventSourceMapping(EsmRoute::Update {
                    uuid,
                    target: None,
                    request,
                }),
                Action::Update(expected_uuid),
            ) if uuid == *expected_uuid => {
                let expected_fn_id = context
                    .dependencies
                    .get("functionId")
                    .ok_or_else(|| FunctionError::invalid("missing functionId dependency"))?;
                let region = self.region.clone();
                let limit = self.async_payload_limit();
                let ns_owned = ns.clone();
                self.metadata
                    .stack_plan_esm_update(
                        ns,
                        &uuid,
                        expected_source_arn,
                        fn_name,
                        expected_fn_id,
                        move |current| {
                            Self::build_esm_update_record(
                                &region, limit, &ns_owned, current, None, &request,
                            )
                        },
                    )
                    .await?
            }
            (
                LambdaRoute::EventSourceMapping(EsmRoute::Delete(uuid)),
                Action::Delete(expected_uuid),
            ) if uuid == *expected_uuid => {
                self.metadata
                    .stack_plan_esm_delete(ns, &uuid, expected_source_arn, fn_name)
                    .await?
            }
            _ => {
                return Err(FunctionError::invalid(
                    "unsupported signed EventSourceMapping operation",
                ));
            }
        };
        publish(image).await
    }
}
