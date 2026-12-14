//! Execution of classified Lambda requests.

use super::{
    error::{FunctionError, FunctionResult},
    esm_router::EsmRoute,
    policy_router::PolicyRoute,
    router::{ClassifiedLambdaRequest, LambdaRoute, RouteAuthorization, classify_request},
    wire::{
        LambdaHttpRequest, LambdaHttpResponse, X_AMZ_EXECUTED_VERSION, X_AMZ_FUNCTION_ERROR,
        X_AMZ_LOG_RESULT,
    },
};
use crate::{
    ports::{CodeBundleStore, FunctionMetadataStore, FunctionRuntime, S3CodeFetcher},
    service::{FunctionService, InvokeOutput},
};
use http::{HeaderValue, StatusCode};
use std::{future::Future, sync::Arc};

/// Run an already authorized request.
///
/// Mutations run on a detached task, so a client disconnect cannot drop one between its bundle and
/// metadata writes.
pub async fn execute<M, C, R>(
    service: &Arc<FunctionService<M, C, R>>,
    classified: ClassifiedLambdaRequest,
    s3_fetcher: Option<Arc<dyn S3CodeFetcher>>,
) -> LambdaHttpResponse
where
    M: FunctionMetadataStore,
    C: CodeBundleStore,
    R: FunctionRuntime,
{
    let ClassifiedLambdaRequest {
        request_id,
        namespace,
        body_len,
        limit,
        route,
        ..
    } = classified;
    let result = if let Err(error) = limit.check(service.policy(), [body_len as u64]) {
        Err(error)
    } else if route.is_mutation() {
        let service = Arc::clone(service);
        tokio::spawn(async move { run_route(&service, &namespace, route, s3_fetcher).await })
            .await
            .unwrap_or_else(|e| Err(FunctionError::Service(format!("Lambda mutation task: {e}"))))
    } else {
        run_route(service, &namespace, route, s3_fetcher).await
    };
    match result {
        Ok(response) => response.with_request_id(&request_id),
        Err(error) => LambdaHttpResponse::error(&error, &request_id),
    }
}

/// Classify, authorize, and execute a request from a verified caller in `namespace`.
pub async fn dispatch<M, C, R, A, F>(
    service: &Arc<FunctionService<M, C, R>>,
    req: &LambdaHttpRequest,
    namespace: &str,
    s3_fetcher: Option<Arc<dyn S3CodeFetcher>>,
    authorize: A,
) -> LambdaHttpResponse
where
    M: FunctionMetadataStore,
    C: CodeBundleStore,
    R: FunctionRuntime,
    A: FnOnce(RouteAuthorization) -> F,
    F: Future<Output = FunctionResult<()>>,
{
    let classified = match classify_request(req, service.region(), namespace) {
        Ok(classified) => classified,
        Err(error) => return LambdaHttpResponse::error(&error, &req.request_id),
    };
    match authorize(classified.authorization().clone()).await {
        Ok(()) => execute(service, classified, s3_fetcher).await,
        Err(error) => LambdaHttpResponse::error(&error, &req.request_id),
    }
}

async fn run_route<M, C, R>(
    service: &FunctionService<M, C, R>,
    ns: &str,
    route: LambdaRoute,
    s3_fetcher: Option<Arc<dyn S3CodeFetcher>>,
) -> FunctionResult<LambdaHttpResponse>
where
    M: FunctionMetadataStore,
    C: CodeBundleStore,
    R: FunctionRuntime,
{
    use LambdaHttpResponse as Response;
    const OK: StatusCode = StatusCode::OK;
    const CREATED: StatusCode = StatusCode::CREATED;
    const NO_CONTENT: StatusCode = StatusCode::NO_CONTENT;
    match route {
        LambdaRoute::CreateFunction {
            name,
            role,
            code_source,
            request,
        } => Response::json(
            CREATED,
            &service
                .create_function(ns, name, role, code_source, *request, s3_fetcher.as_deref())
                .await?,
        ),
        LambdaRoute::ListFunctions(page) => {
            Response::json(OK, &service.list_functions(ns, page).await?)
        }
        LambdaRoute::GetFunction(target) => {
            Response::json(OK, &service.get_function(ns, &target).await?)
        }
        LambdaRoute::GetFunctionConfiguration(target) => {
            Response::json(OK, &service.get_function_configuration(ns, &target).await?)
        }
        LambdaRoute::UpdateFunctionCode {
            name,
            code_source,
            request,
        } => Response::json(
            OK,
            &service
                .update_function_code(ns, &name, code_source, request, s3_fetcher.as_deref())
                .await?,
        ),
        LambdaRoute::UpdateFunctionConfiguration { name, request } => Response::json(
            OK,
            &service
                .update_function_configuration(ns, &name, *request)
                .await?,
        ),
        LambdaRoute::DeleteFunction(target) => {
            service.delete_function(ns, &target).await?;
            Ok(Response::empty(NO_CONTENT))
        }
        LambdaRoute::PublishVersion { name, request } => {
            Response::json(CREATED, &service.publish_version(ns, &name, request).await?)
        }
        LambdaRoute::ListVersionsByFunction { name, page } => {
            Response::json(OK, &service.list_versions(ns, &name, page).await?)
        }
        LambdaRoute::CreateAlias { name, request } => {
            Response::json(CREATED, &service.create_alias(ns, name, request).await?)
        }
        LambdaRoute::ListAliases { name, target, page } => {
            Response::json(OK, &service.list_aliases(ns, &name, target, page).await?)
        }
        LambdaRoute::GetAlias { name, alias } => {
            Response::json(OK, &service.get_alias(ns, &name, &alias).await?)
        }
        LambdaRoute::UpdateAlias {
            name,
            alias,
            request,
        } => Response::json(OK, &service.update_alias(ns, &name, &alias, request).await?),
        LambdaRoute::DeleteAlias { name, alias } => {
            service.delete_alias(ns, &name, &alias).await?;
            Ok(Response::empty(NO_CONTENT))
        }
        LambdaRoute::Invoke { target, input } => {
            invoke_response(service.invoke(ns, &target, input).await?)
        }
        LambdaRoute::TagResource { name, request } => {
            service.tag_resource(ns, &name, request).await?;
            Ok(Response::empty(NO_CONTENT))
        }
        LambdaRoute::UntagResource { name, tag_keys } => {
            service.untag_resource(ns, &name, &tag_keys).await?;
            Ok(Response::empty(NO_CONTENT))
        }
        LambdaRoute::ListTags { name } => Response::json(OK, &service.list_tags(ns, &name).await?),
        LambdaRoute::PutFunctionEventInvokeConfig { target, request } => Response::json(
            OK,
            &service
                .put_event_invoke_config(ns, &target, request)
                .await?,
        ),
        LambdaRoute::GetFunctionEventInvokeConfig(target) => {
            Response::json(OK, &service.get_event_invoke_config(ns, &target).await?)
        }
        LambdaRoute::UpdateFunctionEventInvokeConfig { target, request } => Response::json(
            OK,
            &service
                .update_event_invoke_config(ns, &target, request)
                .await?,
        ),
        LambdaRoute::DeleteFunctionEventInvokeConfig(target) => {
            service.delete_event_invoke_config(ns, &target).await?;
            Ok(Response::empty(NO_CONTENT))
        }
        LambdaRoute::ListFunctionEventInvokeConfigs { name, page } => Response::json(
            OK,
            &service.list_event_invoke_configs(ns, &name, page).await?,
        ),
        LambdaRoute::EventSourceMapping(esm) => match esm {
            EsmRoute::Create {
                source_arn,
                target,
                request,
            } => Response::json(
                StatusCode::ACCEPTED,
                &service
                    .create_event_source_mapping(ns, source_arn, target, request)
                    .await?,
            ),
            EsmRoute::Get(uuid) => {
                Response::json(OK, &service.get_event_source_mapping(ns, &uuid).await?)
            }
            EsmRoute::Update {
                uuid,
                target,
                request,
            } => Response::json(
                StatusCode::ACCEPTED,
                &service
                    .update_event_source_mapping(ns, &uuid, target, request)
                    .await?,
            ),
            EsmRoute::Delete(uuid) => Response::json(
                StatusCode::ACCEPTED,
                &service.delete_event_source_mapping(ns, &uuid).await?,
            ),
            EsmRoute::List(filter) => {
                Response::json(OK, &service.list_event_source_mappings(ns, filter).await?)
            }
        },
        LambdaRoute::Policy(policy) => match policy {
            PolicyRoute::AddPermission { target, request } => Response::json(
                CREATED,
                &service.add_permission(ns, &target, request).await?,
            ),
            PolicyRoute::GetPolicy(target) => {
                Response::json(OK, &service.get_policy(ns, &target).await?)
            }
            PolicyRoute::RemovePermission {
                target,
                statement_id,
                revision_id,
            } => {
                service
                    .remove_permission(ns, &target, &statement_id, revision_id.as_deref())
                    .await?;
                Ok(Response::empty(NO_CONTENT))
            }
        },
        LambdaRoute::ListInvocations(request) => {
            Response::json(OK, &service.list_invocations(ns, request).await?)
        }
        LambdaRoute::GetInvocation(request) => {
            Response::json(OK, &service.get_invocation(ns, request).await?)
        }
        LambdaRoute::ListDeadLetters(request) => {
            Response::json(OK, &service.list_dead_letters(ns, request).await?)
        }
        LambdaRoute::RedriveDeadLetters(request) => {
            Response::json(OK, &service.redrive_dead_letters(ns, request).await?)
        }
    }
}

fn invoke_response(output: InvokeOutput) -> FunctionResult<LambdaHttpResponse> {
    let (payload, executed_version, function_error, log_result) = match output {
        InvokeOutput::Validated => return Ok(LambdaHttpResponse::empty(StatusCode::NO_CONTENT)),
        InvokeOutput::Accepted { .. } => {
            return Ok(LambdaHttpResponse::empty(StatusCode::ACCEPTED));
        }
        InvokeOutput::Completed {
            payload,
            executed_version,
            function_error,
            log_result,
        } => (payload, executed_version, function_error, log_result),
    };
    let text = |value: &str| {
        HeaderValue::from_str(value)
            .map_err(|e| FunctionError::Service(format!("encode invoke header: {e}")))
    };
    let mut response = LambdaHttpResponse::json_bytes(StatusCode::OK, payload);
    response
        .headers
        .insert(X_AMZ_EXECUTED_VERSION, text(&executed_version)?);
    if let Some(kind) = function_error {
        response.headers.insert(
            X_AMZ_FUNCTION_ERROR,
            HeaderValue::from_static(kind.as_str()),
        );
    }
    if let Some(log) = log_result {
        response.headers.insert(X_AMZ_LOG_RESULT, text(&log)?);
    }
    Ok(response)
}
