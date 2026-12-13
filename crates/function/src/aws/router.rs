//! Side-effect-free Lambda REST route and IAM classification.

pub use super::plane_classify::{RoutePlaneKind, classify_route_plane};
use super::{
    dlq_router::{parse_list_dead_letters, parse_redrive_dead_letters},
    error::{FunctionError, FunctionResult},
    esm_router::{
        EsmRoute, parse_create_esm, parse_delete_esm, parse_get_esm, parse_list_esm,
        parse_update_esm,
    },
    plane_classify::{RouteMatch, match_route},
    policy_router::{PolicyRoute, parse_add_permission, parse_get_policy, parse_remove_permission},
    types::{
        CreateAliasRequest, CreateFunctionRequest, InvocationType, LogType, PublishVersionRequest,
        PutFunctionEventInvokeConfigRequest, TagResourceRequest, UpdateAliasRequest,
        UpdateFunctionCodeRequest, UpdateFunctionConfigurationRequest,
        UpdateFunctionEventInvokeConfigRequest,
    },
    validation::{
        CodeSource, FunctionTarget, Qualifier, function_arn, parse_function_target,
        parse_max_items, validate_alias_name, validate_code_source, validate_function_name,
        validate_role_arn,
    },
    wire::{
        LambdaHttpRequest, Query, X_AMZ_CLIENT_CONTEXT, X_AMZ_INVOCATION_TYPE, X_AMZ_LOG_TYPE,
        header_str, parse_body,
    },
};
use crate::{record::VersionRef, service::InvokeInput};
use contracts::{authz::Arn, iam_actions::lambda as action};
use http::{HeaderMap, Method};
use model::encoding::percent_decode_utf8;

pub const FUNCTIONS_PREFIX: &str = "/2015-03-31/functions";
pub(super) const EVENT_INVOKE_FUNCTIONS_PREFIX: &str = "/2019-09-25/functions";
pub(super) const TAGS_PREFIX: &str = "/2017-03-31/tags";

/// IAM checks that must all pass before a request executes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteAuthorization {
    pub action: &'static str,
    pub resource_arn: String,
    pub pass_role_arn: Option<String>,
    pub s3_code_arn: Option<String>,
    pub target_function_arn: Option<String>,
}

impl RouteAuthorization {
    pub(super) fn new(action: &'static str, resource_arn: String) -> Self {
        Self {
            action,
            resource_arn,
            pass_role_arn: None,
            s3_code_arn: None,
            target_function_arn: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListPage<M> {
    pub marker: Option<M>,
    pub max_items: usize,
}

/// Parsed Lambda operation.
pub enum LambdaRoute {
    CreateFunction {
        name: String,
        role: String,
        code_source: CodeSource,
        request: Box<CreateFunctionRequest>,
    },
    ListFunctions(ListPage<String>),
    GetFunction(FunctionTarget),
    GetFunctionConfiguration(FunctionTarget),
    UpdateFunctionCode {
        name: String,
        code_source: CodeSource,
        request: UpdateFunctionCodeRequest,
    },
    UpdateFunctionConfiguration {
        name: String,
        request: Box<UpdateFunctionConfigurationRequest>,
    },
    DeleteFunction(FunctionTarget),
    PublishVersion {
        name: String,
        request: PublishVersionRequest,
    },
    ListVersionsByFunction {
        name: String,
        page: ListPage<VersionRef>,
    },
    CreateAlias {
        name: String,
        request: CreateAliasRequest,
    },
    ListAliases {
        name: String,
        target: Option<VersionRef>,
        page: ListPage<String>,
    },
    GetAlias {
        name: String,
        alias: String,
    },
    UpdateAlias {
        name: String,
        alias: String,
        request: UpdateAliasRequest,
    },
    DeleteAlias {
        name: String,
        alias: String,
    },
    Invoke {
        target: FunctionTarget,
        input: InvokeInput,
    },
    TagResource {
        name: String,
        request: TagResourceRequest,
    },
    UntagResource {
        name: String,
        tag_keys: Vec<String>,
    },
    ListTags {
        name: String,
    },
    PutFunctionEventInvokeConfig {
        target: FunctionTarget,
        request: PutFunctionEventInvokeConfigRequest,
    },
    GetFunctionEventInvokeConfig(FunctionTarget),
    UpdateFunctionEventInvokeConfig {
        target: FunctionTarget,
        request: UpdateFunctionEventInvokeConfigRequest,
    },
    DeleteFunctionEventInvokeConfig(FunctionTarget),
    ListFunctionEventInvokeConfigs {
        name: String,
        page: ListPage<String>,
    },
    EventSourceMapping(EsmRoute),
    Policy(PolicyRoute),
    ListInvocations(crate::history::ListInvocationsRequest),
    GetInvocation(crate::history::GetInvocationRequest),
    ListDeadLetters(crate::dlq::ListDeadLettersRequest),
    RedriveDeadLetters(crate::dlq::RedriveDeadLettersRequest),
}

/// Request parsed by [`classify_request`], bound to the namespace it was classified for.
pub struct ClassifiedLambdaRequest {
    pub(super) request_id: String,
    pub(super) namespace: String,
    pub(super) body_len: usize,
    pub(super) authorization: RouteAuthorization,
    pub(super) route: LambdaRoute,
}

impl ClassifiedLambdaRequest {
    pub fn authorization(&self) -> &RouteAuthorization {
        &self.authorization
    }

    pub fn route(&self) -> &LambdaRoute {
        &self.route
    }
}

/// Normalize a Lambda REST path by stripping a single trailing slash.
pub(super) fn normalize_path(path: &str) -> &str {
    path.strip_suffix('/').unwrap_or(path)
}

/// Maximum HTTP body bytes allowed for the method and path before request parsing.
pub fn request_body_limit(method: &Method, path: &str, code: usize, invoke: usize) -> usize {
    match match_route(method, path, &HeaderMap::new()) {
        Ok(RouteMatch::CreateFunction | RouteMatch::UpdateFunctionCode(_)) => code,
        Ok(RouteMatch::Invoke(_)) => invoke,
        _ => 262_144,
    }
}

/// Resolve a request's operation, IAM action, and target ARN for a caller in `namespace`.
pub fn classify_request(
    req: &LambdaHttpRequest,
    region: &str,
    namespace: &str,
) -> FunctionResult<ClassifiedLambdaRequest> {
    let matched = match_route(&req.method, &req.path, &req.headers)?;
    let query = Query::parse(&req.query)?;
    let parser = RouteParser {
        req,
        query: &query,
        region,
        namespace,
    };
    let (authorization, route) = parser.parse_matched(matched)?;
    Ok(ClassifiedLambdaRequest {
        request_id: req.request_id.clone(),
        namespace: namespace.to_owned(),
        body_len: req.body.len(),
        authorization,
        route,
    })
}

type ParsedRoute = (RouteAuthorization, LambdaRoute);

fn s3_code_arn(source: &CodeSource) -> Option<String> {
    match source {
        CodeSource::ZipFile(_) => None,
        CodeSource::S3Object { bucket, key } => Some(Arn::s3_object(bucket, key).to_gamja_arn()),
    }
}

pub(super) fn unknown_operation() -> FunctionError {
    FunctionError::ResourceNotFound("Unknown Lambda API operation".into())
}

/// Split the path below `prefix` into decoded segments, or `None` outside `prefix`.
pub(super) fn decode_segments(path: &str, prefix: &str) -> FunctionResult<Option<Vec<String>>> {
    let Some(rest) = path.strip_prefix(prefix) else {
        return Ok(None);
    };
    if rest.is_empty() {
        return Ok(Some(Vec::new()));
    }
    let Some(rest) = rest.strip_prefix('/') else {
        return Ok(None);
    };
    let segments = rest
        .split('/')
        .map(|seg| percent_decode_utf8(seg).map_err(FunctionError::from))
        .collect::<FunctionResult<_>>()?;
    Ok(Some(segments))
}

struct RouteParser<'a> {
    req: &'a LambdaHttpRequest,
    query: &'a Query,
    region: &'a str,
    namespace: &'a str,
}

impl RouteParser<'_> {
    fn parse_matched(&self, matched: RouteMatch) -> FunctionResult<ParsedRoute> {
        match matched {
            RouteMatch::ListInvocations => {
                let body: crate::history::ListInvocationsRequest = parse_body(&self.req.body)?;
                validate_function_name(&body.function)?;
                let arn = self.arn(&body.function, None);
                Ok((
                    RouteAuthorization::new(action::LIST_INVOCATIONS, arn),
                    LambdaRoute::ListInvocations(body),
                ))
            }
            RouteMatch::GetInvocation => {
                let body: crate::history::GetInvocationRequest = parse_body(&self.req.body)?;
                validate_function_name(&body.function)?;
                let arn = self.arn(&body.function, None);
                Ok((
                    RouteAuthorization::new(action::GET_INVOCATION, arn),
                    LambdaRoute::GetInvocation(body),
                ))
            }
            RouteMatch::ListDeadLetters => {
                parse_list_dead_letters(self.req, self.region, self.namespace)
            }
            RouteMatch::RedriveDeadLetters => {
                parse_redrive_dead_letters(self.req, self.region, self.namespace)
            }
            RouteMatch::CreateFunction => self.create_function(),
            RouteMatch::ListFunctions => {
                if self.query.get("FunctionVersion")?.is_some() {
                    return Err(FunctionError::invalid(
                        "Listing all versions with 'FunctionVersion' is not supported; use ListVersionsByFunction",
                    ));
                }
                let page = self.page(|m| validate_function_name(m).map(|()| m.to_owned()))?;
                Ok((
                    RouteAuthorization::new(action::LIST_FUNCTIONS, self.arn("*", None)),
                    LambdaRoute::ListFunctions(page),
                ))
            }
            RouteMatch::GetFunction(name) => {
                self.qualified(action::GET_FUNCTION, &name, LambdaRoute::GetFunction)
            }
            RouteMatch::DeleteFunction(name) => {
                self.qualified(action::DELETE_FUNCTION, &name, LambdaRoute::DeleteFunction)
            }
            RouteMatch::GetFunctionConfiguration(name) => self.qualified(
                action::GET_FUNCTION_CONFIGURATION,
                &name,
                LambdaRoute::GetFunctionConfiguration,
            ),
            RouteMatch::UpdateFunctionConfiguration(name) => {
                let request: UpdateFunctionConfigurationRequest = parse_body(&self.req.body)?;
                if let Some(role) = &request.role {
                    validate_role_arn(role, self.namespace)?;
                }
                let role = request.role.clone();
                let (mut authz, route) =
                    self.unqualified(action::UPDATE_FUNCTION_CONFIGURATION, &name, |name| {
                        LambdaRoute::UpdateFunctionConfiguration {
                            name,
                            request: Box::new(request),
                        }
                    })?;
                authz.pass_role_arn = role;
                Ok((authz, route))
            }
            RouteMatch::UpdateFunctionCode(name) => self.update_function_code(&name),
            RouteMatch::PublishVersion(name) => {
                let request = parse_body(&self.req.body)?;
                self.unqualified(action::PUBLISH_VERSION, &name, |name| {
                    LambdaRoute::PublishVersion { name, request }
                })
            }
            RouteMatch::ListVersionsByFunction(name) => {
                let page = self.page(str::parse)?;
                self.unqualified(action::LIST_VERSIONS_BY_FUNCTION, &name, |name| {
                    LambdaRoute::ListVersionsByFunction { name, page }
                })
            }
            RouteMatch::Invoke(name) => {
                let input = self.invoke_input()?;
                self.qualified(action::INVOKE_FUNCTION, &name, |target| {
                    LambdaRoute::Invoke { target, input }
                })
            }
            RouteMatch::CreateAlias(name) => {
                let request = parse_body(&self.req.body)?;
                self.unqualified(action::CREATE_ALIAS, &name, |name| {
                    LambdaRoute::CreateAlias { name, request }
                })
            }
            RouteMatch::ListAliases(name) => {
                let target = self
                    .query
                    .get("FunctionVersion")?
                    .map(str::parse)
                    .transpose()?;
                let page = self.page(|m| validate_alias_name(m).map(|()| m.to_owned()))?;
                self.unqualified(action::LIST_ALIASES, &name, |name| {
                    LambdaRoute::ListAliases { name, target, page }
                })
            }
            RouteMatch::GetAlias { name, alias } => {
                validate_alias_name(&alias)?;
                self.unqualified(action::GET_ALIAS, &name, |name| LambdaRoute::GetAlias {
                    name,
                    alias,
                })
            }
            RouteMatch::UpdateAlias { name, alias } => {
                validate_alias_name(&alias)?;
                let request = parse_body(&self.req.body)?;
                self.unqualified(action::UPDATE_ALIAS, &name, |name| {
                    LambdaRoute::UpdateAlias {
                        name,
                        alias,
                        request,
                    }
                })
            }
            RouteMatch::DeleteAlias { name, alias } => {
                validate_alias_name(&alias)?;
                self.unqualified(action::DELETE_ALIAS, &name, |name| {
                    LambdaRoute::DeleteAlias { name, alias }
                })
            }
            RouteMatch::AddPermission(name) => {
                parse_add_permission(self.req, self.query, self.region, self.namespace, &name)
            }
            RouteMatch::GetPolicy(name) => {
                parse_get_policy(self.query, self.region, self.namespace, &name)
            }
            RouteMatch::RemovePermission { name, statement_id } => parse_remove_permission(
                self.query,
                self.region,
                self.namespace,
                &name,
                statement_id,
            ),
            RouteMatch::PutFunctionEventInvokeConfig(name) => {
                let request = parse_body(&self.req.body)?;
                self.qualified(action::PUT_FUNCTION_EVENT_INVOKE_CONFIG, &name, |target| {
                    LambdaRoute::PutFunctionEventInvokeConfig { target, request }
                })
            }
            RouteMatch::GetFunctionEventInvokeConfig(name) => self.qualified(
                action::GET_FUNCTION_EVENT_INVOKE_CONFIG,
                &name,
                LambdaRoute::GetFunctionEventInvokeConfig,
            ),
            RouteMatch::UpdateFunctionEventInvokeConfig(name) => {
                let request = parse_body(&self.req.body)?;
                self.qualified(
                    action::UPDATE_FUNCTION_EVENT_INVOKE_CONFIG,
                    &name,
                    |target| LambdaRoute::UpdateFunctionEventInvokeConfig { target, request },
                )
            }
            RouteMatch::DeleteFunctionEventInvokeConfig(name) => self.qualified(
                action::DELETE_FUNCTION_EVENT_INVOKE_CONFIG,
                &name,
                LambdaRoute::DeleteFunctionEventInvokeConfig,
            ),
            RouteMatch::ListFunctionEventInvokeConfigs(name) => {
                let page = self.page(|m| Qualifier::parse(m).map(|q| q.to_string()))?;
                self.unqualified(action::LIST_FUNCTION_EVENT_INVOKE_CONFIGS, &name, |name| {
                    LambdaRoute::ListFunctionEventInvokeConfigs { name, page }
                })
            }
            RouteMatch::CreateEventSourceMapping => {
                parse_create_esm(self.req, self.region, self.namespace)
            }
            RouteMatch::ListEventSourceMappings => {
                parse_list_esm(self.query, self.region, self.namespace)
            }
            RouteMatch::GetEventSourceMapping(uuid) => {
                parse_get_esm(self.region, self.namespace, uuid)
            }
            RouteMatch::UpdateEventSourceMapping(uuid) => {
                parse_update_esm(self.req, self.region, self.namespace, uuid)
            }
            RouteMatch::DeleteEventSourceMapping(uuid) => {
                parse_delete_esm(self.region, self.namespace, uuid)
            }
            RouteMatch::TagResource(arn) => {
                Self::require_tag_arn(&arn)?;
                let request = parse_body(&self.req.body)?;
                self.unqualified(action::TAG_RESOURCE, &arn, |name| {
                    LambdaRoute::TagResource { name, request }
                })
            }
            RouteMatch::UntagResource(arn) => {
                Self::require_tag_arn(&arn)?;
                let tag_keys: Vec<String> = self.query.all("tagKeys").map(str::to_owned).collect();
                if tag_keys.is_empty() {
                    return Err(FunctionError::invalid("'tagKeys' must not be empty"));
                }
                self.unqualified(action::UNTAG_RESOURCE, &arn, |name| {
                    LambdaRoute::UntagResource { name, tag_keys }
                })
            }
            RouteMatch::ListTags(arn) => {
                Self::require_tag_arn(&arn)?;
                self.unqualified(action::LIST_TAGS, &arn, |name| LambdaRoute::ListTags {
                    name,
                })
            }
        }
    }

    fn require_tag_arn(arn: &str) -> FunctionResult<()> {
        if !arn.starts_with("arn:") {
            return Err(FunctionError::invalid("Expected a Lambda function ARN"));
        }
        Ok(())
    }

    fn create_function(&self) -> FunctionResult<ParsedRoute> {
        let mut request: CreateFunctionRequest = parse_body(&self.req.body)?;
        let raw_name = request
            .function_name
            .as_deref()
            .ok_or_else(|| missing_member("functionName"))?;
        let role = request.role.clone().ok_or_else(|| missing_member("role"))?;
        validate_role_arn(&role, self.namespace)?;
        let code = request.code.take().ok_or_else(|| missing_member("code"))?;
        let code_source = validate_code_source(
            code.zip_file,
            code.s3_bucket,
            code.s3_key,
            code.s3_object_version,
        )?;
        let s3_arn = s3_code_arn(&code_source);
        let pass_role = role.clone();
        let raw_name = raw_name.to_owned();
        let (mut authz, route) = self.unqualified(action::CREATE_FUNCTION, &raw_name, |name| {
            LambdaRoute::CreateFunction {
                name,
                role,
                code_source,
                request: Box::new(request),
            }
        })?;
        authz.pass_role_arn = Some(pass_role);
        authz.s3_code_arn = s3_arn;
        Ok((authz, route))
    }

    fn update_function_code(&self, raw_name: &str) -> FunctionResult<ParsedRoute> {
        let mut request: UpdateFunctionCodeRequest = parse_body(&self.req.body)?;
        let code_source = validate_code_source(
            request.zip_file.take(),
            request.s3_bucket.take(),
            request.s3_key.take(),
            request.s3_object_version.take(),
        )?;
        let s3_arn = s3_code_arn(&code_source);
        let (mut authz, route) =
            self.unqualified(action::UPDATE_FUNCTION_CODE, raw_name, |name| {
                LambdaRoute::UpdateFunctionCode {
                    name,
                    code_source,
                    request,
                }
            })?;
        authz.s3_code_arn = s3_arn;
        Ok((authz, route))
    }

    fn invoke_input(&self) -> FunctionResult<InvokeInput> {
        let headers = &self.req.headers;
        if headers.contains_key(X_AMZ_CLIENT_CONTEXT) {
            return Err(FunctionError::invalid(
                "'X-Amz-Client-Context' is not supported",
            ));
        }
        let invocation_type = match header_str(headers, &X_AMZ_INVOCATION_TYPE)? {
            None => InvocationType::default(),
            Some(raw) => InvocationType::parse(raw).ok_or_else(|| {
                FunctionError::invalid(
                    "Value at 'invocationType' failed to satisfy constraint: Member must satisfy enum value set: [Event, RequestResponse, DryRun]",
                )
            })?,
        };
        let log_type = match header_str(headers, &X_AMZ_LOG_TYPE)? {
            None => LogType::default(),
            Some(raw) => LogType::parse(raw).ok_or_else(|| {
                FunctionError::invalid(
                    "Value at 'logType' failed to satisfy constraint: Member must satisfy enum value set: [None, Tail]",
                )
            })?,
        };
        Ok(InvokeInput {
            request_id: self.req.request_id.clone(),
            invocation_type,
            log_type,
            payload: self.req.body.clone(),
        })
    }

    fn arn(&self, name: &str, qualifier: Option<&Qualifier>) -> String {
        function_arn(
            self.region,
            self.namespace,
            name,
            qualifier.map(|q| q as &dyn std::fmt::Display),
        )
        .to_gamja_arn()
    }

    /// Route that accepts a qualifier, which then becomes part of the authorized ARN.
    fn qualified(
        &self,
        action: &'static str,
        raw_name: &str,
        build: impl FnOnce(FunctionTarget) -> LambdaRoute,
    ) -> FunctionResult<ParsedRoute> {
        let mut target = parse_function_target(raw_name, self.region, self.namespace)?;
        if let Some(raw) = self.query.get("Qualifier")? {
            let qualifier = Qualifier::parse(raw)?;
            if target.qualifier.as_ref().is_some_and(|q| *q != qualifier) {
                return Err(FunctionError::invalid(
                    "The derived qualifier from the function name does not match the specified qualifier.",
                ));
            }
            target.qualifier = Some(qualifier);
        }
        Ok((
            RouteAuthorization::new(action, self.arn(&target.name, target.qualifier.as_ref())),
            build(target),
        ))
    }

    /// Route on the function as a whole; qualified references are rejected.
    fn unqualified(
        &self,
        action: &'static str,
        raw_name: &str,
        build: impl FnOnce(String) -> LambdaRoute,
    ) -> FunctionResult<ParsedRoute> {
        let target = parse_function_target(raw_name, self.region, self.namespace)?;
        if target.qualifier.is_some() {
            return Err(FunctionError::invalid(
                "This operation does not accept a function version or alias",
            ));
        }
        Ok((
            RouteAuthorization::new(action, self.arn(&target.name, None)),
            build(target.name),
        ))
    }

    fn page<M>(
        &self,
        parse: impl FnOnce(&str) -> FunctionResult<M>,
    ) -> FunctionResult<ListPage<M>> {
        let marker = self.query.get("Marker")?.map(parse).transpose()?;
        let max_items = parse_max_items(self.query.get("MaxItems")?)?;
        Ok(ListPage { marker, max_items })
    }
}

pub(crate) fn missing_member(member: &str) -> FunctionError {
    FunctionError::invalid(format!(
        "1 validation error detected: Value null at '{member}' failed to satisfy constraint: Member must not be null"
    ))
}
