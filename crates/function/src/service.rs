//! Function lifecycle orchestration over the metadata, bundle, and runtime ports.
//!
//! Bundle ownership is 1:1. Each function or version record owns the blob
//! `code/{namespace}/{function_name}/{revision_id}`, so publishing copies the `$LATEST` bundle and
//! deleting a record frees exactly its own blob. Bundles are written before the metadata that
//! references them and removed only once nothing does, so a crash can leave an unreferenced blob
//! but never a record whose code is missing.

mod alias;
mod cleanup;
mod dlq;
mod esm;
mod event_invoke_config;
mod events;
mod invoke;
mod policy;
mod version;

pub use dlq::{FailureRouteOutcome, RecordInvocationInput};
pub use event_invoke_config::EffectiveEventInvokeConfig;
pub use events::{EsmBatchTracer, EsmEventInput, InvocationEventInput, TraceFailure};
pub use invoke::{AsyncExecutionResult, InvokeInput, InvokeOutput, ResolvedAsyncTarget};

use crate::{
    aws::{
        error::{FunctionError, FunctionResult},
        router::{ListPage, missing_member},
        types::{
            CreateFunctionRequest, Environment, FunctionCodeLocation, FunctionConfiguration,
            FunctionState, GetFunctionResponse, LastUpdateStatus, ListFunctionsResponse,
            ListTagsResponse, PackageType, TagResourceRequest, UpdateFunctionCodeRequest,
            UpdateFunctionConfigurationRequest,
        },
        validation::{
            CodeSource, DEFAULT_MEMORY_MB, DEFAULT_TIMEOUT_SECS, FunctionTarget, MAX_ZIP_BYTES,
            Qualifier, decode_zip_file, function_arn, parse_handler, parse_runtime,
            validate_description, validate_environment, validate_memory, validate_tags,
            validate_timeout, validate_zip_bytes,
        },
    },
    ports::{
        AsyncInvocationQueue, CleanupIntent, CodeBundleStore, FunctionMetadataStore,
        FunctionRuntime, RuntimePolicyConfig, S3CodeFetcher,
    },
    record::{
        CodeArtifact, CodeUpdate, ConfigurationUpdate, FunctionRecord, FunctionSettings,
        FunctionVersionRecord, VersionRef, code_blob_key,
    },
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::Bytes;
use contracts::stack_rpc::{function::CodeBinding, mutation::MutationContext};
use model::time::{format_rfc3339_utc, now_ms};
use std::{collections::BTreeMap, fmt, sync::Arc};

/// Attempts at an optimistic commit, or a read racing one, before giving up.
const COMMIT_ATTEMPTS: usize = 8;
/// Attempts at deleting unreferenced bundles.
const RECLAIM_ATTEMPTS: usize = 3;

/// AWS Lambda operations for functions in one region.
pub struct FunctionService<M, C, R> {
    metadata: Arc<M>,
    bundles: C,
    runtime: R,
    async_queue: Arc<dyn AsyncInvocationQueue>,
    invocation_writer: crate::invocations::BoundedInvocationWriter,
    event_publisher: Arc<dyn contracts::events::TraceEventPublisher>,
    metrics: Arc<crate::metrics::FunctionMetrics>,
    policy: RuntimePolicyConfig,
    region: String,
    cleanup_cursor: tokio::sync::Mutex<Option<String>>,
}

/// Code and settings of `$LATEST` or one published version.
#[derive(Clone)]
pub(crate) struct FunctionSnapshot {
    version: VersionRef,
    pub(crate) instance_id: String,
    pub(crate) settings: FunctionSettings,
    code: CodeArtifact,
    revision_id: String,
    last_modified_ms: u64,
}

impl From<FunctionRecord> for FunctionSnapshot {
    fn from(r: FunctionRecord) -> Self {
        Self {
            version: VersionRef::Latest,
            instance_id: r.instance_id,
            settings: r.settings,
            code: r.code,
            revision_id: r.revision_id,
            last_modified_ms: r.last_modified_ms,
        }
    }
}

impl From<FunctionVersionRecord> for FunctionSnapshot {
    fn from(r: FunctionVersionRecord) -> Self {
        Self {
            version: VersionRef::Published(r.version),
            instance_id: r.function_instance_id,
            settings: r.settings,
            code: r.code,
            revision_id: r.revision_id,
            last_modified_ms: r.last_modified_ms,
        }
    }
}

impl<M, C, R> FunctionService<M, C, R>
where
    M: FunctionMetadataStore,
    C: CodeBundleStore,
    R: FunctionRuntime,
{
    pub fn new(
        region: impl Into<String>,
        policy: RuntimePolicyConfig,
        metadata: M,
        bundles: C,
        runtime: R,
        async_queue: Arc<dyn AsyncInvocationQueue>,
    ) -> model::Result<Self> {
        policy.validate()?;
        let metadata = Arc::new(metadata);
        let metrics = Arc::new(crate::metrics::FunctionMetrics::new());
        let invocation_writer = crate::invocations::BoundedInvocationWriter::new(
            Arc::clone(&metadata) as Arc<dyn crate::invocations::InvocationRecordStore>,
            crate::invocations::DEFAULT_INVOCATION_WRITER_CAPACITY,
            crate::invocations::DEFAULT_INVOCATION_RECORD_TTL_SECS,
            Arc::clone(&metrics),
        );
        Ok(Self {
            metadata,
            bundles,
            runtime,
            async_queue,
            invocation_writer,
            event_publisher: Arc::new(contracts::events::NoopTraceEventPublisher),
            metrics,
            policy,
            region: region.into(),
            cleanup_cursor: Default::default(),
        })
    }

    pub fn region(&self) -> &str {
        &self.region
    }

    pub fn policy(&self) -> &RuntimePolicyConfig {
        &self.policy
    }

    pub fn runtime(&self) -> &R {
        &self.runtime
    }

    pub fn async_queue(&self) -> &Arc<dyn AsyncInvocationQueue> {
        &self.async_queue
    }

    async fn prepare_create(
        &self,
        ns: &str,
        name: String,
        role_arn: String,
        request: CreateFunctionRequest,
        code: CodeFetch<'_>,
    ) -> FunctionResult<FunctionRecord> {
        let PackageType::Zip = request.package_type;
        let settings = FunctionSettings {
            runtime: parse_runtime(
                request
                    .runtime
                    .as_deref()
                    .ok_or_else(|| missing_member("runtime"))?,
            )?,
            role_arn,
            handler: request.handler.ok_or_else(|| missing_member("handler"))?,
            description: request.description.unwrap_or_default(),
            memory_mb: request.memory_size.unwrap_or(DEFAULT_MEMORY_MB),
            timeout_secs: request.timeout.unwrap_or(DEFAULT_TIMEOUT_SECS),
            environment: request.environment.unwrap_or_default().variables,
            architecture: match request.architectures.as_deref() {
                None => Default::default(),
                Some([architecture]) => *architecture,
                Some(_) => {
                    return Err(FunctionError::invalid(
                        "'Architectures' must contain exactly one value",
                    ));
                }
            },
        };
        self.validate_settings(&settings)?;
        let tags = request.tags.unwrap_or_default();
        validate_tags(&tags)?;
        let ((), bundle) = load_code_bytes(ns, code, async {
            if self.metadata.get_function(ns, &name).await?.is_some() {
                return Err(FunctionError::ResourceConflict(format!(
                    "Function already exist: {name}"
                )));
            }
            Ok(())
        })
        .await?;

        let revision_id = crate::new_uuid_v4()?;
        let instance_id = crate::new_uuid_v4()?;
        let mut record = FunctionRecord {
            code: CodeArtifact {
                blob_key: code_blob_key(ns, &name, &revision_id),
                sha256_base64: String::new(),
                code_size: 0,
            },
            namespace: ns.to_owned(),
            name: name.clone(),
            settings,
            tags: BTreeMap::new(),
            revision_id,
            last_modified_ms: now_ms(),
            last_version: 0,
            published_revision_id: None,
            instance_id,
        };
        record.apply_tags(tags)?;
        record.code = self.store_bundle(record.code.blob_key, bundle).await?;
        Ok(record)
    }

    pub(crate) async fn create_function(
        &self,
        ns: &str,
        name: String,
        role_arn: String,
        code_source: CodeSource,
        request: CreateFunctionRequest,
        s3_fetcher: Option<&dyn S3CodeFetcher>,
    ) -> FunctionResult<FunctionConfiguration> {
        let publish = request.publish;
        let record = self
            .prepare_create(
                ns,
                name.clone(),
                role_arn,
                request,
                CodeFetch {
                    source: code_source,
                    s3_fetcher,
                    expected_sha256: None,
                },
            )
            .await?;
        let blob_key = record.code.blob_key.clone();
        let created = self.metadata.create_function(record.clone()).await;
        self.discard_if_rejected(created, blob_key).await?;
        if publish {
            return self.publish_committed(&record).await;
        }
        Ok(self.configuration(ns, &name, None, record.into()))
    }

    /// Project only the authorized parent row. No tag or code lookup by name.
    pub fn observe_stack(
        &self,
        read: &contracts::stack_rpc::function::Observe,
        row: contracts::stack_rpc::function::LiveRow,
    ) -> FunctionResult<contracts::stack_rpc::function::Observation<FunctionConfiguration>> {
        let conflict =
            || FunctionError::ResourceConflict("inconsistent Function observation".into());
        let record: FunctionRecord = serde_json::from_str(&row.payload).map_err(|_| conflict())?;
        if record.namespace != read.target.account
            || record.name != read.name
            || record.instance_id != row.instance_id
            || record.revision_id != row.revision_id
        {
            return Err(conflict());
        }
        Ok(contracts::stack_rpc::function::Observation {
            target: read.target.clone(),
            logical: read.logical.clone(),
            instance_id: row.instance_id,
            configuration: self.configuration(
                &read.target.account,
                &read.name,
                None,
                record.into(),
            ),
        })
    }

    pub(crate) async fn get_function(
        &self,
        ns: &str,
        target: &FunctionTarget,
    ) -> FunctionResult<GetFunctionResponse> {
        let configuration = self.get_function_configuration(ns, target).await?;
        Ok(GetFunctionResponse {
            configuration,
            code: FunctionCodeLocation {
                repository_type: "S3",
                location: None,
            },
            tags: self.metadata.list_tags(ns, &target.name).await?,
        })
    }

    pub(crate) async fn get_function_configuration(
        &self,
        ns: &str,
        target: &FunctionTarget,
    ) -> FunctionResult<FunctionConfiguration> {
        let snapshot = self.resolve(ns, target).await?;
        let qualifier = target.qualifier.as_ref().map(|q| q as &dyn fmt::Display);
        Ok(self.configuration(ns, &target.name, qualifier, snapshot))
    }

    pub(crate) async fn list_functions(
        &self,
        ns: &str,
        page: ListPage<String>,
    ) -> FunctionResult<ListFunctionsResponse> {
        let found = self
            .metadata
            .list_functions(ns, page.marker.as_deref(), page.max_items)
            .await?;
        let next_marker = next_marker(found.has_more, found.items.last(), |f| f.name.clone());
        Ok(ListFunctionsResponse {
            functions: found
                .items
                .into_iter()
                .map(|record| {
                    let name = record.name.clone();
                    self.configuration(ns, &name, None, record.into())
                })
                .collect(),
            next_marker,
        })
    }

    pub(crate) async fn update_function_code(
        &self,
        ns: &str,
        name: &str,
        code_source: CodeSource,
        request: UpdateFunctionCodeRequest,
        s3_fetcher: Option<&dyn S3CodeFetcher>,
    ) -> FunctionResult<FunctionConfiguration> {
        let expected = request.revision_id.as_deref();
        let (_, update) = self
            .prepare_code_update(ns, name, expected, code_source, s3_fetcher, None)
            .await?;
        let blob_key = update.code.blob_key.clone();
        let committed = self.commit_code(ns, name, expected, update).await;
        let (record, replaced) = self.discard_if_rejected(committed, blob_key).await?;
        self.try_cleanup(&CleanupIntent {
            id: record.revision_id.clone(),
            namespace: ns.to_owned(),
            function_name: name.to_owned(),
            deleted_blob_keys: vec![replaced],
            versions: Vec::new(),
            deleted_instance_id: None,
            deleted_invocation_partition: None,
        })
        .await;
        if request.publish {
            return self.publish_committed(&record).await;
        }
        Ok(self.configuration(ns, name, None, record.into()))
    }

    async fn prepare_code_update(
        &self,
        ns: &str,
        name: &str,
        expected: Option<&str>,
        source: CodeSource,
        s3_fetcher: Option<&dyn S3CodeFetcher>,
        expected_sha256: Option<&str>,
    ) -> FunctionResult<(FunctionRecord, CodeUpdate)> {
        let (record, bundle) = load_code_bytes(
            ns,
            CodeFetch {
                source,
                s3_fetcher,
                expected_sha256,
            },
            self.load_at_revision(ns, name, expected),
        )
        .await?;
        let revision_id = crate::new_uuid_v4()?;
        let code = self
            .store_bundle(code_blob_key(ns, name, &revision_id), bundle)
            .await?;
        Ok((
            record,
            CodeUpdate {
                code,
                revision_id,
                last_modified_ms: now_ms(),
            },
        ))
    }

    /// Swap in new code, returning the updated record and the blob key it stopped referencing.
    async fn commit_code(
        &self,
        ns: &str,
        name: &str,
        expected: Option<&str>,
        update: CodeUpdate,
    ) -> FunctionResult<(FunctionRecord, String)> {
        for _ in 0..COMMIT_ATTEMPTS {
            let current = self.load_at_revision(ns, name, expected).await?;
            match self
                .metadata
                .update_function_code(ns, name, update.clone(), &current.revision_id)
                .await
            {
                Ok(record) => return Ok((record, current.code.blob_key)),
                Err(FunctionError::PreconditionFailed(_)) if expected.is_none() => {}
                Err(error) => return Err(error),
            }
        }
        Err(update_in_progress(name))
    }

    fn configuration_update(
        &self,
        old: FunctionSettings,
        request: &UpdateFunctionConfigurationRequest,
        runtime: Option<crate::aws::types::SupportedRuntime>,
    ) -> FunctionResult<(ConfigurationUpdate, bool)> {
        let old_role_arn = old.role_arn.clone();
        let settings = FunctionSettings {
            runtime: runtime.unwrap_or(old.runtime),
            role_arn: request.role.clone().unwrap_or(old.role_arn),
            handler: request.handler.clone().unwrap_or(old.handler),
            description: request.description.clone().unwrap_or(old.description),
            memory_mb: request.memory_size.unwrap_or(old.memory_mb),
            timeout_secs: request.timeout.unwrap_or(old.timeout_secs),
            environment: request
                .environment
                .clone()
                .map_or(old.environment, |env| env.variables),
            architecture: old.architecture,
        };
        let role_changed = settings.role_arn != old_role_arn;
        self.validate_settings(&settings)?;
        let update = ConfigurationUpdate {
            settings,
            revision_id: crate::new_uuid_v4()?,
            last_modified_ms: now_ms(),
        };
        Ok((update, role_changed))
    }

    pub(crate) async fn update_function_configuration(
        &self,
        ns: &str,
        name: &str,
        request: UpdateFunctionConfigurationRequest,
    ) -> FunctionResult<FunctionConfiguration> {
        let runtime = request.runtime.as_deref().map(parse_runtime).transpose()?;
        let expected = request.revision_id.as_deref();
        for _ in 0..COMMIT_ATTEMPTS {
            let current = self.load_at_revision(ns, name, expected).await?;
            let (update, role_changed) =
                self.configuration_update(current.settings, &request, runtime)?;
            match self
                .metadata
                .update_function_configuration(ns, name, update, &current.revision_id)
                .await
            {
                Ok(record) => {
                    if role_changed {
                        self.runtime.invalidate_credentials(ns, name).await;
                    }
                    return Ok(self.configuration(ns, name, None, record.into()));
                }
                Err(FunctionError::PreconditionFailed(_)) if expected.is_none() => {}
                Err(error) => return Err(error),
            }
        }
        Err(update_in_progress(name))
    }

    pub(crate) async fn delete_function(
        &self,
        ns: &str,
        target: &FunctionTarget,
    ) -> FunctionResult<()> {
        let version = match &target.qualifier {
            None => None,
            Some(Qualifier::Version(VersionRef::Published(version))) => Some(*version),
            Some(Qualifier::Version(VersionRef::Latest)) => {
                return Err(FunctionError::invalid(
                    "$LATEST version cannot be deleted without deleting the function.",
                ));
            }
            Some(Qualifier::Alias(_)) => {
                return Err(FunctionError::invalid(
                    "Deletion of aliases is not currently supported. Use DeleteAlias.",
                ));
            }
        };
        let _delete_guard = if version.is_none() {
            Some(self.invocation_writer.begin_delete(ns, &target.name).await)
        } else {
            None
        };
        let deleted = self
            .metadata
            .delete_function(ns, &target.name, version)
            .await?;
        if version.is_none() {
            self.runtime.invalidate_credentials(ns, &target.name).await;
            self.disable_esms_for_deleted_function(ns, &target.name)
                .await;
        }
        self.try_cleanup(&deleted).await;
        Ok(())
    }

    pub(crate) async fn tag_resource(
        &self,
        ns: &str,
        name: &str,
        request: TagResourceRequest,
    ) -> FunctionResult<()> {
        let tags = request.tags.ok_or_else(|| missing_member("tags"))?;
        validate_tags(&tags)?;
        self.metadata.tag_resource(ns, name, tags).await
    }

    pub(crate) async fn untag_resource(
        &self,
        ns: &str,
        name: &str,
        tag_keys: &[String],
    ) -> FunctionResult<()> {
        self.metadata.untag_resource(ns, name, tag_keys).await
    }

    pub(crate) async fn list_tags(&self, ns: &str, name: &str) -> FunctionResult<ListTagsResponse> {
        Ok(ListTagsResponse {
            tags: self.metadata.list_tags(ns, name).await?,
        })
    }

    async fn load(&self, ns: &str, name: &str) -> FunctionResult<FunctionRecord> {
        self.metadata
            .get_function(ns, name)
            .await?
            .ok_or_else(|| self.not_found(ns, name, None))
    }

    async fn load_at_revision(
        &self,
        ns: &str,
        name: &str,
        expected: Option<&str>,
    ) -> FunctionResult<FunctionRecord> {
        let record = self.load(ns, name).await?;
        if let Some(expected) = expected {
            record.check_revision(expected)?;
        }
        Ok(record)
    }

    /// Resolve an optional version or alias qualifier to the code and settings it selects.
    async fn resolve(&self, ns: &str, target: &FunctionTarget) -> FunctionResult<FunctionSnapshot> {
        let name = &target.name;
        let version = match &target.qualifier {
            None => VersionRef::Latest,
            Some(Qualifier::Version(version)) => *version,
            Some(Qualifier::Alias(alias)) => self.load_alias(ns, name, alias).await?.target,
        };
        match version {
            VersionRef::Latest => Ok(self.load(ns, name).await?.into()),
            VersionRef::Published(number) => self
                .metadata
                .get_version(ns, name, number)
                .await?
                .map(Into::into)
                .ok_or_else(|| self.not_found(ns, name, Some(&version))),
        }
    }

    fn not_found(
        &self,
        ns: &str,
        name: &str,
        qualifier: Option<&dyn fmt::Display>,
    ) -> FunctionError {
        FunctionError::ResourceNotFound(format!(
            "Function not found: {}",
            function_arn(&self.region, ns, name, qualifier).to_aws_arn()
        ))
    }

    fn validate_settings(&self, settings: &FunctionSettings) -> FunctionResult<()> {
        parse_handler(&settings.handler)?;
        validate_description(&settings.description)?;
        validate_memory(settings.memory_mb, &self.policy)?;
        validate_timeout(settings.timeout_secs, &self.policy)?;
        validate_environment(&settings.environment)
    }

    async fn store_bundle(&self, blob_key: String, bundle: Bytes) -> FunctionResult<CodeArtifact> {
        let meta = self.bundles.put_bundle(&blob_key, bundle).await?;
        Ok(CodeArtifact {
            blob_key,
            sha256_base64: meta.sha256_base64,
            code_size: meta.code_size,
        })
    }

    fn configuration(
        &self,
        ns: &str,
        name: &str,
        qualifier: Option<&dyn fmt::Display>,
        snapshot: FunctionSnapshot,
    ) -> FunctionConfiguration {
        let settings = snapshot.settings;
        FunctionConfiguration {
            function_name: name.to_owned(),
            function_arn: function_arn(&self.region, ns, name, qualifier).to_aws_arn(),
            runtime: settings.runtime,
            role: settings.role_arn,
            handler: settings.handler,
            code_size: snapshot.code.code_size,
            description: settings.description,
            timeout: settings.timeout_secs,
            memory_size: settings.memory_mb,
            last_modified: format_last_modified(snapshot.last_modified_ms),
            code_sha256: snapshot.code.sha256_base64,
            version: snapshot.version.to_string(),
            environment: (!settings.environment.is_empty()).then_some(Environment {
                variables: settings.environment,
            }),
            revision_id: snapshot.revision_id,
            state: FunctionState::Active,
            last_update_status: LastUpdateStatus::Successful,
            package_type: PackageType::Zip,
            architectures: [settings.architecture],
        }
    }
}

fn next_marker<T>(has_more: bool, last: Option<&T>, key: impl Fn(&T) -> String) -> Option<String> {
    last.filter(|_| has_more).map(key)
}

fn update_in_progress(name: &str) -> FunctionError {
    FunctionError::ResourceConflict(format!(
        "The operation cannot be performed at this time. An update is in progress for resource: {name}"
    ))
}

/// Lambda timestamp format, e.g. `2026-12-08T03:39:38.123+0000`.
fn format_last_modified(unix_ms: u64) -> String {
    let utc = format_rfc3339_utc(unix_ms / 1_000);
    format!("{}.{:03}+0000", utc.trim_end_matches('Z'), unix_ms % 1_000)
}

struct CodeFetch<'a> {
    source: CodeSource,
    s3_fetcher: Option<&'a dyn S3CodeFetcher>,
    expected_sha256: Option<&'a str>,
}

/// Preserve inline validation order and reject a stale target before
/// downloading an object or staging either kind of bundle.
async fn load_code_bytes<T>(
    ns: &str,
    code: CodeFetch<'_>,
    target: impl Future<Output = FunctionResult<T>>,
) -> FunctionResult<(T, Bytes)> {
    match code.source {
        CodeSource::ZipFile(encoded) => {
            let bytes = decode_zip_file(encoded)?;
            Ok((target.await?, bytes))
        }
        CodeSource::S3Object { bucket, key } => Ok((
            target.await?,
            fetch_s3_code(ns, &bucket, &key, code.s3_fetcher, code.expected_sha256).await?,
        )),
    }
}

async fn fetch_s3_code(
    ns: &str,
    bucket: &str,
    key: &str,
    fetcher: Option<&dyn S3CodeFetcher>,
    expected: Option<&str>,
) -> FunctionResult<Bytes> {
    let fetcher = fetcher.ok_or_else(|| {
        FunctionError::invalid(
            "S3 code loading is not available: internal S3 gateway endpoint is not configured",
        )
    })?;
    let bytes = validate_zip_bytes(fetcher.fetch_zip(ns, bucket, key, MAX_ZIP_BYTES).await?)?;
    if let Some(expected) = expected
        && STANDARD.encode(model::crypto::sha256(&bytes)) != expected
    {
        return Err(FunctionError::PreconditionFailed(
            "S3 code does not match CodeSha256. Replan the deployment.".into(),
        ));
    }
    Ok(bytes)
}

impl<C: CodeBundleStore, R: FunctionRuntime>
    FunctionService<crate::store::PlatformFunctionMetadataStore, C, R>
{
    /// Planning never stages code or invokes the publication owner.
    pub async fn inspect_stack_code(
        &self,
        request: crate::aws::router::ClassifiedLambdaRequest,
        context: &MutationContext,
        fetcher: Option<&dyn S3CodeFetcher>,
    ) -> FunctionResult<String> {
        use crate::aws::router::LambdaRoute;
        let route = request.into_stack_route(self.policy(), context)?;
        let source = match route {
            LambdaRoute::CreateFunction { code_source, .. }
            | LambdaRoute::UpdateFunctionCode { code_source, .. } => code_source,
            _ => return Err(FunctionError::invalid("expected Function code")),
        };
        let CodeSource::S3Object { bucket, key } = source else {
            return Err(FunctionError::invalid("expected S3 code"));
        };
        let bytes = fetch_s3_code(&context.target.account, &bucket, &key, fetcher, None).await?;
        Ok(STANDARD.encode(model::crypto::sha256(&bytes)))
    }

    /// Use the same request validators, bundle store and deletion inventory as
    /// ordinary Lambda. Only the guarded publication can expose the parent.
    pub async fn publish_stack<F, Fut>(
        &self,
        request: crate::aws::router::ClassifiedLambdaRequest,
        context: &MutationContext,
        fetcher: Option<&dyn S3CodeFetcher>,
        publish: F,
    ) -> FunctionResult<String>
    where
        F: FnOnce(contracts::stack_rpc::function::Projection) -> Fut,
        Fut: Future<Output = FunctionResult<String>>,
    {
        use crate::aws::router::LambdaRoute;
        use contracts::stack_rpc::mutation::Action;
        let ns = &context.target.account;
        let name = &context.name;
        let revision = context.dependencies.get("RevisionId").map(String::as_str);
        let expected = match &context.action {
            Action::Create => None,
            Action::Update(id) | Action::Delete(id) => Some((
                id.as_str(),
                revision.ok_or_else(|| FunctionError::invalid("missing RevisionId"))?,
            )),
            _ => return Err(FunctionError::invalid("invalid stack operation")),
        };
        let mut before = None;
        let mut code = false;
        let mut delete_guard = None;
        let expected_sha256 = match context.function_code()? {
            CodeBinding::InlineOrAbsent => None,
            CodeBinding::Pinned(digest) => Some(digest),
            CodeBinding::Inspect => {
                return Err(FunctionError::invalid("cannot publish an inspection"));
            }
        };
        let next = match request.into_stack_route(self.policy(), context)? {
            LambdaRoute::CreateFunction {
                name: n,
                role,
                code_source: src,
                request,
            } => Some(
                self.prepare_create(
                    ns,
                    n,
                    role,
                    *request,
                    CodeFetch {
                        source: src,
                        s3_fetcher: fetcher,
                        expected_sha256,
                    },
                )
                .await?,
            ),
            LambdaRoute::UpdateFunctionCode { code_source, .. } => {
                let (mut record, update) = self
                    .prepare_code_update(ns, name, revision, code_source, fetcher, expected_sha256)
                    .await?;
                before = Some(record.clone());
                record.apply_code(update);
                code = true;
                Some(record)
            }
            LambdaRoute::UpdateFunctionConfiguration { name: n, request }
                if &n == name
                    && request.revision_id.as_deref() == revision
                    && matches!(context.action, Action::Update(_)) =>
            {
                let mut record = self.load_at_revision(ns, name, revision).await?;
                before = Some(record.clone());
                let runtime = request.runtime.as_deref().map(parse_runtime).transpose()?;
                let (update, _) =
                    self.configuration_update(record.settings.clone(), &request, runtime)?;
                record.apply_configuration(update);
                Some(record)
            }
            LambdaRoute::DeleteFunction(target)
                if &target.name == name
                    && target.qualifier.is_none()
                    && matches!(context.action, Action::Delete(_)) =>
            {
                delete_guard = Some(self.invocation_writer.begin_delete(ns, name).await);
                None
            }
            _ => {
                return Err(FunctionError::invalid(
                    "unsupported signed Function operation",
                ));
            }
        };
        let staged = next
            .as_ref()
            .filter(|_| code || before.is_none())
            .map(|r| r.code.blob_key.clone());
        let image = self
            .metadata
            .stack_plan(ns, name, expected, before, next, code)
            .await;
        if image.is_err()
            && let Some(blob) = &staged
        {
            // No publication was attempted, even if the planning read was ambiguous.
            self.reclaim(std::slice::from_ref(blob)).await;
        }
        let image = image?;
        // Mapping creation replaces the parent etag. Check after planning so a
        // concurrent addition also invalidates the publication CAS.
        if delete_guard.is_some() {
            use crate::ports::{EsmListQuery, EventSourceMappingStore};
            let mappings = self
                .metadata
                .list_event_source_mappings(EsmListQuery {
                    namespace: ns,
                    function_name: Some(name),
                    function_arn: None,
                    event_source_arn: None,
                    marker: None,
                    max_items: 1,
                })
                .await?;
            if mappings.has_more || !mappings.items.is_empty() {
                return Err(FunctionError::invalid(
                    "stack deletion requires a function without event source mappings",
                ));
            }
        }
        let result = publish(image).await;
        let id = match staged {
            Some(blob) => self.discard_if_rejected(result, blob).await?,
            None => result?,
        };
        self.runtime.invalidate_credentials(ns, name).await;
        Ok(id)
    }
}
