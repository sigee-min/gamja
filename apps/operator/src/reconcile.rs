//! Shared Kubernetes reconciliation primitives for `GamjaStack` and `GamjaPreview`.

use crate::{
    ControllerContext, IdentityError,
    secret_resolver::{Checkpoint, Failure, Resolver, Version},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use futures_util::{FutureExt, Stream, StreamExt, stream};
use http::{Request, StatusCode};
use k8s_openapi::{
    ByteString,
    api::core::v1::{ConfigMap, Event, Secret},
    apimachinery::pkg::apis::meta::v1::OwnerReference,
    jiff::Timestamp,
};
use kube::{
    Api, Resource, ResourceExt,
    api::{DeleteParams, DynamicObject, Patch, PatchParams, PostParams, Preconditions},
    core::{ApiResource, GroupVersionKind, PartialObjectMeta},
};
use kube_runtime::{
    Config, Controller, Predicate, WatchStreamExt,
    controller::Action,
    predicates,
    reflector::{self, ObjectRef, store::Writer},
    watcher::{self, Event as WatchEvent},
};
use serde_json::{Value, json};
use stack::{
    deploy::DeployError,
    engine::{ChangeAction, DriverError, EngineError, StateError},
    spec::SecretRef,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    pin::Pin,
    sync::Arc,
    time::Duration,
};
use tokio::sync::{mpsc, watch};
use tokio_stream::wrappers::UnboundedReceiverStream;
use transport::public_client::{PublicApiError, PublicClient, ServiceId};

pub const GROUP: &str = "stack.gamja.io";
pub const VERSION: &str = "v1alpha1";
pub const FINALIZER: &str = "stack.gamja.io/cleanup";
pub const INVALID: &str = "ValidationFailed";
pub const SECRET: &str = "SecretResolveFailed";
pub const API: &str = "KubernetesError";
pub const DENIED: &str = "AccessDenied";
pub const FOREIGN: &str = "ManagedElsewhere";
pub const PLAN: &str = "PlanError";
pub const APPLY: &str = "ApplyFailed";
pub const READY: &str = "Reconciled";
pub const EXPIRED: &str = "Expired";
pub const ROLE_ARN_REQUIRED: &str = "RoleArnRequired";
pub const NAMESPACE_NOT_ENROLLED: &str = "NamespaceNotEnrolled";
pub const STACK_BUSY: &str = "StackBusy";
pub const APPLYING: &str = "Applying";
pub const DRIFTED: &str = "Drifted";
pub const MAIN_DEPLOYMENT_MISSING: &str = "MainDeploymentMissing";

pub type Journal = BTreeMap<String, Option<Version>>;

/// Typed reconcile failure carrying a stable Kubernetes condition reason and sanitized message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReconcileError {
    pub reason: &'static str,
    pub message: String,
}

impl ReconcileError {
    pub fn new(reason: &'static str, message: impl Into<String>) -> Self {
        Self {
            reason,
            message: message.into(),
        }
    }

    pub fn from_reason(reason: &'static str) -> Self {
        Self {
            reason,
            message: reason.to_owned(),
        }
    }
}

impl From<&'static str> for ReconcileError {
    fn from(reason: &'static str) -> Self {
        Self::from_reason(reason)
    }
}

pub fn api_resource(kind: &'static str) -> ApiResource {
    ApiResource::from_gvk(&GroupVersionKind::gvk(GROUP, VERSION, kind))
}

pub fn manager_id(cluster: &str, ns: &str, name: &str) -> String {
    format!("operator:{cluster}/{ns}/{name}")
}

/// Parse an operator manager coordinate `"operator:{cluster}/{ns}/{name}"`.
pub fn parse_operator_manager(manager: &str) -> Option<(&str, &str, &str)> {
    let rest = manager.strip_prefix("operator:")?;
    let mut parts = rest.split('/');
    let cluster = parts.next()?;
    let ns = parts.next()?;
    let name = parts.next()?;
    if parts.next().is_some() || cluster.is_empty() || ns.is_empty() || name.is_empty() {
        return None;
    }
    Some((cluster, ns, name))
}

/// Validate a stack role ARN and optional explicit account, returning `(role_arn, account)`.
pub fn validate_role_arn(
    role_arn: Option<&str>,
    account: Option<&str>,
) -> Result<(String, String), &'static str> {
    let role = role_arn
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or(ROLE_ARN_REQUIRED)?;
    let (namespace, _) = contracts::authz::canonical_role_key(role).map_err(|_| INVALID)?;
    if account.is_some_and(|a| a != namespace) {
        return Err(INVALID);
    }
    Ok((role.to_owned(), namespace))
}

/// Acquire namespace-scoped Web-Identity STS credentials and build a signed `PublicClient`.
pub async fn build_public_client(
    ctx: &ControllerContext,
    ns: &str,
    role: &str,
) -> Result<Arc<PublicClient>, &'static str> {
    ctx.credentials
        .credentials_for(ns, role)
        .await
        .map_err(|e| match e {
            IdentityError::NamespaceNotEnrolled { .. }
            | IdentityError::MissingServiceAccount { .. } => NAMESPACE_NOT_ENROLLED,
            _ => DENIED,
        })?;
    let cfg = &ctx.config;
    let client = PublicClient::new(
        &cfg.gamja_endpoint,
        &cfg.region,
        ctx.credentials
            .for_namespace(ns, role)
            .map_err(|_| DENIED)?,
        Arc::new(auth::sigv4::SigV4Signer),
        ctx.credentials.http_client(),
    )
    .map_err(|_| DENIED)?
    .with_clock(ctx.credentials.clock());
    Ok(Arc::new(client))
}

pub fn engine_error_reason(err: &EngineError, fallback: &'static str) -> &'static str {
    match err {
        EngineError::State(StateError::ManagedElsewhere { .. }) => FOREIGN,
        EngineError::StackBusy { .. } | EngineError::State(StateError::StackBusy { .. }) => {
            STACK_BUSY
        }
        EngineError::Driver {
            source: DriverError::AccessDenied { .. },
            ..
        } => DENIED,
        EngineError::PlanErrors(errs) => errs.first().map_or(PLAN, |e| e.reason()),
        _ => fallback,
    }
}

pub fn deploy_error(err: DeployError) -> ReconcileError {
    match err {
        DeployError::Validation(errors) => {
            let msg = errors
                .iter()
                .map(|e| format!("{:?} at {}", e.kind, e.path))
                .collect::<Vec<_>>()
                .join("; ");
            ReconcileError::new(INVALID, msg)
        }
        DeployError::MainDeploymentMissing { account, stack } => ReconcileError::new(
            MAIN_DEPLOYMENT_MISSING,
            format!("main deployment is required for {account}/{stack}"),
        ),
        DeployError::Engine(ref engine @ EngineError::PlanErrors(ref errors)) => {
            let message = errors
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("; ");
            ReconcileError::new(engine_error_reason(engine, PLAN), message)
        }
        DeployError::Engine(ref engine) => {
            let reason = engine_error_reason(engine, APPLY);
            ReconcileError::new(reason, engine.to_string())
        }
        DeployError::State(StateError::ManagedElsewhere { .. }) => {
            ReconcileError::from_reason(FOREIGN)
        }
        DeployError::State(StateError::StackBusy { .. }) => ReconcileError::from_reason(STACK_BUSY),
        DeployError::State(ref state) => ReconcileError::new(APPLY, state.to_string()),
        DeployError::Branch(contracts::branch_stack::StackBranchError::Unauthorized(_)) => {
            ReconcileError::from_reason(DENIED)
        }
        DeployError::Branch(_) => ReconcileError::new(APPLY, err.to_string()),
        DeployError::ApplyFailed(failed) => {
            if failed.access_denied {
                ReconcileError::from_reason(DENIED)
            } else {
                ReconcileError::new(APPLY, format!("mutation failed for {}", failed.addr))
            }
        }
        DeployError::MainInventoryOverlap { .. }
        | DeployError::BranchNotReady { .. }
        | DeployError::BranchMemberMismatch { .. }
        | DeployError::StackBranchOwnership { .. } => ReconcileError::new(PLAN, err.to_string()),
    }
}

pub fn change_action_labels(action: ChangeAction) -> Option<(&'static str, &'static str)> {
    match action {
        ChangeAction::Create => Some(("create", "Created")),
        ChangeAction::Delete => Some(("delete", "Deleted")),
        ChangeAction::Orphan => Some(("orphan", "Orphaned")),
        ChangeAction::NoOp => None,
        _ => Some(("update", "Updated")),
    }
}

pub fn plan_resource_counts(plan: &stack::engine::Plan, total: usize) -> Value {
    let mut counts = json!({"total": total, "create": 0, "update": 0, "delete": 0, "orphan": 0});
    for change in &plan.changes {
        if let Some((key, _)) = change_action_labels(change.action) {
            counts[key] = json!(counts[key].as_u64().unwrap_or_default() + 1);
        }
    }
    counts
}

/// Verify a post-apply observation has no errors or pending changes and that
/// target ownership and committed spec digest still match before publishing readiness.
/// Returns the committed inventory size for status resource counts.
pub async fn verify_post_apply(
    registry: &stack_client::StackRegistryClient,
    target: &stack::engine::StackTarget,
    manager: &str,
    expected_spec_digest: &str,
    post_drift: &stack::engine::DriftReport,
    pending_reason: &'static str,
) -> Result<usize, ReconcileError> {
    if post_drift.plan.has_errors() {
        return Err(deploy_error(DeployError::Engine(EngineError::PlanErrors(
            post_drift.plan.errors.clone(),
        ))));
    }
    if post_drift.has_drift {
        return Err(pending_reason.into());
    }
    let (summary, record, _) = registry.get(target).await.map_err(|_| PLAN)?;
    if summary.manager.as_deref() != Some(manager) {
        return Err(FOREIGN.into());
    }
    if summary.spec_digest != expected_spec_digest {
        return Err(pending_reason.into());
    }
    Ok(record.inventory().len())
}

/// Desired state of the optional `{name}-gamja` output Secret.
pub enum SecretOutput {
    /// Not managed by this CR kind (`GamjaStack`).
    Unmanaged,
    /// Must be absent if owned by this CR (`GamjaPreview` without `exportSecrets`).
    Absent,
    /// Must match these exported secret bytes (`GamjaPreview` with `exportSecrets`).
    Present(BTreeMap<String, Vec<u8>>),
}

/// Desired output publication or retirement intent for a verified `CrRun`.
pub enum OutputIntent {
    Publish {
        config_map: BTreeMap<String, String>,
        secret: SecretOutput,
    },
    Retire {
        include_secret: bool,
    },
}

impl OutputIntent {
    pub fn publish_config_map(config_map: BTreeMap<String, String>) -> Self {
        Self::Publish {
            config_map,
            secret: SecretOutput::Unmanaged,
        }
    }
}

fn is_version_conflict(err: &kube::Error) -> bool {
    matches!(err, kube::Error::Api(e) if matches!(e.code, 409 | 412))
}

/// Fetch secret values for `stack.outputs.exportSecrets` using the deploy credentials.
pub async fn fetch_exported_secrets(
    client: &PublicClient,
    exports: &BTreeMap<String, SecretRef>,
) -> Result<BTreeMap<String, Vec<u8>>, &'static str> {
    let mut out = BTreeMap::new();
    for (env_key, reference) in exports {
        let SecretRef::SecretArn { secret_arn } = reference else {
            return Err(SECRET);
        };
        let body = json!({"SecretId": secret_arn.as_str()});
        let req = Request::post("/")
            .header("content-type", "application/x-amz-json-1.1")
            .header("x-amz-target", "secretsmanager.GetSecretValue")
            .body(bytes::Bytes::from(body.to_string()))
            .map_err(|_| SECRET)?;
        let reply = client
            .call(ServiceId::SecretsManager, req)
            .await
            .map_err(|err| match err {
                PublicApiError::Response {
                    status: StatusCode::FORBIDDEN | StatusCode::UNAUTHORIZED,
                    ..
                } => DENIED,
                _ => SECRET,
            })?;
        let payload: Value = serde_json::from_slice(&reply.body).map_err(|_| SECRET)?;
        let bytes = match (
            payload["SecretString"].as_str(),
            payload["SecretBinary"].as_str(),
        ) {
            (Some(text), None) => text.as_bytes().to_vec(),
            (None, Some(binary)) => STANDARD.decode(binary).map_err(|_| SECRET)?,
            _ => return Err(SECRET),
        };
        out.insert(env_key.clone(), bytes);
    }
    Ok(out)
}

/// Shared custom-resource handle encapsulating finalizers, status patches, conditions,
/// events, secret journaling, and owned output ConfigMap/Secret lifecycle.
pub struct CrRun<'a> {
    pub ctx: &'a ControllerContext,
    pub api: Api<DynamicObject>,
    pub gvk: ApiResource,
    pub obj: DynamicObject,
    pub name: String,
    pub ns: String,
    pub uid: String,
    pub cluster: &'a str,
    pub deleting: bool,
    pub superseded: bool,
}

impl<'a> CrRun<'a> {
    pub async fn load(
        ctx: &'a ControllerContext,
        ns: &str,
        name: &str,
        cluster: &'a str,
        kind: &'static str,
    ) -> Result<Option<Self>, &'static str> {
        let gvk = api_resource(kind);
        let api = Api::<DynamicObject>::namespaced_with(ctx.client.clone(), ns, &gvk);
        let Some(obj) = api.get_opt(name).await.map_err(|_| API)? else {
            return Ok(None);
        };
        let uid = obj.uid().ok_or(API)?;
        let deleting = obj.metadata.deletion_timestamp.is_some();
        Ok(Some(Self {
            ctx,
            api,
            gvk,
            obj,
            name: name.into(),
            ns: ns.into(),
            uid,
            cluster,
            deleting,
            superseded: false,
        }))
    }

    /// Confirm the live CR still has the same UID, generation, and deletion state
    /// before publishing status updates or fresh outputs.
    pub async fn ensure_unchanged(&mut self) -> Result<(), &'static str> {
        let Some(current) = self.api.get_opt(&self.name).await.map_err(|_| API)? else {
            self.superseded = true;
            return Err(APPLYING);
        };
        let unchanged = current.uid().as_deref() == Some(self.uid.as_str())
            && current.metadata.generation == self.obj.metadata.generation
            && current.metadata.deletion_timestamp.is_some() == self.deleting;
        if !unchanged {
            self.superseded = true;
            return Err(APPLYING);
        }
        Ok(())
    }

    /// Ensure the cleanup finalizer is installed on active CRs and short-circuit deletes
    /// that never recorded a prior deployment. Returns `Ok(None)` when nothing remains to do.
    pub async fn prepare_lifecycle(&mut self) -> Result<Option<Value>, &'static str> {
        if !self.has_finalizer() {
            if self.deleting {
                return Ok(None);
            }
            self.set_finalizer(true).await?;
        }
        let prior = self.obj.data["status"]["deployment"].clone();
        if self.deleting && prior.is_null() {
            self.set_finalizer(false).await?;
            return Ok(None);
        }
        Ok(Some(prior))
    }

    pub fn has_finalizer(&self) -> bool {
        self.obj.finalizers().iter().any(|f| f == FINALIZER)
    }

    pub async fn set_finalizer(&mut self, add: bool) -> Result<(), &'static str> {
        let mut items = self.obj.finalizers().to_vec();
        if add {
            if !items.iter().any(|f| f == FINALIZER) {
                items.push(FINALIZER.into());
            }
        } else {
            items.retain(|f| f != FINALIZER);
        }
        let patch = json!({
            "metadata": {
                "resourceVersion": self.obj.resource_version().ok_or(API)?,
                "finalizers": items
            }
        });
        self.obj = self
            .api
            .patch(&self.name, &PatchParams::default(), &Patch::Merge(patch))
            .await
            .map_err(|err| {
                if is_version_conflict(&err) {
                    self.superseded = true;
                    APPLYING
                } else {
                    API
                }
            })?;
        Ok(())
    }

    pub async fn save_status(&mut self, status: Value) -> Result<(), &'static str> {
        let patch = json!({
            "metadata": {
                "resourceVersion": self.obj.resource_version().ok_or(API)?
            },
            "status": status
        });
        self.obj = self
            .api
            .patch_status(&self.name, &PatchParams::default(), &Patch::Merge(patch))
            .await
            .map_err(|err| {
                if is_version_conflict(&err) {
                    self.superseded = true;
                    APPLYING
                } else {
                    API
                }
            })?;
        Ok(())
    }

    pub fn load_secret_journal(&self) -> Result<Journal, &'static str> {
        let mut journal = Journal::new();
        if let Some(entries) = self.obj.data["status"].get("secretVersions") {
            for entry in entries.as_array().ok_or(SECRET)? {
                let name = entry["name"].as_str().ok_or(SECRET)?;
                let version = entry
                    .get("version")
                    .map(|v| serde_json::from_value(v.clone()))
                    .transpose()
                    .map_err(|_| SECRET)?;
                if journal.insert(name.into(), version).is_some() {
                    return Err(SECRET);
                }
            }
        }
        Ok(journal)
    }

    pub async fn checkpoint_secrets(&mut self, journal: &Journal) -> Result<(), &'static str> {
        let versions: Vec<_> = journal
            .iter()
            .map(|(name, v)| {
                let mut entry = json!({"name": name});
                if let Some(version) = v {
                    entry["version"] = json!(version);
                }
                entry
            })
            .collect();
        self.save_status(json!({"secretVersions": versions})).await
    }

    fn outcome_flags(&self, reason: &'static str) -> [bool; 3] {
        let ready = reason == READY;
        let degraded = !ready
            && reason != APPLYING
            && reason != EXPIRED
            && (self.deleting || !matches!(reason, DRIFTED | STACK_BUSY | FOREIGN));
        [ready, ready, degraded]
    }

    fn status_with_conditions(
        &self,
        mut status: Value,
        flags: [bool; 3],
        reason: &'static str,
        message: &str,
    ) -> Result<Value, &'static str> {
        let generation = self.obj.metadata.generation.ok_or(API)?;
        let now = Timestamp::now().to_string();
        let old = self.obj.data["status"]["conditions"].as_array();
        let condition = |(kind, yes)| {
            let status = if yes { "True" } else { "False" };
            let time = old
                .and_then(|items| {
                    items
                        .iter()
                        .find(|v| v["type"] == kind && v["status"] == status)
                })
                .and_then(|v| v["lastTransitionTime"].as_str())
                .unwrap_or(&now);
            json!({
                "type": kind,
                "status": status,
                "reason": reason,
                "message": message,
                "observedGeneration": generation,
                "lastTransitionTime": time
            })
        };
        let conditions = [
            ("Ready", flags[0]),
            ("Synced", flags[1]),
            ("Degraded", flags[2]),
        ]
        .map(condition);
        let obj = status.as_object_mut().ok_or(API)?;
        obj.insert("observedGeneration".into(), json!(generation));
        obj.insert("conditions".into(), json!(conditions));
        Ok(status)
    }

    pub async fn set_conditions(
        &mut self,
        ready: bool,
        synced: bool,
        degraded: bool,
        reason: &'static str,
        message: &str,
    ) -> Result<(), &'static str> {
        let body =
            self.status_with_conditions(json!({}), [ready, synced, degraded], reason, message)?;
        self.save_status(body).await
    }

    /// Atomically patch additional status fields together with `observedGeneration` and outcome conditions.
    pub async fn save_status_with_outcome(
        &mut self,
        status: Value,
        reason: &'static str,
        message: &str,
    ) -> Result<(), &'static str> {
        let body =
            self.status_with_conditions(status, self.outcome_flags(reason), reason, message)?;
        self.save_status(body).await
    }

    /// Standard GamjaStack/GamjaPreview condition transition for a reconcile outcome reason.
    pub async fn set_outcome_condition(
        &mut self,
        reason: &'static str,
        message: &str,
    ) -> Result<(), &'static str> {
        self.save_status_with_outcome(json!({}), reason, message)
            .await
    }

    pub async fn emit_event(&self, reason: &str, message: &str, warning: bool) {
        let events = Api::<Event>::namespaced(self.ctx.client.clone(), &self.ns);
        let now = Timestamp::now().to_string();
        let Ok(event) = serde_json::from_value(json!({
            "metadata": {"generateName": format!("{}-", self.name)},
            "involvedObject": self.obj.object_ref(&self.gvk),
            "reason": reason,
            "message": message,
            "source": {"component": "gamja-operator"},
            "type": if warning { "Warning" } else { "Normal" },
            "count": 1,
            "firstTimestamp": now,
            "lastTimestamp": now
        })) else {
            return;
        };
        let _ = events.create(&PostParams::default(), &event).await;
    }

    pub async fn resolve_secrets(
        &mut self,
        client: &PublicClient,
        input: stack::spec::ValidatedStack,
        journal: &mut Journal,
    ) -> Result<stack::spec::ValidatedStack, &'static str> {
        let ns = self.ns.clone();
        let uid = self.uid.clone();
        let resolver = Resolver {
            client,
            cluster_uid: self.cluster,
            namespace: &ns,
            uid: &uid,
        };
        resolver
            .resolve(self.ctx.client.clone(), input, journal, self)
            .await
            .map_err(|_| SECRET)
    }

    pub async fn cleanup_secrets(
        &self,
        client: &PublicClient,
        journal: Journal,
    ) -> Result<(), &'static str> {
        let resolver = Resolver {
            client,
            cluster_uid: self.cluster,
            namespace: &self.ns,
            uid: &self.uid,
        };
        for (name, version) in journal {
            resolver
                .cleanup(&name, version.as_ref())
                .await
                .map_err(|_| SECRET)?;
        }
        Ok(())
    }

    fn owns_output(&self, refs: &[OwnerReference]) -> bool {
        refs.iter().any(|r| {
            r.uid == self.uid
                && r.controller == Some(true)
                && r.api_version == self.gvk.api_version
                && r.kind == self.gvk.kind
                && r.name == self.name
        })
    }

    async fn sync_owned_resource<K, D>(
        &mut self,
        name: &str,
        data: D,
        mut base: K,
        data_field: impl Fn(&mut K) -> &mut Option<D>,
    ) -> Result<(), &'static str>
    where
        K: Resource<Scope = k8s_openapi::NamespaceResourceScope>
            + Clone
            + serde::Serialize
            + serde::de::DeserializeOwned
            + std::fmt::Debug,
        K::DynamicType: Default,
        D: PartialEq,
    {
        let api = Api::<K>::namespaced(self.ctx.client.clone(), &self.ns);
        let owner = self.obj.controller_owner_ref(&self.gvk).ok_or(API)?;
        let pp = PostParams::default();
        if let Some(mut obj) = api.get_opt(name).await.map_err(|_| API)? {
            if !self.owns_output(obj.owner_references()) {
                return Err(FOREIGN);
            }
            if obj.meta().deletion_timestamp.is_some() {
                return Err(APPLYING);
            }
            if obj.uid().is_none() || obj.resource_version().is_none() {
                return Err(API);
            }
            let slot = data_field(&mut obj);
            if slot.as_ref() != Some(&data) {
                *slot = Some(data);
                self.ensure_unchanged().await?;
                match api.replace(name, &pp, &obj).await {
                    Ok(_) => {}
                    Err(kube::Error::Api(err)) if matches!(err.code, 404 | 409 | 412) => {
                        return Err(APPLYING);
                    }
                    Err(_) => return Err(API),
                }
            }
        } else {
            *data_field(&mut base) = Some(data);
            base.meta_mut().name = Some(name.to_owned());
            base.meta_mut().owner_references = Some(vec![owner]);
            self.ensure_unchanged().await?;
            match api.create(&pp, &base).await {
                Ok(_) => {}
                Err(kube::Error::Api(err)) if err.code == 409 => return Err(APPLYING),
                Err(_) => return Err(API),
            }
        }
        Ok(())
    }

    async fn delete_owned_resource<K>(&mut self, name: &str) -> Result<(), &'static str>
    where
        K: Resource<Scope = k8s_openapi::NamespaceResourceScope>
            + Clone
            + serde::de::DeserializeOwned
            + std::fmt::Debug,
        K::DynamicType: Default,
    {
        let api = Api::<K>::namespaced(self.ctx.client.clone(), &self.ns);
        let Some(obj) = api.get_opt(name).await.map_err(|_| API)? else {
            return Ok(());
        };
        if !self.owns_output(obj.owner_references()) {
            return Ok(());
        }
        if obj.meta().deletion_timestamp.is_some() {
            return Err(APPLYING);
        }
        let uid = obj.uid().ok_or(API)?;
        let rv = obj.resource_version().ok_or(API)?;
        self.ensure_unchanged().await?;
        let dp = DeleteParams {
            preconditions: Some(Preconditions {
                uid: Some(uid),
                resource_version: Some(rv),
            }),
            ..DeleteParams::default()
        };
        match api.delete(name, &dp).await {
            Ok(_) => {}
            Err(kube::Error::Api(err)) if err.code == 404 => return Ok(()),
            Err(err) if is_version_conflict(&err) => return Err(APPLYING),
            Err(_) => return Err(API),
        }
        match api.get_opt(name).await.map_err(|_| API)? {
            None => Ok(()),
            Some(cur) if self.owns_output(cur.owner_references()) => Err(APPLYING),
            Some(_) => Ok(()),
        }
    }

    /// Reconcile desired output ConfigMap/Secret state for this verified CR run.
    /// Returns the `status.outputs` merge-patch object when managing a Secret slot (`GamjaPreview`).
    pub async fn apply_outputs(
        &mut self,
        intent: OutputIntent,
    ) -> Result<Option<Value>, &'static str> {
        self.ensure_unchanged().await?;
        let name = format!("{}-gamja", self.name);
        match intent {
            OutputIntent::Publish { config_map, secret } => {
                // Retire removed credentials before updating the ConfigMap.
                if matches!(secret, SecretOutput::Absent) {
                    self.delete_owned_resource::<Secret>(&name).await?;
                }
                self.sync_owned_resource(&name, config_map, ConfigMap::default(), |cm| {
                    &mut cm.data
                })
                .await?;
                match secret {
                    SecretOutput::Unmanaged => Ok(None),
                    SecretOutput::Absent => {
                        Ok(Some(json!({"configMap": name, "secret": Value::Null})))
                    }
                    SecretOutput::Present(data) => {
                        let encoded = data.into_iter().map(|(k, v)| (k, ByteString(v))).collect();
                        let base = Secret {
                            type_: Some("Opaque".into()),
                            ..Default::default()
                        };
                        self.sync_owned_resource(&name, encoded, base, |s| &mut s.data)
                            .await?;
                        Ok(Some(json!({"configMap": name, "secret": name})))
                    }
                }
            }
            OutputIntent::Retire { include_secret } => {
                if include_secret {
                    self.delete_owned_resource::<Secret>(&name).await?;
                }
                self.delete_owned_resource::<ConfigMap>(&name).await?;
                Ok(None)
            }
        }
    }

    /// Retire owned Kubernetes output resources before cleaning up journaled Secrets Manager entries.
    pub async fn retire_outputs(
        &mut self,
        client: &PublicClient,
        journal: Journal,
        include_secret: bool,
    ) -> Result<(), &'static str> {
        self.apply_outputs(OutputIntent::Retire { include_secret })
            .await?;
        self.cleanup_secrets(client, journal).await
    }
}

#[async_trait::async_trait]
impl Checkpoint for CrRun<'_> {
    async fn save(&mut self, entries: &Journal) -> Result<(), Failure> {
        self.checkpoint_secrets(entries)
            .await
            .map_err(|_| Failure::Rejected)
    }
}

/// Per-namespace watch index for Secret references and owned ConfigMaps/Secrets.
#[derive(Default)]
pub struct TenantWatchState {
    pub secrets: BTreeMap<String, BTreeSet<String>>,
    pub crs: BTreeSet<String>,
    pub stop: Option<watch::Sender<()>>,
}

pub type TenantWatchIndex = Arc<parking_lot::Mutex<BTreeMap<String, TenantWatchState>>>;

impl TenantWatchState {
    pub fn update_cr(
        &mut self,
        name: &str,
        remove: bool,
        referenced_secrets: impl IntoIterator<Item = String>,
    ) {
        self.secrets.retain(|_, refs| {
            refs.remove(name);
            !refs.is_empty()
        });
        if remove {
            self.crs.remove(name);
            return;
        }
        self.crs.insert(name.to_owned());
        for secret in referenced_secrets {
            self.secrets
                .entry(secret)
                .or_default()
                .insert(name.to_owned());
        }
    }
}

fn controller_owner_name<'a>(
    refs: &'a [OwnerReference],
    kind: &str,
    api_version: &str,
) -> Option<&'a str> {
    refs.iter()
        .find(|r| r.controller == Some(true) && r.kind == kind && r.api_version == api_version)
        .map(|r| r.name.as_str())
}

/// Build the per-namespace metadata-only related watch stream for Secrets and ConfigMaps
/// (never requesting cluster-wide Secret or ConfigMap access).
pub fn related_watch_stream(
    client: kube::Client,
    kind: &'static str,
    index: TenantWatchIndex,
    rx: mpsc::UnboundedReceiver<(String, watch::Receiver<()>)>,
    watch_owned_secrets: bool,
) -> Pin<Box<dyn Stream<Item = ObjectRef<DynamicObject>> + Send>> {
    let gvk = api_resource(kind);
    let api_version = format!("{GROUP}/{VERSION}");
    UnboundedReceiverStream::new(rx)
        .flat_map_unordered(None, move |(ns, mut done)| {
            let secrets_stream = watcher::watcher(
                Api::<PartialObjectMeta<Secret>>::namespaced(client.clone(), &ns),
                Default::default(),
            )
            .default_backoff()
            .touched_objects();
            let lookup = index.clone();
            let namespace = ns.clone();
            let gvk_secret = gvk.clone();
            let api_ver_secret = api_version.clone();
            let secrets = secrets_stream.flat_map(move |res| {
                let mut names = BTreeSet::new();
                if let Ok(o) = res {
                    if let Some(refs) = lookup
                        .lock()
                        .get(&namespace)
                        .and_then(|t| t.secrets.get(&o.name_any()))
                    {
                        names.extend(refs.iter().cloned());
                    }
                    if watch_owned_secrets
                        && let Some(owner) =
                            controller_owner_name(o.owner_references(), kind, &api_ver_secret)
                    {
                        names.insert(owner.to_owned());
                    }
                }
                let ns = namespace.clone();
                let gvk = gvk_secret.clone();
                stream::iter(
                    names
                        .into_iter()
                        .map(move |name| ObjectRef::new_with(&name, gvk.clone()).within(&ns)),
                )
            });

            let gvk_cm = gvk.clone();
            let api_ver_cm = api_version.clone();
            let outputs = watcher::watcher(
                Api::<PartialObjectMeta<ConfigMap>>::namespaced(client.clone(), &ns),
                Default::default(),
            )
            .default_backoff()
            .touched_objects()
            .filter_map(move |res| {
                let owner = res.ok().and_then(|o| {
                    controller_owner_name(o.owner_references(), kind, &api_ver_cm)
                        .map(|name| ObjectRef::new_with(name, gvk_cm.clone()).within(&ns))
                });
                std::future::ready(owner)
            });

            stream::select(secrets, outputs)
                .take_until(async move {
                    let _ = done.changed().await;
                })
                .boxed()
        })
        .boxed()
}

/// Resource-specific boundary for the shared operator watch pipeline.
pub(crate) trait WatchedController: Clone + Send + Sync + 'static {
    const KIND: &'static str;
    const WATCH_OWNED_SECRETS: bool = false;

    fn extract_stack_spec(obj: &DynamicObject) -> Option<stack::spec::StackSpec>;
    fn reconcile_watched(
        &self,
        ctx: ControllerContext,
        ns: String,
        name: String,
    ) -> impl Future<Output = Result<Option<Duration>, ()>> + Send;

    fn sweep_interval(&self) -> Option<Duration> {
        None
    }

    fn sweep_tick(&self, _ctx: &ControllerContext) -> impl Future<Output = ()> + Send {
        std::future::ready(())
    }
}

struct WatchState<C> {
    ctx: ControllerContext,
    controller: C,
    delays: parking_lot::Mutex<BTreeMap<String, u64>>,
}

#[async_trait::async_trait]
impl<C: WatchedController> crate::ControllerSpec for C {
    fn kind(&self) -> &'static str {
        C::KIND
    }

    async fn run(
        &self,
        ctx: ControllerContext,
        shutdown: watch::Receiver<bool>,
    ) -> model::Result<()> {
        run_controller_watch(ctx, self.clone(), shutdown).await
    }
}

/// Shared primary + per-namespace related watch loop for `GamjaStack` and `GamjaPreview`.
async fn run_controller_watch<C: WatchedController>(
    ctx: ControllerContext,
    controller: C,
    mut shutdown: watch::Receiver<bool>,
) -> model::Result<()> {
    let client = ctx.client.clone();
    let res = api_resource(C::KIND);
    let api = Api::<DynamicObject>::all_with(client.clone(), &res);
    let writer = Writer::new(res.clone());
    let reader = writer.as_reader();
    let index = TenantWatchIndex::default();
    let subscribed = index.clone();
    let (tx, rx) = mpsc::unbounded_channel();
    let primary = watcher::watcher(api, Default::default()).inspect(move |event| {
        let Ok(event) = event else { return };
        let mut index = subscribed.lock();
        let obj = match event {
            WatchEvent::Init => {
                index.clear();
                return;
            }
            WatchEvent::InitDone => return,
            WatchEvent::Apply(o) | WatchEvent::InitApply(o) | WatchEvent::Delete(o) => o,
        };
        let Some(ns) = obj.namespace() else { return };
        let remove = matches!(event, WatchEvent::Delete(_));
        let secrets = if remove {
            Vec::new()
        } else if let Some(mut spec) = C::extract_stack_spec(obj)
            && let Ok(groups) = crate::secret_resolver::grouped(&mut spec)
        {
            groups.into_keys().collect()
        } else {
            Vec::new()
        };
        let tenant = index.entry(ns.clone()).or_default();
        tenant.update_cr(&obj.name_any(), remove, secrets);
        if tenant.crs.is_empty() {
            index.remove(&ns);
        } else if tenant.stop.is_none() {
            let (stop, done) = watch::channel(());
            tenant.stop = Some(stop);
            let _ = tx.send((ns, done));
        }
    });
    let trigger = reflector::reflector(writer, primary)
        .applied_objects()
        .predicate_filter(
            predicates::generation
                .combine(predicates::annotations)
                .combine(|obj: &DynamicObject| {
                    Some(u64::from(obj.metadata.deletion_timestamp.is_some()))
                }),
            Default::default(),
        );
    let related = related_watch_stream(client, C::KIND, index, rx, C::WATCH_OWNED_SECRETS);
    let ctrl = Controller::for_stream_with(trigger, reader, res)
        .with_config(Config::default().concurrency(ctx.config.max_concurrent_reconciles as u16))
        .reconcile_on(related);
    let loop_ctx = ctx.clone();
    let loop_ctrl = controller.clone();
    let state = Arc::new(WatchState {
        ctx,
        controller,
        delays: parking_lot::Mutex::default(),
    });
    let events = ctrl.run(
        |obj, state: Arc<WatchState<C>>| {
            async move {
                let uid = obj.uid().unwrap_or_default();
                let ns = obj.namespace().unwrap_or_default();
                let delay = match state
                    .controller
                    .reconcile_watched(state.ctx.clone(), ns, obj.name_any())
                    .await
                {
                    Ok(hint) => {
                        state.delays.lock().remove(&uid);
                        let resync = state
                            .ctx
                            .config
                            .jittered_resync_interval(getrandom::u64().unwrap_or_default());
                        hint.map_or(resync, |h| h.min(resync))
                    }
                    Err(()) => {
                        let mut delays = state.delays.lock();
                        let d = delays.entry(uid).or_insert(1);
                        let delay = Duration::from_secs(*d);
                        *d = (*d * 2).min(300);
                        delay
                    }
                };
                Ok::<_, std::convert::Infallible>(Action::requeue(delay))
            }
            .boxed()
        },
        |_, err, _| match *err {},
        state,
    );

    let mut sweep_tick = if let Some(interval) = loop_ctrl.sweep_interval() {
        let mut tick = tokio::time::interval(interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Consume the immediate first tick so initial startup lets primary watches settle first.
        tick.tick().await;
        Some(tick)
    } else {
        None
    };

    tokio::pin!(events);
    loop {
        tokio::select! {
            _ = shutdown.changed() => return Ok(()),
            _ = async {
                match sweep_tick.as_mut() {
                    Some(tick) => { tick.tick().await; }
                    None => std::future::pending::<()>().await,
                }
            } => loop_ctrl.sweep_tick(&loop_ctx).await,
            event = events.next() => {
                if event.is_none() {
                    return Err(model::Error::backend_message(format!("{} watcher stopped", C::KIND)));
                }
            }
        }
    }
}
