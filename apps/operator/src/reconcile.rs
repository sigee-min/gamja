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
    collections::{BTreeMap, BTreeSet, VecDeque},
    future::Future,
    ops::Bound,
    pin::Pin,
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, AtomicU8, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
    time::Duration,
};
use tokio::sync::watch;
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
        expected_uid: Option<&str>,
    ) -> Result<Option<Self>, &'static str> {
        let gvk = api_resource(kind);
        let api = Api::<DynamicObject>::namespaced_with(ctx.client.clone(), ns, &gvk);
        let Some(obj) = api.get_opt(name).await.map_err(|_| API)? else {
            return Ok(None);
        };
        let uid = obj.uid().ok_or(API)?;
        if expected_uid.is_some_and(|expected| expected != uid) {
            return Ok(None);
        }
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

    pub(crate) async fn finish_outcome(
        &mut self,
        started: std::time::Instant,
        err: Option<(&'static str, &str)>,
    ) -> Result<(), &'static str> {
        let reason = err.map_or(READY, |(r, _)| r);
        self.ctx
            .metrics
            .record_reconcile(self.gvk.kind.as_str(), reason, started.elapsed());
        if let Some((reason, message)) = err
            && !self.superseded
        {
            self.set_outcome_condition(reason, message).await?;
            self.emit_event(reason, message, true).await;
        }
        Ok(())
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

/// Canonical identity key for a watched custom resource.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct CrKey {
    namespace: String,
    kind: &'static str,
    name: String,
}

/// Committed watch ownership snapshot for one custom resource.
#[derive(Clone, Debug, PartialEq, Eq)]
struct CrEntry {
    uid: String,
    birth_gen: u64,
    secrets: BTreeSet<String>,
    trigger_hash: Option<u64>,
}

impl CrEntry {
    fn same_snapshot(&self, other: &Self) -> bool {
        self.uid == other.uid
            && self.secrets == other.secrets
            && self.trigger_hash == other.trigger_hash
    }
}

#[derive(Clone, Debug)]
struct LiveNs {
    epoch: u64,
    init: Arc<AtomicU8>,
}

#[derive(Clone, Copy, Debug)]
struct DelayEntry {
    birth_gen: u64,
    secs: u64,
}

type SecretRefs = BTreeMap<String, BTreeMap<String, BTreeSet<String>>>;

/// Maximum namespace watch pairs concurrently performing their initial LIST/snapshot.
/// Long-lived active streams never hold an admission slot.
const MAX_CONCURRENT_INIT_PAIRS: usize = 8;
/// Maximum new namespace watch pairs admitted in a single scheduler poll turn
/// so startup bursts yield promptly to primary watch and already-active streams.
const MAX_STARTS_PER_TURN: usize = 4;
/// Bound on coalesced namespace invalidation hints before switching to a resumable
/// ordered sweep, and maximum keys, diff entries, dependent edges, or new pending
/// references processed per outer scheduler poll turn.
const MAX_DIRTY_NAMESPACES: usize = 64;

#[derive(Clone, Copy)]
struct PollBudget {
    units: usize,
    refs: usize,
}

impl PollBudget {
    fn new() -> Self {
        Self {
            units: MAX_DIRTY_NAMESPACES,
            refs: MAX_DIRTY_NAMESPACES,
        }
    }

    fn exhausted(self) -> bool {
        self.units == 0 || self.refs == 0
    }
}

struct RefBatch<'a> {
    gvk: &'a ApiResource,
    budget: &'a mut PollBudget,
    out: &'a mut VecDeque<ObjectRef<DynamicObject>>,
}

impl RefBatch<'_> {
    fn push(&mut self, ns: &str, name: &str) {
        self.out
            .push_back(ObjectRef::new_with(name, self.gvk.clone()).within(ns));
        self.budget.refs -= 1;
    }
}

fn take_at<'a, V>(
    it: &mut std::iter::Peekable<std::collections::btree_map::Range<'a, String, V>>,
    key: &str,
) -> Option<&'a V> {
    it.next_if(|(k, _)| k.as_str() == key).map(|(_, v)| v)
}

fn update_secret_edges(
    secret_refs: &mut SecretRefs,
    ns: &str,
    name: &str,
    old: &BTreeSet<String>,
    new: &BTreeSet<String>,
) {
    if old == new {
        return;
    }
    for secret in old.difference(new) {
        remove_secret_edge(secret_refs, ns, secret, name);
    }
    for secret in new.difference(old) {
        insert_secret_edge(secret_refs, ns, secret, name);
    }
}

fn remove_secret_edge(secret_refs: &mut SecretRefs, ns: &str, secret: &str, name: &str) {
    if let Some(by_secret) = secret_refs.get_mut(ns) {
        if let Some(crs) = by_secret.get_mut(secret) {
            crs.remove(name);
            if crs.is_empty() {
                by_secret.remove(secret);
            }
        }
        if by_secret.is_empty() {
            secret_refs.remove(ns);
        }
    }
}

fn insert_secret_edge(secret_refs: &mut SecretRefs, ns: &str, secret: &str, name: &str) {
    if !secret_refs.contains_key(ns) {
        secret_refs.insert(ns.to_owned(), BTreeMap::new());
    }
    if let Some(by_secret) = secret_refs.get_mut(ns) {
        if !by_secret.contains_key(secret) {
            by_secret.insert(secret.to_owned(), BTreeSet::new());
        }
        if let Some(crs) = by_secret.get_mut(secret) {
            crs.insert(name.to_owned());
        }
    }
}

struct EdgeUpdate {
    ns: String,
    name: String,
    old: BTreeSet<String>,
    new: BTreeSet<String>,
}

impl EdgeUpdate {
    fn step(&mut self, secret_refs: &mut SecretRefs, budget: &mut PollBudget) -> bool {
        while budget.units > 0 {
            match (self.old.first(), self.new.first()) {
                (Some(o), Some(n)) if o == n => {
                    self.old.pop_first();
                    self.new.pop_first();
                }
                (Some(o), Some(n)) if o < n => {
                    if let Some(secret) = self.old.pop_first() {
                        remove_secret_edge(secret_refs, &self.ns, &secret, &self.name);
                    }
                }
                (Some(_), None) => {
                    if let Some(secret) = self.old.pop_first() {
                        remove_secret_edge(secret_refs, &self.ns, &secret, &self.name);
                    }
                }
                (None, Some(_)) | (Some(_), Some(_)) => {
                    if let Some(secret) = self.new.pop_first() {
                        insert_secret_edge(secret_refs, &self.ns, &secret, &self.name);
                    }
                }
                (None, None) => return true,
            }
            budget.units -= 1;
        }
        self.old.is_empty() && self.new.is_empty()
    }
}

struct StagedRelist {
    base_gen: u64,
    next_ns_epoch: u64,
    next_birth_gen: u64,
    committed: BTreeMap<CrKey, CrEntry>,
    secret_refs: SecretRefs,
    changed: BTreeMap<CrKey, DynamicObject>,
    retire_uids: BTreeMap<CrKey, (String, u64)>,
    live_namespaces: BTreeMap<String, LiveNs>,
    edge_update: Option<EdgeUpdate>,
    scan_cursor: Option<CrKey>,
    matched_existing: usize,
    matched_existing_ns: usize,
    ns_added: bool,
}

struct PublishedRelist {
    changed: BTreeMap<CrKey, DynamicObject>,
    old_committed: BTreeMap<CrKey, CrEntry>,
    old_secret_refs: SecretRefs,
    old_live_ns: BTreeMap<String, LiveNs>,
    old_dirty: Option<BTreeSet<String>>,
    retire_uids: BTreeMap<CrKey, (String, u64)>,
}

enum DisposalItem {
    Committed {
        map: BTreeMap<CrKey, CrEntry>,
        cur_secrets: Option<BTreeSet<String>>,
    },
    SecretRefs {
        map: SecretRefs,
        cur_ns: Option<BTreeMap<String, BTreeSet<String>>>,
        cur_crs: Option<BTreeSet<String>>,
    },
    LiveNamespaces(BTreeMap<String, LiveNs>),
    DiscardLiveNamespaces(BTreeMap<String, LiveNs>),
    RetireUids(BTreeMap<CrKey, (String, u64)>),
    DiscardRetireUids(BTreeMap<CrKey, (String, u64)>),
    Changed(BTreeMap<CrKey, DynamicObject>),
    Names(BTreeSet<String>),
    EdgeUpdate(EdgeUpdate),
}

fn namespace_empty(committed: &BTreeMap<CrKey, CrEntry>, ns: &str) -> bool {
    let probe = CrKey {
        namespace: ns.to_owned(),
        kind: "",
        name: String::new(),
    };
    committed
        .range(&probe..)
        .next()
        .is_none_or(|(k, _)| k.namespace != ns)
}

const INIT_SECRET: u8 = 1;
const INIT_CM: u8 = 2;
const INIT_BOTH: u8 = INIT_SECRET | INIT_CM;

struct NamespaceInitState {
    epoch: u64,
    secret_catchup: BTreeMap<String, String>,
    cm_catchup: BTreeMap<String, String>,
}

#[derive(Default)]
struct InventoryInner {
    generation: u64,
    next_ns_epoch: u64,
    next_birth_gen: u64,
    committed: BTreeMap<CrKey, CrEntry>,
    secret_refs: SecretRefs,
    live_namespaces: BTreeMap<String, LiveNs>,
    ns_init: BTreeMap<String, NamespaceInitState>,
    dirty_namespaces: BTreeSet<String>,
    dirty_overflow: bool,
    delays: BTreeMap<String, DelayEntry>,
}

impl InventoryInner {
    fn mark_dirty(&mut self, ns: &str) {
        if self.dirty_overflow || self.dirty_namespaces.contains(ns) {
            return;
        }
        if self.dirty_namespaces.len() >= MAX_DIRTY_NAMESPACES {
            self.dirty_namespaces.clear();
            self.dirty_overflow = true;
            return;
        }
        self.dirty_namespaces.insert(ns.to_owned());
    }

    fn mark_dirty_all(&mut self) {
        self.dirty_namespaces.clear();
        self.dirty_overflow = true;
    }

    fn activate_namespace(&mut self, ns: &str) -> bool {
        if self.live_namespaces.contains_key(ns) {
            return false;
        }
        self.next_ns_epoch = self.next_ns_epoch.wrapping_add(1);
        let epoch = self.next_ns_epoch;
        self.live_namespaces.insert(
            ns.to_owned(),
            LiveNs {
                epoch,
                init: Arc::new(AtomicU8::new(0)),
            },
        );
        self.mark_dirty(ns);
        true
    }

    fn apply_live(&mut self, key: CrKey, mut entry: CrEntry) -> (bool, bool) {
        let next_gen = self.next_birth_gen.wrapping_add(1);
        if let Some(cur) = self.committed.get_mut(&key) {
            if cur.same_snapshot(&entry) {
                return (false, false);
            }
            if cur.uid != entry.uid {
                if self
                    .delays
                    .get(&cur.uid)
                    .is_some_and(|d| d.birth_gen == cur.birth_gen)
                {
                    self.delays.remove(&cur.uid);
                }
                entry.birth_gen = next_gen;
                self.next_birth_gen = next_gen;
            } else {
                entry.birth_gen = cur.birth_gen;
            }
            update_secret_edges(
                &mut self.secret_refs,
                &key.namespace,
                &key.name,
                &cur.secrets,
                &entry.secrets,
            );
            *cur = entry;
            self.generation = self.generation.wrapping_add(1);
            return (true, false);
        }
        entry.birth_gen = next_gen;
        self.next_birth_gen = next_gen;
        if !entry.secrets.is_empty() {
            let empty = BTreeSet::new();
            update_secret_edges(
                &mut self.secret_refs,
                &key.namespace,
                &key.name,
                &empty,
                &entry.secrets,
            );
        }
        let ns_changed = self.activate_namespace(&key.namespace);
        self.committed.insert(key, entry);
        self.generation = self.generation.wrapping_add(1);
        (true, ns_changed)
    }

    fn delete_live(&mut self, key: &CrKey, uid: &str) -> bool {
        if self.committed.get(key).is_none_or(|cur| cur.uid != uid) {
            return false;
        }
        let Some((owned_key, old)) = self.committed.remove_entry(key) else {
            return false;
        };
        if !old.secrets.is_empty() {
            let empty = BTreeSet::new();
            update_secret_edges(
                &mut self.secret_refs,
                &owned_key.namespace,
                &owned_key.name,
                &old.secrets,
                &empty,
            );
        }
        if self
            .delays
            .get(uid)
            .is_some_and(|d| d.birth_gen == old.birth_gen)
        {
            self.delays.remove(uid);
        }
        self.generation = self.generation.wrapping_add(1);
        let removed = namespace_empty(&self.committed, &owned_key.namespace)
            && self.live_namespaces.remove(&owned_key.namespace).is_some();
        if removed {
            self.ns_init.remove(&owned_key.namespace);
            self.mark_dirty(&owned_key.namespace);
        }
        removed
    }
}

/// Shared watch ownership inventory tracking committed CR identities, Secret reference edges,
/// live namespace membership epochs, staged relists, and UID-scoped retry backoff.
#[derive(Clone)]
struct WatchInventory {
    inner: Arc<parking_lot::RwLock<InventoryInner>>,
    wakeup: watch::Sender<u64>,
}

impl WatchInventory {
    fn new() -> (Self, watch::Receiver<u64>) {
        let (wakeup, rx) = watch::channel(0u64);
        (
            Self {
                inner: Arc::new(parking_lot::RwLock::new(InventoryInner::default())),
                wakeup,
            },
            rx,
        )
    }

    fn notify_membership(&self) {
        self.wakeup.send_modify(|v| *v = v.wrapping_add(1));
    }

    fn begin_relist(&self) -> StagedRelist {
        let inner = self.inner.read();
        StagedRelist {
            base_gen: inner.generation,
            next_ns_epoch: inner.next_ns_epoch,
            next_birth_gen: inner.next_birth_gen,
            committed: BTreeMap::new(),
            secret_refs: SecretRefs::new(),
            changed: BTreeMap::new(),
            retire_uids: BTreeMap::new(),
            live_namespaces: BTreeMap::new(),
            edge_update: None,
            scan_cursor: None,
            matched_existing: 0,
            matched_existing_ns: 0,
            ns_added: false,
        }
    }

    fn stage_apply(
        &self,
        staged: &mut StagedRelist,
        key: CrKey,
        mut entry: CrEntry,
        obj: DynamicObject,
        budget: &mut PollBudget,
    ) -> (bool, Option<BTreeSet<String>>) {
        let had_staged = staged.committed.contains_key(&key);
        let had_staged_ns = staged.live_namespaces.contains_key(&key.namespace);
        let (
            stale,
            changed,
            is_new_match,
            is_new_ns_match,
            prev_live_ns,
            replaced_uid,
            prev_birth_gen,
        ) = {
            let inner = self.inner.read();
            if inner.generation != staged.base_gen {
                (true, false, false, false, None, None, None)
            } else {
                let prev_committed = inner.committed.get(&key);
                let changed = prev_committed.is_none_or(|prev| !prev.same_snapshot(&entry));
                let prev_live_ns = if had_staged_ns {
                    None
                } else {
                    inner.live_namespaces.get(&key.namespace).cloned()
                };
                let is_new_match = !had_staged && prev_committed.is_some();
                let is_new_ns_match = !had_staged_ns && prev_live_ns.is_some();
                let replaced_uid = prev_committed
                    .filter(|prev| prev.uid != entry.uid)
                    .map(|prev| (prev.uid.clone(), prev.birth_gen));
                let prev_birth_gen = prev_committed
                    .filter(|prev| prev.uid == entry.uid)
                    .map(|prev| prev.birth_gen);
                (
                    false,
                    changed,
                    is_new_match,
                    is_new_ns_match,
                    prev_live_ns,
                    replaced_uid,
                    prev_birth_gen,
                )
            }
        };
        if stale {
            return (false, None);
        }
        if !had_staged_ns {
            if let Some(live) = prev_live_ns {
                staged.live_namespaces.insert(key.namespace.clone(), live);
            } else {
                staged.next_ns_epoch = staged.next_ns_epoch.wrapping_add(1);
                staged.live_namespaces.insert(
                    key.namespace.clone(),
                    LiveNs {
                        epoch: staged.next_ns_epoch,
                        init: Arc::new(AtomicU8::new(0)),
                    },
                );
                staged.ns_added = true;
            }
            staged.matched_existing_ns += usize::from(is_new_ns_match);
        }
        entry.birth_gen = prev_birth_gen.unwrap_or_else(|| {
            staged.next_birth_gen = staged.next_birth_gen.wrapping_add(1);
            staged.next_birth_gen
        });
        if changed {
            staged.changed.insert(key.clone(), obj);
        } else if had_staged {
            staged.changed.remove(&key);
        }
        if let Some(old_pair) = replaced_uid {
            staged.retire_uids.insert(key.clone(), old_pair);
        } else if had_staged {
            staged.retire_uids.remove(&key);
        }
        staged.matched_existing += usize::from(is_new_match);
        let need_edges = match staged.committed.get(&key) {
            Some(prev) => prev.secrets != entry.secrets,
            None => !entry.secrets.is_empty(),
        };
        let new_secrets = need_edges.then(|| entry.secrets.clone());
        let old_secrets = staged
            .committed
            .insert(key.clone(), entry)
            .map(|prev| prev.secrets);
        if let Some(new) = new_secrets {
            let mut edge = EdgeUpdate {
                ns: key.namespace,
                name: key.name,
                old: old_secrets.unwrap_or_default(),
                new,
            };
            if !edge.step(&mut staged.secret_refs, budget) {
                staged.edge_update = Some(edge);
            }
            (true, None)
        } else {
            (true, old_secrets.filter(|s| !s.is_empty()))
        }
    }

    fn publish_relist(
        &self,
        staged: Box<StagedRelist>,
    ) -> Result<PublishedRelist, Box<StagedRelist>> {
        let staged = *staged;
        let mut inner = self.inner.write();
        if inner.generation != staged.base_gen {
            drop(inner);
            return Err(Box::new(staged));
        }
        let ns_dropped = staged.matched_existing_ns != inner.live_namespaces.len();
        let ns_changed = staged.ns_added || ns_dropped;
        inner.generation = staged.base_gen.wrapping_add(1);
        if inner.next_ns_epoch < staged.next_ns_epoch {
            inner.next_ns_epoch = staged.next_ns_epoch;
        }
        if inner.next_birth_gen < staged.next_birth_gen {
            inner.next_birth_gen = staged.next_birth_gen;
        }
        let old_committed = std::mem::replace(&mut inner.committed, staged.committed);
        let old_secret_refs = std::mem::replace(&mut inner.secret_refs, staged.secret_refs);
        let old_live_ns = std::mem::replace(&mut inner.live_namespaces, staged.live_namespaces);
        let old_dirty = if ns_changed {
            let dirty = std::mem::take(&mut inner.dirty_namespaces);
            inner.dirty_overflow = true;
            Some(dirty)
        } else {
            None
        };
        drop(inner);
        if ns_changed {
            self.notify_membership();
        }
        Ok(PublishedRelist {
            changed: staged.changed,
            old_committed,
            old_secret_refs,
            old_live_ns,
            old_dirty,
            retire_uids: staged.retire_uids,
        })
    }

    fn retire_delays_batch(&self, pairs: Vec<(String, u64)>) {
        let mut inner = self.inner.write();
        if inner.delays.is_empty() {
            return;
        }
        for (uid, birth_gen) in pairs {
            if inner
                .delays
                .get(&uid)
                .is_some_and(|d| d.birth_gen == birth_gen)
            {
                inner.delays.remove(&uid);
            }
        }
    }

    fn clean_ns_init_batch(&self, pairs: Vec<(String, u64)>) {
        let mut inner = self.inner.write();
        if inner.ns_init.is_empty() {
            return;
        }
        for (ns, old_epoch) in pairs {
            if inner
                .live_namespaces
                .get(&ns)
                .is_none_or(|live| live.epoch != old_epoch)
                && inner
                    .ns_init
                    .get(&ns)
                    .is_some_and(|state| state.epoch == old_epoch)
            {
                inner.ns_init.remove(&ns);
            }
        }
    }

    fn apply_live(&self, key: CrKey, entry: CrEntry) -> bool {
        let (wake, ns_changed) = self.inner.write().apply_live(key, entry);
        if ns_changed {
            self.notify_membership();
        }
        wake
    }

    fn delete_live(&self, key: &CrKey, uid: &str) {
        if self.inner.write().delete_live(key, uid) {
            self.notify_membership();
        }
    }

    fn should_apply_delete(&self, key: &CrKey, uid: &str) -> bool {
        self.inner
            .read()
            .committed
            .get(key)
            .is_some_and(|cur| cur.uid == uid)
    }

    fn begin_reconcile(&self, key: &CrKey, uid: &str) -> Option<(u64, u8)> {
        let inner = self.inner.read();
        if inner.committed.get(key).is_none_or(|cur| cur.uid != uid) {
            return None;
        }
        let live = inner.live_namespaces.get(&key.namespace)?;
        Some((live.epoch, live.init.load(Ordering::Relaxed)))
    }

    fn finish_reconcile_ok(
        &self,
        key: &CrKey,
        uid: &str,
        (epoch, start_done): (u64, u8),
        watch_owned_secrets: bool,
    ) -> Option<bool> {
        let mut inner = self.inner.write();
        let cur = inner.committed.get(key).filter(|cur| cur.uid == uid)?;
        let birth_gen = cur.birth_gen;
        let has_secret_refs = !cur.secrets.is_empty();
        if inner
            .delays
            .get(uid)
            .is_some_and(|d| d.birth_gen == birth_gen)
        {
            inner.delays.remove(uid);
        }
        if start_done == INIT_BOTH {
            return Some(false);
        }
        let Some(live) = inner
            .live_namespaces
            .get(&key.namespace)
            .filter(|live| live.epoch == epoch)
        else {
            return Some(false);
        };
        let cur_done = live.init.load(Ordering::Relaxed);
        let relevant = INIT_CM
            | if watch_owned_secrets || has_secret_refs {
                INIT_SECRET
            } else {
                0
            };
        let missed = relevant & !start_done;
        if missed == 0 {
            return Some(false);
        }
        let already_finished = missed & cur_done;
        let still_pending = missed & !cur_done;
        if still_pending != 0 {
            let needs_reset = inner
                .ns_init
                .get(&key.namespace)
                .is_none_or(|s| s.epoch != epoch);
            if needs_reset {
                inner.ns_init.insert(
                    key.namespace.clone(),
                    NamespaceInitState {
                        epoch,
                        secret_catchup: BTreeMap::new(),
                        cm_catchup: BTreeMap::new(),
                    },
                );
            }
            if let Some(state) = inner
                .ns_init
                .get_mut(&key.namespace)
                .filter(|s| s.epoch == epoch)
            {
                if still_pending & INIT_SECRET != 0 {
                    state
                        .secret_catchup
                        .insert(key.name.clone(), uid.to_owned());
                }
                if still_pending & INIT_CM != 0 {
                    state.cm_catchup.insert(key.name.clone(), uid.to_owned());
                }
            }
        }
        Some(already_finished != 0)
    }

    fn take_init_catchup(
        &self,
        ns: &str,
        epoch: u64,
        bit: u8,
        kind: &'static str,
        batch: &mut RefBatch<'_>,
    ) -> Option<bool> {
        let mut inner = self.inner.write();
        let InventoryInner {
            committed,
            live_namespaces,
            ns_init,
            ..
        } = &mut *inner;
        let live = live_namespaces.get(ns).filter(|l| l.epoch == epoch)?;
        let cur_done = live.init.load(Ordering::Relaxed) | bit;
        live.init.store(cur_done, Ordering::Relaxed);
        let Some(state) = ns_init.get_mut(ns).filter(|s| s.epoch == epoch) else {
            return Some(false);
        };
        let q = if bit == INIT_SECRET {
            &mut state.secret_catchup
        } else {
            &mut state.cm_catchup
        };
        while !batch.budget.exhausted() {
            let Some((name, uid)) = q.pop_first() else {
                break;
            };
            batch.budget.units -= 1;
            let key = CrKey {
                namespace: ns.to_owned(),
                kind,
                name,
            };
            if committed.get(&key).is_some_and(|c| c.uid == uid) {
                batch.push(ns, &key.name);
            }
        }
        let has_more = !q.is_empty();
        if cur_done == INIT_BOTH && state.secret_catchup.is_empty() && state.cm_catchup.is_empty() {
            ns_init.remove(ns);
        }
        Some(has_more)
    }

    fn take_secret_refs_batch(
        &self,
        ns: &str,
        epoch: u64,
        secret: &str,
        cursor: Option<&str>,
        batch: &mut RefBatch<'_>,
    ) -> Option<(Option<String>, bool)> {
        let inner = self.inner.read();
        if inner
            .live_namespaces
            .get(ns)
            .is_none_or(|live| live.epoch != epoch)
        {
            return None;
        }
        let Some(crs) = inner.secret_refs.get(ns).and_then(|m| m.get(secret)) else {
            return Some((None, false));
        };
        let max_count = batch.budget.units.min(batch.budget.refs);
        if max_count == 0 {
            return Some((cursor.map(str::to_owned), true));
        }
        let bound = match cursor {
            Some(c) => (Bound::Excluded(c), Bound::Unbounded),
            None => (Bound::Unbounded, Bound::Unbounded),
        };
        let mut iter = crs.range::<str, _>(bound);
        let mut last: Option<&str> = None;
        let mut count = 0;
        for name in iter.by_ref() {
            if count >= max_count {
                batch.budget.units -= count;
                return Some((last.map(str::to_owned), true));
            }
            batch.push(ns, name);
            last = Some(name.as_str());
            count += 1;
        }
        batch.budget.units -= count;
        Some((None, false))
    }

    fn is_live_namespace(&self, ns: &str, epoch: u64) -> bool {
        self.inner
            .read()
            .live_namespaces
            .get(ns)
            .is_some_and(|live| live.epoch == epoch)
    }

    fn take_namespace_updates(
        &self,
        sync: &mut NamespaceSyncState,
        active: &BTreeMap<String, NamespaceWatchPair>,
        starting: &BTreeMap<String, NamespaceWatchPair>,
        pending: &BTreeMap<String, u64>,
    ) -> bool {
        sync.scratch.clear();
        {
            let mut inner = self.inner.write();
            if inner.dirty_overflow && !sync.active {
                inner.dirty_overflow = false;
                inner.dirty_namespaces.clear();
                sync.active = true;
                sync.cursor = None;
                sync.dirty_first = true;
            } else if !inner.dirty_namespaces.is_empty() && (!sync.active || sync.dirty_first) {
                sync.dirty_first = false;
                for _ in 0..MAX_DIRTY_NAMESPACES {
                    let Some(ns) = inner.dirty_namespaces.pop_first() else {
                        break;
                    };
                    let epoch = inner.live_namespaces.get(&ns).map(|live| live.epoch);
                    sync.scratch.push((ns, epoch));
                }
                return sync.active || inner.dirty_overflow || !inner.dirty_namespaces.is_empty();
            } else if sync.active {
                sync.dirty_first = true;
            } else {
                return false;
            }
        }

        let inner = self.inner.read();
        let start_bound = match sync.cursor.as_deref() {
            Some(k) => (Bound::Excluded(k), Bound::Unbounded),
            None => (Bound::Unbounded, Bound::Unbounded),
        };
        let mut live_it = inner
            .live_namespaces
            .range::<str, _>(start_bound)
            .peekable();
        let mut active_it = active.range::<str, _>(start_bound).peekable();
        let mut starting_it = starting.range::<str, _>(start_bound).peekable();
        let mut pending_it = pending.range::<str, _>(start_bound).peekable();

        let mut visited = 0usize;
        let mut exhausted = false;
        let mut last_key = String::new();
        while visited < MAX_DIRTY_NAMESPACES {
            let next_key = [
                live_it.peek().map(|(k, _)| k.as_str()),
                active_it.peek().map(|(k, _)| k.as_str()),
                starting_it.peek().map(|(k, _)| k.as_str()),
                pending_it.peek().map(|(k, _)| k.as_str()),
            ]
            .into_iter()
            .flatten()
            .min();
            let Some(key) = next_key else {
                exhausted = true;
                break;
            };
            last_key.clear();
            last_key.push_str(key);
            let desired = take_at(&mut live_it, &last_key).map(|live| live.epoch);
            let a_ep = take_at(&mut active_it, &last_key).map(|p| p.epoch);
            let s_ep = take_at(&mut starting_it, &last_key).map(|p| p.epoch);
            let p_ep = take_at(&mut pending_it, &last_key).copied();
            visited += 1;

            let unchanged = desired.is_some_and(|epoch| {
                matches!(
                    (a_ep, s_ep, p_ep),
                    (Some(e), None, None) | (None, Some(e), None) | (None, None, Some(e)) if e == epoch
                )
            });
            if !unchanged {
                sync.scratch.push((last_key.clone(), desired));
            }
        }
        if exhausted {
            sync.cursor = None;
            let more = inner.dirty_overflow || !inner.dirty_namespaces.is_empty();
            drop(inner);
            sync.active = false;
            more
        } else {
            sync.cursor = Some(last_key);
            true
        }
    }

    fn record_failure(&self, key: &CrKey, uid: &str) -> Option<Duration> {
        let mut inner = self.inner.write();
        let cur = inner.committed.get(key)?;
        if cur.uid != uid {
            return None;
        }
        let birth_gen = cur.birth_gen;
        let d = inner
            .delays
            .entry(uid.to_owned())
            .or_insert(DelayEntry { birth_gen, secs: 1 });
        if d.birth_gen != birth_gen {
            *d = DelayEntry { birth_gen, secs: 1 };
        }
        let delay = Duration::from_secs(d.secs);
        d.secs = (d.secs * 2).min(300);
        Some(delay)
    }

    fn stop_all(&self) {
        let had_live = {
            let mut inner = self.inner.write();
            inner.generation = inner.generation.wrapping_add(1);
            let had_live = !inner.live_namespaces.is_empty();
            inner.live_namespaces.clear();
            inner.ns_init.clear();
            inner.mark_dirty_all();
            had_live
        };
        if had_live {
            self.notify_membership();
        }
    }
}

fn trigger_hash(obj: &DynamicObject) -> Option<u64> {
    predicates::generation
        .combine(predicates::annotations)
        .combine(|o: &DynamicObject| Some(u64::from(o.metadata.deletion_timestamp.is_some())))
        .hash_property(obj)
}

fn extract_cr<C: WatchedController>(obj: &DynamicObject) -> Option<(CrKey, CrEntry)> {
    let namespace = obj.namespace()?;
    let secrets = C::extract_stack_spec(obj)
        .and_then(|mut spec| {
            crate::secret_resolver::grouped(&mut spec)
                .ok()
                .map(|groups| groups.into_keys().collect())
        })
        .unwrap_or_default();
    Some((
        CrKey {
            namespace,
            kind: C::KIND,
            name: obj.name_any(),
        },
        CrEntry {
            uid: obj.uid().unwrap_or_default(),
            birth_gen: 0,
            secrets,
            trigger_hash: trigger_hash(obj),
        },
    ))
}

fn cr_key_uid(obj: &DynamicObject, kind: &'static str) -> Option<(CrKey, String)> {
    Some((
        CrKey {
            namespace: obj.namespace()?,
            kind,
            name: obj.name_any(),
        },
        obj.uid().unwrap_or_default(),
    ))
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

type RelatedMeta = (Option<String>, Option<String>);

struct DiffState {
    prev: BTreeMap<String, RelatedMeta>,
    cursor: Option<String>,
}

struct DependentCursor {
    name: String,
    scan_secrets: bool,
    secret_cursor: Option<String>,
    owners: [Option<String>; 2],
    owner_idx: u8,
}

impl DependentCursor {
    fn new(
        name: String,
        scan_secrets: bool,
        owner0: Option<String>,
        owner1: Option<String>,
    ) -> Option<Self> {
        if !scan_secrets && owner0.is_none() && owner1.is_none() {
            return None;
        }
        Some(Self {
            name,
            scan_secrets,
            secret_cursor: None,
            owners: [owner0, owner1],
            owner_idx: 0,
        })
    }
}

struct RelatedWatchTracker {
    inventory: WatchInventory,
    namespace: String,
    epoch: u64,
    kind: &'static str,
    api_version: String,
    match_secret_refs: bool,
    match_owner: bool,
    committed: BTreeMap<String, RelatedMeta>,
    staging: Option<BTreeMap<String, RelatedMeta>>,
    initialized: bool,
    init_bit: u8,
    catchup_more: bool,
    diff: Option<DiffState>,
    target: Option<DependentCursor>,
}

impl RelatedWatchTracker {
    fn is_live_namespace(&self) -> bool {
        self.inventory
            .is_live_namespace(&self.namespace, self.epoch)
    }

    fn clear_continuations(&mut self) {
        self.catchup_more = false;
        self.diff = None;
        self.target = None;
    }

    fn meta<K: Resource>(&self, obj: &PartialObjectMeta<K>) -> (String, RelatedMeta) {
        let owner = controller_owner_name(obj.owner_references(), self.kind, &self.api_version)
            .map(str::to_owned);
        (obj.name_any(), (obj.resource_version(), owner))
    }

    fn step_target(&mut self, batch: &mut RefBatch<'_>) -> bool {
        let Some(dep) = self.target.as_mut() else {
            return true;
        };
        if dep.scan_secrets {
            let Some((next_cursor, more)) = self.inventory.take_secret_refs_batch(
                &self.namespace,
                self.epoch,
                &dep.name,
                dep.secret_cursor.as_deref(),
                batch,
            ) else {
                return false;
            };
            dep.secret_cursor = next_cursor;
            dep.scan_secrets = more;
            if more {
                return true;
            }
        }
        while (dep.owner_idx as usize) < dep.owners.len() {
            let idx = dep.owner_idx as usize;
            let Some(owner) = dep.owners[idx].as_deref() else {
                dep.owner_idx += 1;
                continue;
            };
            let duplicate = idx == 1 && dep.owners[0].as_deref() == Some(owner);
            if batch.budget.units == 0 || (!duplicate && batch.budget.refs == 0) {
                return true;
            }
            if !self
                .inventory
                .is_live_namespace(&self.namespace, self.epoch)
            {
                return false;
            }
            batch.budget.units -= 1;
            if !duplicate {
                batch.push(&self.namespace, owner);
            }
            dep.owner_idx += 1;
        }
        self.target = None;
        true
    }

    fn step_diff(&mut self, budget: &mut PollBudget) {
        let Some(diff) = self.diff.as_mut() else {
            return;
        };
        let bound = match diff.cursor.as_deref() {
            Some(k) => (Bound::Excluded(k), Bound::Unbounded),
            None => (Bound::Unbounded, Bound::Unbounded),
        };
        let mut prev_it = diff.prev.range::<str, _>(bound).peekable();
        let mut next_it = self.committed.range::<str, _>(bound).peekable();
        let mut last_key = String::new();
        let mut exhausted = false;
        while budget.units > 0 && self.target.is_none() {
            let Some(key) = [
                prev_it.peek().map(|(k, _)| k.as_str()),
                next_it.peek().map(|(k, _)| k.as_str()),
            ]
            .into_iter()
            .flatten()
            .min() else {
                exhausted = true;
                break;
            };
            last_key.clear();
            last_key.push_str(key);
            let prev = take_at(&mut prev_it, &last_key);
            let cur = take_at(&mut next_it, &last_key);
            budget.units -= 1;
            if prev != cur {
                let (owner0, owner1) = if self.match_owner {
                    match (cur, prev) {
                        (Some(c), Some(p)) => (c.1.clone(), p.1.clone()),
                        (Some(c), None) => (c.1.clone(), None),
                        (None, Some(p)) => (p.1.clone(), None),
                        (None, None) => (None, None),
                    }
                } else {
                    (None, None)
                };
                self.target =
                    DependentCursor::new(last_key.clone(), self.match_secret_refs, owner0, owner1);
            }
        }
        if exhausted {
            self.diff = None;
        } else if !last_key.is_empty() {
            diff.cursor = Some(last_key);
        }
    }

    fn handle_event<K: Resource>(
        &mut self,
        event: Result<WatchEvent<PartialObjectMeta<K>>, watcher::Error>,
        batch: &mut RefBatch<'_>,
    ) -> bool {
        let Ok(event) = event else {
            self.staging = None;
            return true;
        };
        match event {
            WatchEvent::Init => {
                self.staging = Some(BTreeMap::new());
            }
            WatchEvent::InitApply(obj) => {
                let (name, meta) = self.meta(&obj);
                self.staging
                    .get_or_insert_with(BTreeMap::new)
                    .insert(name, meta);
            }
            WatchEvent::InitDone => {
                let Some(next) = self.staging.take() else {
                    return true;
                };
                if self.initialized {
                    let prev = std::mem::replace(&mut self.committed, next);
                    self.diff = Some(DiffState { prev, cursor: None });
                } else {
                    self.initialized = true;
                    self.committed = next;
                    let Some(more) = self.inventory.take_init_catchup(
                        &self.namespace,
                        self.epoch,
                        self.init_bit,
                        self.kind,
                        batch,
                    ) else {
                        return false;
                    };
                    self.catchup_more = more;
                }
            }
            WatchEvent::Apply(obj) => {
                let (name, meta) = self.meta(&obj);
                let prev = self.committed.insert(name.clone(), meta.clone());
                let (owner0, owner1) = if self.match_owner {
                    (meta.1, prev.and_then(|p| p.1))
                } else {
                    (None, None)
                };
                self.target = DependentCursor::new(name, self.match_secret_refs, owner0, owner1);
            }
            WatchEvent::Delete(obj) => {
                let (name, meta) = self.meta(&obj);
                let prev = self.committed.remove(&name);
                let owner = if self.match_owner {
                    meta.1.or_else(|| prev.and_then(|p| p.1))
                } else {
                    None
                };
                self.target = DependentCursor::new(name, self.match_secret_refs, owner, None);
            }
        }
        true
    }
}

enum PollOutcome {
    Ready,
    Pending,
    Ended,
    Fenced,
}

type MetaWatchStream<K> =
    Pin<Box<dyn Stream<Item = Result<WatchEvent<PartialObjectMeta<K>>, watcher::Error>> + Send>>;

struct TrackedWatcher<K: Resource + Clone + Send + 'static> {
    tracker: RelatedWatchTracker,
    stream: MetaWatchStream<K>,
    starting: bool,
}

impl<K: Resource + Clone + Send + 'static> TrackedWatcher<K> {
    fn poll_next_ref(
        &mut self,
        cx: &mut Context<'_>,
        gvk: &ApiResource,
        budget: &mut PollBudget,
        pending_refs: &mut VecDeque<ObjectRef<DynamicObject>>,
    ) -> PollOutcome {
        let mut batch = RefBatch {
            gvk,
            budget,
            out: pending_refs,
        };
        loop {
            if !batch.out.is_empty() {
                if !self.tracker.is_live_namespace() {
                    self.tracker.clear_continuations();
                    batch.out.clear();
                    return PollOutcome::Fenced;
                }
                return PollOutcome::Ready;
            }
            if batch.budget.exhausted() {
                cx.waker().wake_by_ref();
                return PollOutcome::Pending;
            }
            if self.tracker.catchup_more {
                let Some(more) = self.tracker.inventory.take_init_catchup(
                    &self.tracker.namespace,
                    self.tracker.epoch,
                    self.tracker.init_bit,
                    self.tracker.kind,
                    &mut batch,
                ) else {
                    self.tracker.clear_continuations();
                    batch.out.clear();
                    return PollOutcome::Fenced;
                };
                self.tracker.catchup_more = more;
                continue;
            }
            if self.tracker.target.is_some() {
                if !self.tracker.step_target(&mut batch) {
                    self.tracker.clear_continuations();
                    batch.out.clear();
                    return PollOutcome::Fenced;
                }
                continue;
            }
            if self.tracker.diff.is_some() {
                if !self.tracker.is_live_namespace() {
                    self.tracker.clear_continuations();
                    batch.out.clear();
                    return PollOutcome::Fenced;
                }
                self.tracker.step_diff(batch.budget);
                continue;
            }
            match self.stream.as_mut().poll_next(cx) {
                Poll::Pending => return PollOutcome::Pending,
                Poll::Ready(None) => {
                    self.starting = false;
                    return PollOutcome::Ended;
                }
                Poll::Ready(Some(event)) => {
                    if !self.tracker.is_live_namespace() {
                        self.tracker.clear_continuations();
                        batch.out.clear();
                        return PollOutcome::Fenced;
                    }
                    batch.budget.units -= 1;
                    if matches!(&event, Ok(WatchEvent::InitDone) | Err(_)) {
                        self.starting = false;
                    }
                    if !self.tracker.handle_event(event, &mut batch) {
                        self.tracker.clear_continuations();
                        batch.out.clear();
                        return PollOutcome::Fenced;
                    }
                }
            }
        }
    }
}

#[derive(Default)]
struct ReadyQueueState {
    ready: VecDeque<Arc<PairWake>>,
    waker: Option<Waker>,
    closed: bool,
}

#[derive(Default)]
struct ReadyQueue {
    state: parking_lot::Mutex<ReadyQueueState>,
}

impl ReadyQueue {
    fn register_waker(&self, waker: &Waker) {
        let mut state = self.state.lock();
        if state.waker.as_ref().is_none_or(|w| !w.will_wake(waker)) {
            state.waker = Some(waker.clone());
        }
    }

    fn push_ready_no_wake(&self, item: Arc<PairWake>) {
        if !item.queued.swap(true, Ordering::SeqCst) {
            self.state.lock().ready.push_back(item);
        }
    }

    fn pop(&self) -> Option<Arc<PairWake>> {
        self.state.lock().ready.pop_front()
    }

    fn has_ready(&self) -> bool {
        !self.state.lock().ready.is_empty()
    }
}

struct PairWake {
    ns: String,
    epoch: u64,
    queued: AtomicBool,
    queue: Weak<ReadyQueue>,
}

impl PairWake {
    fn enqueue(self: Arc<Self>) {
        if !self.queued.swap(true, Ordering::SeqCst) {
            let Some(queue) = self.queue.upgrade() else {
                return;
            };
            let waker = {
                let mut state = queue.state.lock();
                if state.closed {
                    None
                } else {
                    state.ready.push_back(self);
                    state.waker.take()
                }
            };
            if let Some(waker) = waker {
                waker.wake();
            }
        }
    }
}

impl Wake for PairWake {
    fn wake(self: Arc<Self>) {
        self.enqueue();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        Arc::clone(self).enqueue();
    }
}

struct NamespaceWatchPair {
    epoch: u64,
    wake: Arc<PairWake>,
    secret: TrackedWatcher<Secret>,
    config_map: TrackedWatcher<ConfigMap>,
    pending_refs: VecDeque<ObjectRef<DynamicObject>>,
    next_secret: bool,
    secret_ended: bool,
    cm_ended: bool,
}

impl NamespaceWatchPair {
    fn is_starting(&self) -> bool {
        self.secret.starting || self.config_map.starting
    }

    fn poll_next_ref(
        &mut self,
        cx: &mut Context<'_>,
        gvk: &ApiResource,
        budget: &mut PollBudget,
    ) -> (Option<ObjectRef<DynamicObject>>, bool) {
        if let Some(item) = self.pending_refs.pop_front() {
            if !self.secret.tracker.is_live_namespace() {
                self.pending_refs.clear();
                return (None, true);
            }
            return (Some(item), false);
        }
        let secret_first = self.next_secret;
        self.next_secret = !self.next_secret;
        for poll_secret in [secret_first, !secret_first] {
            if budget.exhausted() {
                break;
            }
            let outcome = if poll_secret {
                if self.secret_ended {
                    continue;
                }
                self.secret
                    .poll_next_ref(cx, gvk, budget, &mut self.pending_refs)
            } else {
                if self.cm_ended {
                    continue;
                }
                self.config_map
                    .poll_next_ref(cx, gvk, budget, &mut self.pending_refs)
            };
            match outcome {
                PollOutcome::Ready => return (self.pending_refs.pop_front(), false),
                PollOutcome::Fenced => return (None, true),
                PollOutcome::Ended => {
                    if poll_secret {
                        self.secret_ended = true;
                    } else {
                        self.cm_ended = true;
                    }
                }
                PollOutcome::Pending => {}
            }
        }
        (None, self.secret_ended && self.cm_ended)
    }
}

#[derive(Default)]
struct NamespaceSyncState {
    active: bool,
    cursor: Option<String>,
    dirty_first: bool,
    scratch: Vec<(String, Option<u64>)>,
}

struct NamespaceWatchScheduler {
    client: kube::Client,
    kind: &'static str,
    api_version: String,
    gvk: ApiResource,
    inventory: WatchInventory,
    watch_owned_secrets: bool,
    wakeup: Pin<Box<dyn Stream<Item = ()> + Send>>,
    need_sync: bool,
    sync: NamespaceSyncState,
    pending: BTreeMap<String, u64>,
    starting: BTreeMap<String, NamespaceWatchPair>,
    active: BTreeMap<String, NamespaceWatchPair>,
    ready: Arc<ReadyQueue>,
    start_cursor: Option<String>,
    starting_cursor: Option<String>,
    poll_active_first: bool,
}

impl NamespaceWatchScheduler {
    fn make_pair(&self, ns: &str, epoch: u64) -> NamespaceWatchPair {
        let make_tracker = |match_secret_refs, match_owner, init_bit| RelatedWatchTracker {
            inventory: self.inventory.clone(),
            namespace: ns.to_owned(),
            epoch,
            kind: self.kind,
            api_version: self.api_version.clone(),
            match_secret_refs,
            match_owner,
            committed: BTreeMap::new(),
            staging: None,
            initialized: false,
            init_bit,
            catchup_more: false,
            diff: None,
            target: None,
        };
        NamespaceWatchPair {
            epoch,
            wake: Arc::new(PairWake {
                ns: ns.to_owned(),
                epoch,
                queued: AtomicBool::new(false),
                queue: Arc::downgrade(&self.ready),
            }),
            secret: TrackedWatcher {
                tracker: make_tracker(true, self.watch_owned_secrets, INIT_SECRET),
                stream: watcher::watcher(
                    Api::<PartialObjectMeta<Secret>>::namespaced(self.client.clone(), ns),
                    Default::default(),
                )
                .default_backoff()
                .boxed(),
                starting: true,
            },
            config_map: TrackedWatcher {
                tracker: make_tracker(false, true, INIT_CM),
                stream: watcher::watcher(
                    Api::<PartialObjectMeta<ConfigMap>>::namespaced(self.client.clone(), ns),
                    Default::default(),
                )
                .default_backoff()
                .boxed(),
                starting: true,
            },
            pending_refs: VecDeque::new(),
            next_secret: true,
            secret_ended: false,
            cm_ended: false,
        }
    }

    fn apply_namespace_update(&mut self, ns: String, desired_epoch: Option<u64>) {
        let Some(epoch) = desired_epoch else {
            self.active.remove(&ns);
            self.starting.remove(&ns);
            self.pending.remove(&ns);
            return;
        };
        if self.active.get(&ns).is_some_and(|p| p.epoch == epoch)
            || self.starting.get(&ns).is_some_and(|p| p.epoch == epoch)
        {
            self.pending.remove(&ns);
            return;
        }
        if !self.inventory.is_live_namespace(&ns, epoch) {
            return;
        }
        self.active.remove(&ns);
        self.starting.remove(&ns);
        self.pending.insert(ns, epoch);
    }

    fn sync_desired(&mut self) -> bool {
        let more = self.inventory.take_namespace_updates(
            &mut self.sync,
            &self.active,
            &self.starting,
            &self.pending,
        );
        let mut scratch = std::mem::take(&mut self.sync.scratch);
        for (ns, desired_epoch) in scratch.drain(..) {
            self.apply_namespace_update(ns, desired_epoch);
        }
        self.sync.scratch = scratch;
        more
    }

    fn pop_next_pending(&mut self) -> Option<(String, u64)> {
        let next_key = match self.start_cursor.as_deref() {
            Some(cursor) => self
                .pending
                .range::<str, _>((Bound::Excluded(cursor), Bound::Unbounded))
                .next()
                .or_else(|| self.pending.iter().next()),
            None => self.pending.iter().next(),
        }
        .map(|(ns, _)| ns.clone())?;
        let epoch = self.pending.remove(&next_key)?;
        self.start_cursor = Some(next_key.clone());
        Some((next_key, epoch))
    }

    fn poll_starting(
        &mut self,
        cx: &mut Context<'_>,
        budget: &mut PollBudget,
    ) -> Option<ObjectRef<DynamicObject>> {
        let start = self.starting_cursor.clone();
        let mut hit = None;
        let mut finished = Vec::new();
        let mut promoted = Vec::new();
        let mut step = |ns: &String, pair: &mut NamespaceWatchPair, budget: &mut PollBudget| {
            let was_starting = pair.is_starting();
            let before = *budget;
            let (item, dead) = pair.poll_next_ref(cx, &self.gvk, budget);
            let used = budget.units < before.units || budget.refs < before.refs;
            if dead {
                finished.push((ns.clone(), pair.epoch));
            } else if was_starting && !pair.is_starting() {
                promoted.push((ns.clone(), pair.epoch));
            }
            if item.is_some() || used {
                self.starting_cursor = Some(ns.clone());
            }
            item
        };
        let iter1 = match start.as_deref() {
            Some(k) => self
                .starting
                .range_mut::<str, _>((Bound::Excluded(k), Bound::Unbounded)),
            None => self.starting.range_mut::<str, _>(..),
        };
        for (ns, pair) in iter1 {
            if let Some(item) = step(ns, pair, budget) {
                hit = Some(item);
                break;
            }
            if budget.exhausted() {
                break;
            }
        }
        if hit.is_none()
            && !budget.exhausted()
            && let Some(k) = start.as_deref()
        {
            for (ns, pair) in self
                .starting
                .range_mut::<str, _>((Bound::Unbounded, Bound::Included(k)))
            {
                if let Some(item) = step(ns, pair, budget) {
                    hit = Some(item);
                    break;
                }
                if budget.exhausted() {
                    break;
                }
            }
        }
        for (ns, epoch) in finished {
            if self.starting.get(&ns).is_some_and(|p| p.epoch == epoch) {
                self.starting.remove(&ns);
            }
        }
        for (ns, epoch) in promoted {
            if self.starting.get(&ns).is_some_and(|p| p.epoch == epoch)
                && let Some(pair) = self.starting.remove(&ns)
            {
                let wake = Arc::clone(&pair.wake);
                self.active.insert(ns, pair);
                self.ready.push_ready_no_wake(wake);
            }
        }
        hit
    }

    fn poll_active(&mut self, budget: &mut PollBudget) -> Option<ObjectRef<DynamicObject>> {
        while !budget.exhausted() {
            let Some(wake) = self.ready.pop() else {
                break;
            };
            let Some(pair) = self
                .active
                .get_mut(&wake.ns)
                .filter(|p| p.epoch == wake.epoch)
            else {
                budget.units -= 1;
                continue;
            };
            wake.queued.store(false, Ordering::SeqCst);
            let pair_waker = Waker::from(Arc::clone(&wake));
            let mut pair_cx = Context::from_waker(&pair_waker);
            let (hit, dead) = pair.poll_next_ref(&mut pair_cx, &self.gvk, budget);
            if dead {
                self.active.remove(&wake.ns);
            } else if hit.is_some() || budget.exhausted() {
                self.ready.push_ready_no_wake(wake);
            }
            if hit.is_some() {
                return hit;
            }
        }
        None
    }
}

impl Stream for NamespaceWatchScheduler {
    type Item = ObjectRef<DynamicObject>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        this.ready.register_waker(cx.waker());
        while let Poll::Ready(Some(())) = this.wakeup.as_mut().poll_next(cx) {
            this.need_sync = true;
        }
        if this.need_sync {
            this.need_sync = this.sync_desired();
        }
        let mut started = 0;
        let mut checked = 0;
        while this.starting.len() < MAX_CONCURRENT_INIT_PAIRS
            && started < MAX_STARTS_PER_TURN
            && checked < MAX_DIRTY_NAMESPACES
        {
            let Some((ns, epoch)) = this.pop_next_pending() else {
                break;
            };
            checked += 1;
            if !this.inventory.is_live_namespace(&ns, epoch) {
                continue;
            }
            let pair = this.make_pair(&ns, epoch);
            this.starting.insert(ns, pair);
            started += 1;
        }
        let mut budget = PollBudget::new();
        let active_first = this.poll_active_first;
        this.poll_active_first = !this.poll_active_first;
        let mut item = None;
        for is_active in [active_first, !active_first] {
            if item.is_some() || budget.exhausted() {
                break;
            }
            item = if is_active {
                this.poll_active(&mut budget)
            } else {
                this.poll_starting(cx, &mut budget)
            };
        }
        if let Some(item) = item {
            Poll::Ready(Some(item))
        } else {
            if this.need_sync
                || budget.exhausted()
                || this.ready.has_ready()
                || (!this.pending.is_empty() && this.starting.len() < MAX_CONCURRENT_INIT_PAIRS)
            {
                cx.waker().wake_by_ref();
            }
            Poll::Pending
        }
    }
}

impl Drop for NamespaceWatchScheduler {
    fn drop(&mut self) {
        let (ready, waker) = {
            let mut state = self.ready.state.lock();
            state.closed = true;
            (std::mem::take(&mut state.ready), state.waker.take())
        };
        drop((ready, waker));
    }
}

/// Build the bounded, coalesced per-namespace metadata-only related watch stream for Secrets and
/// ConfigMaps (never requesting cluster-wide Secret or ConfigMap access).
fn related_watch_stream(
    client: kube::Client,
    kind: &'static str,
    inventory: WatchInventory,
    wakeup: watch::Receiver<u64>,
    watch_owned_secrets: bool,
) -> Pin<Box<dyn Stream<Item = ObjectRef<DynamicObject>> + Send>> {
    Box::pin(NamespaceWatchScheduler {
        client,
        kind,
        api_version: format!("{GROUP}/{VERSION}"),
        gvk: api_resource(kind),
        inventory,
        watch_owned_secrets,
        wakeup: stream::unfold(wakeup, |mut rx| async move {
            rx.changed().await.ok().map(|()| ((), rx))
        })
        .boxed(),
        need_sync: true,
        sync: NamespaceSyncState::default(),
        pending: BTreeMap::new(),
        starting: BTreeMap::new(),
        active: BTreeMap::new(),
        ready: Arc::new(ReadyQueue::default()),
        start_cursor: None,
        starting_cursor: None,
        poll_active_first: false,
    })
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
        expected_uid: Option<&str>,
    ) -> impl Future<Output = Result<Option<Duration>, ()>> + Send;

    fn sweep_interval(&self) -> Option<Duration> {
        None
    }

    fn sweep_tick(&self, _ctx: &ControllerContext) -> impl Future<Output = ()> + Send {
        std::future::ready(())
    }

    fn reset_sweep(&self) {}
}

struct WatchState<C> {
    ctx: ControllerContext,
    controller: C,
    inventory: WatchInventory,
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

enum RelistPhase {
    Idle,
    Receiving(Box<StagedRelist>),
    Finalizing(Box<StagedRelist>),
    Emitting(BTreeMap<CrKey, DynamicObject>),
}

struct PrimaryWatchStream<C: WatchedController, S> {
    stream: S,
    inventory: WatchInventory,
    phase: RelistPhase,
    disposal: VecDeque<DisposalItem>,
    _marker: std::marker::PhantomData<fn() -> C>,
}

impl<C: WatchedController, S> PrimaryWatchStream<C, S> {
    fn new(stream: S, inventory: WatchInventory) -> Self {
        Self {
            stream,
            inventory,
            phase: RelistPhase::Idle,
            disposal: VecDeque::new(),
            _marker: std::marker::PhantomData,
        }
    }

    fn enqueue_staged_disposal(&mut self, staged: Box<StagedRelist>) {
        let staged = *staged;
        if let Some(edge) = staged.edge_update {
            self.disposal.push_back(DisposalItem::EdgeUpdate(edge));
        }
        if !staged.changed.is_empty() {
            self.disposal
                .push_back(DisposalItem::Changed(staged.changed));
        }
        if !staged.retire_uids.is_empty() {
            self.disposal
                .push_back(DisposalItem::DiscardRetireUids(staged.retire_uids));
        }
        if !staged.committed.is_empty() {
            self.disposal.push_back(DisposalItem::Committed {
                map: staged.committed,
                cur_secrets: None,
            });
        }
        if !staged.secret_refs.is_empty() {
            self.disposal.push_back(DisposalItem::SecretRefs {
                map: staged.secret_refs,
                cur_ns: None,
                cur_crs: None,
            });
        }
        if !staged.live_namespaces.is_empty() {
            self.disposal
                .push_back(DisposalItem::DiscardLiveNamespaces(staged.live_namespaces));
        }
    }

    fn discard_staged(&mut self) {
        match std::mem::replace(&mut self.phase, RelistPhase::Idle) {
            RelistPhase::Receiving(staged) | RelistPhase::Finalizing(staged) => {
                self.enqueue_staged_disposal(staged);
            }
            RelistPhase::Emitting(changed) => {
                if !changed.is_empty() {
                    self.disposal.push_back(DisposalItem::Changed(changed));
                }
            }
            RelistPhase::Idle => {}
        }
    }

    fn pending_edges_empty(&self) -> bool {
        match &self.phase {
            RelistPhase::Receiving(staged) | RelistPhase::Finalizing(staged) => {
                staged.edge_update.is_none()
            }
            RelistPhase::Idle | RelistPhase::Emitting(_) => true,
        }
    }

    fn step_pending_edges(&mut self, budget: &mut PollBudget) -> bool {
        let staged = match &mut self.phase {
            RelistPhase::Receiving(staged) | RelistPhase::Finalizing(staged) => staged,
            RelistPhase::Idle | RelistPhase::Emitting(_) => return true,
        };
        if let Some(edge) = staged.edge_update.as_mut() {
            if edge.step(&mut staged.secret_refs, budget) {
                staged.edge_update = None;
                true
            } else {
                false
            }
        } else {
            true
        }
    }

    fn step_disposal(&mut self, budget: &mut PollBudget) {
        let mut delay_check: Option<Vec<(String, u64)>> = None;
        let mut ns_check: Option<Vec<(String, u64)>> = None;
        while budget.units > 0 {
            let Some(task) = self.disposal.front_mut() else {
                break;
            };
            let done = match task {
                DisposalItem::Committed { map, cur_secrets } => {
                    if let Some(secrets) = cur_secrets.as_mut() {
                        if secrets.pop_first().is_some() {
                            budget.units -= 1;
                            false
                        } else {
                            *cur_secrets = None;
                            false
                        }
                    } else if let Some((_, entry)) = map.pop_first() {
                        budget.units -= 1;
                        if !entry.secrets.is_empty() {
                            *cur_secrets = Some(entry.secrets);
                        }
                        false
                    } else {
                        true
                    }
                }
                DisposalItem::SecretRefs {
                    map,
                    cur_ns,
                    cur_crs,
                } => {
                    if let Some(crs) = cur_crs.as_mut() {
                        if crs.pop_first().is_some() {
                            budget.units -= 1;
                            false
                        } else {
                            *cur_crs = None;
                            false
                        }
                    } else if let Some(by_secret) = cur_ns.as_mut() {
                        if let Some((_, crs)) = by_secret.pop_first() {
                            budget.units -= 1;
                            if !crs.is_empty() {
                                *cur_crs = Some(crs);
                            }
                            false
                        } else {
                            *cur_ns = None;
                            false
                        }
                    } else if let Some((_, by_secret)) = map.pop_first() {
                        budget.units -= 1;
                        if !by_secret.is_empty() {
                            *cur_ns = Some(by_secret);
                        }
                        false
                    } else {
                        true
                    }
                }
                DisposalItem::LiveNamespaces(map) => {
                    if let Some((ns, live)) = map.pop_first() {
                        budget.units -= 1;
                        ns_check.get_or_insert_with(Vec::new).push((ns, live.epoch));
                        false
                    } else {
                        true
                    }
                }
                DisposalItem::DiscardLiveNamespaces(map) => {
                    if map.pop_first().is_some() {
                        budget.units -= 1;
                        false
                    } else {
                        true
                    }
                }
                DisposalItem::RetireUids(map) => {
                    if let Some((_, pair)) = map.pop_first() {
                        budget.units -= 1;
                        delay_check.get_or_insert_with(Vec::new).push(pair);
                        false
                    } else {
                        true
                    }
                }
                DisposalItem::DiscardRetireUids(map) => {
                    if map.pop_first().is_some() {
                        budget.units -= 1;
                        false
                    } else {
                        true
                    }
                }
                DisposalItem::Changed(map) => {
                    if map.pop_first().is_some() {
                        budget.units -= 1;
                        false
                    } else {
                        true
                    }
                }
                DisposalItem::Names(set) => {
                    if set.pop_first().is_some() {
                        budget.units -= 1;
                        false
                    } else {
                        true
                    }
                }
                DisposalItem::EdgeUpdate(edge) => {
                    if edge.old.pop_first().is_some() || edge.new.pop_first().is_some() {
                        budget.units -= 1;
                        false
                    } else {
                        true
                    }
                }
            };
            if done {
                self.disposal.pop_front();
            }
        }
        if let Some(pairs) = delay_check {
            self.inventory.retire_delays_batch(pairs);
        }
        if let Some(pairs) = ns_check {
            self.inventory.clean_ns_init_batch(pairs);
        }
    }

    fn step_finalize(&mut self, budget: &mut PollBudget) {
        let RelistPhase::Finalizing(staged) = &mut self.phase else {
            return;
        };
        if budget.units == 0 {
            return;
        }
        let done = {
            let inner = self.inventory.inner.read();
            if inner.generation != staged.base_gen {
                drop(inner);
                self.discard_staged();
                return;
            }
            if staged.matched_existing == inner.committed.len() {
                true
            } else {
                let bound = match staged.scan_cursor.as_ref() {
                    Some(k) => (Bound::Excluded(k), Bound::Unbounded),
                    None => (Bound::Unbounded, Bound::Unbounded),
                };
                let mut exhausted = true;
                let mut last: Option<CrKey> = None;
                for (key, old_entry) in inner.committed.range(bound) {
                    if budget.units == 0 {
                        exhausted = false;
                        break;
                    }
                    budget.units -= 1;
                    last = Some(key.clone());
                    if !staged.committed.contains_key(key) {
                        staged
                            .retire_uids
                            .insert(key.clone(), (old_entry.uid.clone(), old_entry.birth_gen));
                    }
                }
                if !exhausted {
                    staged.scan_cursor = last;
                }
                exhausted
            }
        };
        if !done {
            return;
        }
        let RelistPhase::Finalizing(staged) = std::mem::replace(&mut self.phase, RelistPhase::Idle)
        else {
            return;
        };
        match self.inventory.publish_relist(staged) {
            Ok(published) => {
                if !published.retire_uids.is_empty() {
                    self.disposal
                        .push_front(DisposalItem::RetireUids(published.retire_uids));
                }
                if !published.old_committed.is_empty() {
                    self.disposal.push_back(DisposalItem::Committed {
                        map: published.old_committed,
                        cur_secrets: None,
                    });
                }
                if !published.old_secret_refs.is_empty() {
                    self.disposal.push_back(DisposalItem::SecretRefs {
                        map: published.old_secret_refs,
                        cur_ns: None,
                        cur_crs: None,
                    });
                }
                if !published.old_live_ns.is_empty() {
                    self.disposal
                        .push_back(DisposalItem::LiveNamespaces(published.old_live_ns));
                }
                if let Some(dirty) = published.old_dirty
                    && !dirty.is_empty()
                {
                    self.disposal.push_back(DisposalItem::Names(dirty));
                }
                if !published.changed.is_empty() {
                    self.phase = RelistPhase::Emitting(published.changed);
                }
            }
            Err(aborted) => {
                self.enqueue_staged_disposal(aborted);
            }
        }
    }

    fn handle_event(
        &mut self,
        event: Result<WatchEvent<DynamicObject>, watcher::Error>,
        budget: &mut PollBudget,
    ) -> Option<DynamicObject> {
        match event {
            Err(_) => {
                // Discard incomplete relist without stalling unrelated namespace watches.
                self.discard_staged();
            }
            Ok(WatchEvent::Init) => {
                self.discard_staged();
                self.phase = RelistPhase::Receiving(Box::new(self.inventory.begin_relist()));
            }
            Ok(WatchEvent::InitApply(obj)) => {
                if let RelistPhase::Receiving(staged) = &mut self.phase
                    && let Some((key, entry)) = extract_cr::<C>(&obj)
                {
                    let (ok, old_secrets) =
                        self.inventory.stage_apply(staged, key, entry, obj, budget);
                    if !ok {
                        self.discard_staged();
                    } else if let Some(old) = old_secrets {
                        self.disposal.push_back(DisposalItem::Names(old));
                    }
                }
            }
            Ok(WatchEvent::InitDone) => {
                if let RelistPhase::Receiving(staged) =
                    std::mem::replace(&mut self.phase, RelistPhase::Idle)
                {
                    self.phase = RelistPhase::Finalizing(staged);
                }
            }
            Ok(WatchEvent::Apply(obj)) => {
                if let Some((key, entry)) = extract_cr::<C>(&obj)
                    && self.inventory.apply_live(key, entry)
                {
                    return Some(obj);
                }
            }
            Ok(WatchEvent::Delete(obj)) => {
                if let Some((key, uid)) = cr_key_uid(&obj, C::KIND) {
                    self.inventory.delete_live(&key, &uid);
                }
            }
        }
        None
    }
}

impl<C: WatchedController, S> Stream for PrimaryWatchStream<C, S>
where
    S: Stream<Item = Result<WatchEvent<DynamicObject>, watcher::Error>> + Unpin,
{
    type Item = Result<DynamicObject, watcher::Error>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        let mut budget = PollBudget::new();

        if !this.step_pending_edges(&mut budget) {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }

        if matches!(this.phase, RelistPhase::Finalizing(_)) {
            this.step_finalize(&mut budget);
            if matches!(this.phase, RelistPhase::Finalizing(_)) || budget.units == 0 {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
        }

        if let RelistPhase::Emitting(changed) = &mut this.phase {
            if let Some((_, obj)) = changed.pop_first() {
                budget.units -= 1;
                if changed.is_empty() {
                    this.phase = RelistPhase::Idle;
                }
                this.step_disposal(&mut budget);
                return Poll::Ready(Some(Ok(obj)));
            }
            this.phase = RelistPhase::Idle;
        }

        if !this.disposal.is_empty() {
            this.step_disposal(&mut budget);
            if !this.disposal.is_empty() || budget.units == 0 {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
        }

        while budget.units > 0 {
            match Pin::new(&mut this.stream).poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(None),
                Poll::Ready(Some(event)) => {
                    budget.units -= 1;
                    if let Some(obj) = this.handle_event(event, &mut budget) {
                        return Poll::Ready(Some(Ok(obj)));
                    }
                    if !this.pending_edges_empty()
                        || matches!(
                            this.phase,
                            RelistPhase::Finalizing(_) | RelistPhase::Emitting(_)
                        )
                        || !this.disposal.is_empty()
                    {
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                }
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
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
    let (inventory, wakeup) = WatchInventory::new();

    // Drop obsolete deletes for reused names before they reach the reflector store.
    let del_guard = inventory.clone();
    let filtered = watcher::watcher(api, Default::default())
        .default_backoff()
        .filter(move |event| {
            let keep = match event {
                Ok(WatchEvent::Delete(obj)) => cr_key_uid(obj, C::KIND)
                    .is_some_and(|(key, uid)| del_guard.should_apply_delete(&key, &uid)),
                _ => true,
            };
            std::future::ready(keep)
        });

    let trigger = PrimaryWatchStream::<C, _>::new(
        Box::pin(reflector::reflector(writer, filtered)),
        inventory.clone(),
    );

    let related = related_watch_stream(
        client,
        C::KIND,
        inventory.clone(),
        wakeup,
        C::WATCH_OWNED_SECRETS,
    );
    let ctrl = Controller::for_stream_with(trigger, reader, res)
        .with_config(Config::default().concurrency(ctx.config.max_concurrent_reconciles as u16))
        .reconcile_on(related);
    let loop_ctx = ctx.clone();
    let loop_ctrl = controller.clone();
    let shutdown_inventory = inventory.clone();
    let state = Arc::new(WatchState {
        ctx,
        controller,
        inventory,
    });
    let events = ctrl.run(
        |obj, state: Arc<WatchState<C>>| {
            async move {
                let Some(uid) = obj.uid() else {
                    return Ok::<_, std::convert::Infallible>(Action::await_change());
                };
                let ns = obj.namespace().unwrap_or_default();
                let name = obj.name_any();
                let key = CrKey {
                    namespace: ns.clone(),
                    kind: C::KIND,
                    name: name.clone(),
                };
                let Some(start_init) = state.inventory.begin_reconcile(&key, &uid) else {
                    return Ok(Action::await_change());
                };
                let action = match state
                    .controller
                    .reconcile_watched(state.ctx.clone(), ns, name, Some(&uid))
                    .await
                {
                    Ok(hint) => match state.inventory.finish_reconcile_ok(
                        &key,
                        &uid,
                        start_init,
                        C::WATCH_OWNED_SECRETS,
                    ) {
                        Some(true) => Action::requeue(Duration::ZERO),
                        Some(false) => {
                            let resync = state
                                .ctx
                                .config
                                .jittered_resync_interval(getrandom::u64().unwrap_or_default());
                            Action::requeue(hint.map_or(resync, |h| h.min(resync)))
                        }
                        None => Action::await_change(),
                    },
                    Err(()) => match state.inventory.record_failure(&key, &uid) {
                        Some(delay) => Action::requeue(delay),
                        None => Action::await_change(),
                    },
                };
                Ok::<_, std::convert::Infallible>(action)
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

    struct SweepResetGuard<C: WatchedController>(C);
    impl<C: WatchedController> Drop for SweepResetGuard<C> {
        fn drop(&mut self) {
            self.0.reset_sweep();
        }
    }
    let _sweep_reset = SweepResetGuard(loop_ctrl.clone());
    let mut active_sweep: Option<Pin<Box<dyn Future<Output = ()> + Send>>> = None;

    tokio::pin!(events);
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                shutdown_inventory.stop_all();
                return Ok(());
            }
            _ = async {
                match sweep_tick.as_mut() {
                    Some(tick) => { tick.tick().await; }
                    None => std::future::pending::<()>().await,
                }
            } => if active_sweep.is_none() {
                let (ctx, ctrl) = (loop_ctx.clone(), loop_ctrl.clone());
                active_sweep = Some(Box::pin(async move { ctrl.sweep_tick(&ctx).await }));
            },
            () = async {
                if let Some(fut) = active_sweep.as_mut() { fut.await; }
            }, if active_sweep.is_some() => active_sweep = None,
            event = events.next() => {
                if event.is_none() {
                    shutdown_inventory.stop_all();
                    return Err(model::Error::backend_message(format!("{} watcher stopped", C::KIND)));
                }
            }
        }
    }
}

#[cfg(test)]
#[tokio::test]
async fn namespace_watch_scheduler_releases_ready_queue_and_parent_waker_on_drop() {
    struct Sentinel(std::sync::atomic::AtomicUsize);
    impl Wake for Sentinel {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
    let (inventory, _) = WatchInventory::new();
    let (svc, _h) =
        tower_test::mock::pair::<Request<kube::client::Body>, http::Response<kube::client::Body>>();
    let ready = Arc::new(ReadyQueue::default());
    let parent = Arc::new(Sentinel(0.into()));
    let pw = Waker::from(Arc::clone(&parent));
    ready.register_waker(&pw);
    let mut sched = NamespaceWatchScheduler {
        client: kube::Client::new(svc, "default"),
        kind: "GamjaStack",
        api_version: format!("{GROUP}/{VERSION}"),
        gvk: api_resource("GamjaStack"),
        inventory,
        watch_owned_secrets: true,
        wakeup: stream::pending().boxed(),
        need_sync: false,
        sync: NamespaceSyncState::default(),
        pending: BTreeMap::new(),
        starting: BTreeMap::new(),
        active: BTreeMap::new(),
        ready,
        start_cursor: None,
        starting_cursor: None,
        poll_active_first: false,
    };
    let pair = |s: &NamespaceWatchScheduler, ns: &str, epoch, refs| {
        let live = LiveNs {
            epoch,
            init: Arc::new(AtomicU8::new(INIT_SECRET | INIT_CM)),
        };
        s.inventory
            .inner
            .write()
            .live_namespaces
            .insert(ns.into(), live);
        let mut p = s.make_pair(ns, epoch);
        p.pending_refs = (0..refs)
            .map(|i| ObjectRef::new_with(&format!("s{i}"), s.gvk.clone()).within(ns))
            .collect();
        p
    };
    fn one<T: Send + 'static>(
        e: WatchEvent<T>,
    ) -> Pin<Box<dyn Stream<Item = Result<WatchEvent<T>, watcher::Error>> + Send>> {
        stream::iter([Ok(e)]).chain(stream::pending()).boxed()
    }
    let (mut b, mut b1) = (PollBudget::new(), PollBudget { units: 1, refs: 1 });
    let mut promo = pair(&sched, "promo", 1, 0);
    promo.secret.stream = one(WatchEvent::InitDone);
    promo.config_map.stream = one(WatchEvent::InitDone);
    let promo_wake = Waker::from(Arc::clone(&promo.wake));
    let mut weaks = vec![Arc::downgrade(&promo.wake)];
    sched.starting.insert("promo".into(), promo);
    let mut cx = Context::from_waker(&pw);
    assert!(sched.poll_starting(&mut cx, &mut b).is_none());
    let (hot, mut exh) = (pair(&sched, "hot", 1, 1), pair(&sched, "exh", 1, 0));
    exh.secret.stream = one(WatchEvent::Apply(PartialObjectMeta::default()));
    for p in [hot, exh] {
        weaks.push(Arc::downgrade(&p.wake));
        sched.ready.push_ready_no_wake(Arc::clone(&p.wake));
        sched.active.insert(p.wake.ns.clone(), p);
    }
    assert!(sched.poll_active(&mut PollBudget::new()).is_some());
    assert!(sched.poll_active(&mut b1).is_none());
    let stale_wake = Waker::from(Arc::clone(&pair(&sched, "re", 1, 1).wake));
    let live = pair(&sched, "re", 2, 1);
    weaks.push(Arc::downgrade(&live.wake));
    stale_wake.wake_by_ref();
    sched.ready.push_ready_no_wake(Arc::clone(&live.wake));
    sched.active.insert("re".into(), live);
    assert!(sched.poll_active(&mut b).is_some() && sched.ready.has_ready());
    let weak_q = Arc::downgrade(&sched.ready);
    sched.ready.register_waker(&pw);
    let t = std::thread::spawn(move || (0..16).for_each(|_| stale_wake.wake_by_ref()));
    drop((pw, sched));
    t.join().expect("waker thread");
    promo_wake.wake_by_ref();
    assert_eq!((weak_q.strong_count(), Arc::strong_count(&parent)), (0, 1));
    drop(promo_wake);
    assert!(weaks.iter().all(|w| w.strong_count() == 0));
}
