//! Shared Kubernetes reconciliation primitives for `GamjaStack` and `GamjaPreview`.

mod inventory;
mod watch;

pub(crate) use watch::WatchedController;

use crate::{
    ControllerContext, IdentityError,
    secret_resolver::{Checkpoint, Failure, Resolver, Version},
};
use contracts::stack_rpc::Summary;
use k8s_openapi::{
    ByteString,
    api::core::v1::{ConfigMap, Event, Secret},
    apimachinery::pkg::apis::meta::v1::OwnerReference,
    jiff::Timestamp,
};
use kube::{
    Api, Resource, ResourceExt,
    api::{DeleteParams, DynamicObject, Patch, PatchParams, PostParams, Preconditions},
    core::{ApiResource, GroupVersionKind},
};
use serde_json::{Value, json};
use stack::{
    deploy::DeployError,
    engine::{ChangeAction, DriftReport, DriverError, EngineError, StackTarget, StateError},
};
use stack_client::StackRegistryClient;
use std::{collections::BTreeMap, sync::Arc, time::Duration};
use transport::public_client::PublicClient;

const GROUP: &str = "stack.gamja.io";
const VERSION: &str = "v1alpha1";
const FINALIZER: &str = "stack.gamja.io/cleanup";
pub const INVALID: &str = "ValidationFailed";
pub(crate) const SECRET: &str = "SecretResolveFailed";
pub(crate) const API: &str = "KubernetesError";
pub const DENIED: &str = "AccessDenied";
pub(crate) const FOREIGN: &str = "ManagedElsewhere";
pub const PLAN: &str = "PlanError";
pub const APPLY: &str = "ApplyFailed";
pub(crate) const READY: &str = "Reconciled";
pub(crate) const EXPIRED: &str = "Expired";
pub const ROLE_ARN_REQUIRED: &str = "RoleArnRequired";
const NAMESPACE_NOT_ENROLLED: &str = "NamespaceNotEnrolled";
const STACK_BUSY: &str = "StackBusy";
pub(crate) const APPLYING: &str = "Applying";
pub(crate) const DRIFTED: &str = "Drifted";
const MAIN_DEPLOYMENT_MISSING: &str = "MainDeploymentMissing";

pub(crate) type Journal = BTreeMap<String, Option<Version>>;

/// Typed reconcile failure carrying a stable Kubernetes condition reason and sanitized message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReconcileError {
    pub reason: &'static str,
    pub message: String,
}

impl ReconcileError {
    pub(crate) fn new(reason: &'static str, message: impl Into<String>) -> Self {
        Self {
            reason,
            message: message.into(),
        }
    }
}

impl From<&'static str> for ReconcileError {
    fn from(reason: &'static str) -> Self {
        Self::new(reason, reason)
    }
}

pub(crate) fn api_resource(kind: &'static str) -> ApiResource {
    ApiResource::from_gvk(&GroupVersionKind::gvk(GROUP, VERSION, kind))
}

/// Parse an operator manager coordinate `"operator:{cluster}/{ns}/{name}"`.
pub(crate) fn parse_operator_manager(manager: &str) -> Option<(&str, &str, &str)> {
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
pub(crate) async fn build_public_client(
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
        DeployError::State(StateError::ManagedElsewhere { .. }) => ReconcileError::from(FOREIGN),
        DeployError::State(StateError::StackBusy { .. }) => ReconcileError::from(STACK_BUSY),
        DeployError::State(ref state) => ReconcileError::new(APPLY, state.to_string()),
        DeployError::Branch(contracts::branch_stack::StackBranchError::Unauthorized(_)) => {
            ReconcileError::from(DENIED)
        }
        DeployError::Branch(_) => ReconcileError::new(APPLY, err.to_string()),
        DeployError::ApplyFailed(failed) => {
            if failed.access_denied {
                ReconcileError::from(DENIED)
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

fn change_action_labels(action: ChangeAction) -> Option<(&'static str, &'static str)> {
    match action {
        ChangeAction::Create => Some(("create", "Created")),
        ChangeAction::Delete => Some(("delete", "Deleted")),
        ChangeAction::Orphan => Some(("orphan", "Orphaned")),
        ChangeAction::NoOp => None,
        _ => Some(("update", "Updated")),
    }
}

pub(crate) fn plan_resource_counts(plan: &stack::engine::Plan, total: usize) -> Value {
    let mut counts = json!({"total": total, "create": 0, "update": 0, "delete": 0, "orphan": 0});
    for change in &plan.changes {
        if let Some((key, _)) = change_action_labels(change.action) {
            counts[key] = json!(counts[key].as_u64().unwrap_or_default() + 1);
        }
    }
    counts
}

/// Fetch a stack registry target and fail closed if another manager owns it.
pub(crate) async fn registry_get_owned(
    client: &Arc<PublicClient>,
    target: &StackTarget,
    manager: &str,
) -> Result<(StackRegistryClient, Summary, Vec<u8>), &'static str> {
    let registry = StackRegistryClient::public(client.clone(), vec![]);
    let (summary, _, stored) = registry.get(target).await.map_err(|_| PLAN)?;
    if summary
        .manager
        .as_ref()
        .is_some_and(|owner| owner != manager)
    {
        return Err(FOREIGN);
    }
    Ok((registry, summary, stored))
}

/// Desired state of the optional `{name}-gamja` output Secret.
pub(crate) enum SecretOutput {
    /// Not managed by this CR kind (`GamjaStack`).
    Unmanaged,
    /// Must be absent if owned by this CR (`GamjaPreview` without `exportSecrets`).
    Absent,
    /// Must match these exported secret bytes (`GamjaPreview` with `exportSecrets`).
    Present(BTreeMap<String, Vec<u8>>),
}

fn is_version_conflict(err: &kube::Error) -> bool {
    matches!(err, kube::Error::Api(e) if matches!(e.code, 409 | 412))
}

/// Shared custom-resource handle encapsulating finalizers, status patches, conditions,
/// events, secret journaling, and owned output ConfigMap/Secret lifecycle.
pub(crate) struct CrRun<'a> {
    pub(crate) ctx: &'a ControllerContext,
    api: Api<DynamicObject>,
    gvk: ApiResource,
    pub(crate) obj: DynamicObject,
    pub(crate) name: String,
    pub(crate) ns: String,
    pub(crate) uid: String,
    pub(crate) cluster: &'a str,
    pub(crate) deleting: bool,
    superseded: bool,
}

impl<'a> CrRun<'a> {
    pub(crate) async fn reconcile<C: WatchedController>(
        controller: &'a C,
        ctx: &'a ControllerContext,
        ns: &str,
        name: &str,
        expected_uid: Option<&str>,
    ) -> Result<Option<Duration>, ReconcileError> {
        let gvk = api_resource(C::KIND);
        let api = Api::<DynamicObject>::namespaced_with(ctx.client.clone(), ns, &gvk);
        let Some(obj) = api.get_opt(name).await.map_err(|_| API)? else {
            return Ok(None);
        };
        let uid = obj.uid().ok_or(API)?;
        if expected_uid.is_some_and(|expected| expected != uid) {
            return Ok(None);
        }
        let deleting = obj.metadata.deletion_timestamp.is_some();
        let mut cr = Self {
            ctx,
            api,
            gvk,
            obj,
            name: name.into(),
            ns: ns.into(),
            uid,
            cluster: controller.cluster_uid(),
            deleting,
            superseded: false,
        };
        let started = std::time::Instant::now();
        let result = match cr.prepare_lifecycle().await {
            Ok(Some(prior)) => controller.reconcile_resource(&mut cr, &prior).await,
            Ok(None) => Ok(None),
            Err(reason) => Err(reason.into()),
        };
        let reason = result.as_ref().err().map_or(READY, |err| err.reason);
        ctx.metrics
            .record_reconcile(C::KIND, reason, started.elapsed());
        if let Err(err) = &result
            && !cr.superseded
        {
            cr.set_outcome_condition(reason, &err.message).await?;
            cr.emit_event(reason, &err.message, true).await;
        }
        result
    }

    pub(crate) fn manager_id(&self) -> String {
        format!("operator:{}/{}/{}", self.cluster, self.ns, self.name)
    }

    /// Confirm the live CR still has the same UID, generation, and deletion state
    /// before publishing status updates or fresh outputs.
    pub(crate) async fn ensure_unchanged(&mut self) -> Result<(), &'static str> {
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
    async fn prepare_lifecycle(&mut self) -> Result<Option<Value>, &'static str> {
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

    fn has_finalizer(&self) -> bool {
        self.obj.finalizers().iter().any(|f| f == FINALIZER)
    }

    fn apply_patch_result(
        &mut self,
        res: Result<DynamicObject, kube::Error>,
    ) -> Result<(), &'static str> {
        self.obj = res.map_err(|err| {
            if is_version_conflict(&err) {
                self.superseded = true;
                APPLYING
            } else {
                API
            }
        })?;
        Ok(())
    }

    pub(crate) async fn set_finalizer(&mut self, add: bool) -> Result<(), &'static str> {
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
        let res = self
            .api
            .patch(&self.name, &PatchParams::default(), &Patch::Merge(patch))
            .await;
        self.apply_patch_result(res)
    }

    pub(crate) async fn save_status(&mut self, status: Value) -> Result<(), &'static str> {
        let patch = json!({
            "metadata": {
                "resourceVersion": self.obj.resource_version().ok_or(API)?
            },
            "status": status
        });
        let res = self
            .api
            .patch_status(&self.name, &PatchParams::default(), &Patch::Merge(patch))
            .await;
        self.apply_patch_result(res)
    }

    pub(crate) fn load_secret_journal(&self) -> Result<Journal, &'static str> {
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

    async fn checkpoint_secrets(&mut self, journal: &Journal) -> Result<(), &'static str> {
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

    /// Atomically patch additional status fields together with `observedGeneration` and outcome conditions.
    pub(crate) async fn save_status_with_outcome(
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
    pub(crate) async fn set_outcome_condition(
        &mut self,
        reason: &'static str,
        message: &str,
    ) -> Result<(), &'static str> {
        self.save_status_with_outcome(json!({}), reason, message)
            .await
    }

    pub(crate) async fn emit_event(&self, reason: &str, message: &str, warning: bool) {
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

    pub(crate) async fn emit_change_events(&self, applied: &[stack::engine::AppliedChange]) {
        for change in applied {
            if let Some((_, reason)) = change_action_labels(change.action) {
                self.emit_event(reason, reason, false).await;
            }
        }
    }

    /// Verify a post-apply observation has no errors or pending changes and that
    /// target ownership and committed spec digest still match before publishing readiness.
    /// Returns the committed inventory size for status resource counts.
    pub(crate) async fn verify_post_apply(
        &mut self,
        registry: &StackRegistryClient,
        target: &StackTarget,
        post_drift: &DriftReport,
        pending_reason: &'static str,
        pending_total: Option<usize>,
    ) -> Result<usize, ReconcileError> {
        if post_drift.plan.has_errors() {
            return Err(deploy_error(DeployError::Engine(EngineError::PlanErrors(
                post_drift.plan.errors.clone(),
            ))));
        }
        if post_drift.has_drift {
            self.ensure_unchanged().await?;
            let total = match pending_total {
                Some(total) => total,
                None => registry
                    .get(target)
                    .await
                    .map_err(|_| PLAN)?
                    .1
                    .inventory()
                    .len(),
            };
            self.save_status(json!({
                "resources": plan_resource_counts(&post_drift.plan, total)
            }))
            .await?;
            return Err(pending_reason.into());
        }
        let manager = self.manager_id();
        let (summary, record, _) = registry.get(target).await.map_err(|_| PLAN)?;
        if summary.manager.as_deref() != Some(manager.as_str()) {
            return Err(FOREIGN.into());
        }
        if summary.spec_digest != post_drift.plan.spec_digest.0 {
            return Err(pending_reason.into());
        }
        Ok(record.inventory().len())
    }

    pub(crate) async fn resolve_secrets(
        &mut self,
        client: &PublicClient,
        input: stack::spec::ValidatedStack,
    ) -> Result<stack::spec::ValidatedStack, &'static str> {
        let mut journal = self.load_secret_journal()?;
        let ns = self.ns.clone();
        let uid = self.uid.clone();
        let resolver = Resolver {
            client,
            cluster_uid: self.cluster,
            namespace: &ns,
            uid: &uid,
        };
        let resolved = resolver
            .resolve(self.ctx.client.clone(), input, &mut journal, self)
            .await
            .map_err(|_| SECRET)?;
        stack::spec::ResolvedStackSpec::try_from(resolved.clone()).map_err(|_| SECRET)?;
        Ok(resolved)
    }

    async fn cleanup_secrets(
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

    /// Publish owned `{name}-gamja` ConfigMap (and optional Secret) for this verified CR run.
    /// Returns the `status.outputs` merge-patch object when managing a Secret slot (`GamjaPreview`).
    pub(crate) async fn publish_outputs(
        &mut self,
        config_map: BTreeMap<String, String>,
        secret: SecretOutput,
    ) -> Result<Value, &'static str> {
        self.ensure_unchanged().await?;
        let name = format!("{}-gamja", self.name);
        // Retire removed credentials before updating the ConfigMap.
        if matches!(secret, SecretOutput::Absent) {
            self.delete_owned_resource::<Secret>(&name).await?;
        }
        self.sync_owned_resource(&name, config_map, ConfigMap::default(), |cm| &mut cm.data)
            .await?;
        match secret {
            SecretOutput::Unmanaged => Ok(Value::Null),
            SecretOutput::Absent => Ok(json!({"configMap": name, "secret": Value::Null})),
            SecretOutput::Present(data) => {
                let encoded = data.into_iter().map(|(k, v)| (k, ByteString(v))).collect();
                let base = Secret {
                    type_: Some("Opaque".into()),
                    ..Default::default()
                };
                self.sync_owned_resource(&name, encoded, base, |s| &mut s.data)
                    .await?;
                Ok(json!({"configMap": name, "secret": name}))
            }
        }
    }

    /// Delete owned `{name}-gamja` Kubernetes output resources for this verified CR run.
    pub(crate) async fn retire_output_objects(
        &mut self,
        include_secret: bool,
    ) -> Result<(), &'static str> {
        self.ensure_unchanged().await?;
        let name = format!("{}-gamja", self.name);
        if include_secret {
            self.delete_owned_resource::<Secret>(&name).await?;
        }
        self.delete_owned_resource::<ConfigMap>(&name).await
    }

    /// Retire owned Kubernetes output resources before cleaning up journaled Secrets Manager entries.
    pub(crate) async fn retire_outputs(
        &mut self,
        client: &PublicClient,
        journal: Journal,
        include_secret: bool,
    ) -> Result<(), &'static str> {
        self.retire_output_objects(include_secret).await?;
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
