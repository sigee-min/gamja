//! Shared Kubernetes reconciliation primitives for `GamjaStack` and `GamjaPreview`.

use crate::{
    ControllerContext, IdentityError,
    secret_resolver::{Checkpoint, Failure, Resolver, Version},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use futures_util::{Stream, StreamExt, stream};
use http::{Request, StatusCode};
use k8s_openapi::{
    ByteString,
    api::core::v1::{ConfigMap, Event, Secret},
    apimachinery::pkg::apis::meta::v1::OwnerReference,
    jiff::Timestamp,
};
use kube::{
    Api, Resource, ResourceExt,
    api::{DeleteParams, DynamicObject, Patch, PatchParams, PostParams},
    core::{ApiResource, GroupVersionKind, PartialObjectMeta},
};
use kube_runtime::{reflector::ObjectRef, watcher};
use serde_json::{Value, json};
use stack::{
    deploy::DeployError,
    engine::{DriverError, EngineError, StateError},
    spec::SecretRef,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    pin::Pin,
    sync::Arc,
};
use tokio::sync::{mpsc, watch};
use tokio_stream::wrappers::UnboundedReceiverStream;
use transport::{
    http_client::{HttpClient, HttpClientConfig},
    public_client::{PublicApiError, PublicClient, ServiceId},
};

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
        .ok_or(ROLE_ARN_REQUIRED)?
        .to_owned();
    let arn = contracts::authz::arn::parse_arn(&role).map_err(|_| INVALID)?;
    if arn.service != "iam"
        || !arn.resource.starts_with("role/")
        || arn.namespace.is_empty()
        || account.is_some_and(|a| a != arn.namespace)
    {
        return Err(INVALID);
    }
    Ok((role, arn.namespace))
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
        HttpClient::new(HttpClientConfig::default()).map_err(|_| DENIED)?,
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
        DeployError::Engine(EngineError::PlanErrors(errors)) => {
            let reason = errors.first().map_or(PLAN, |e| e.reason());
            let message = errors
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("; ");
            ReconcileError::new(reason, message)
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
            if failed.error.contains("AccessDenied") {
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

pub fn is_owned_by_controller(refs: &[OwnerReference], uid: &str) -> bool {
    refs.iter()
        .any(|r| r.uid == uid && r.controller == Some(true))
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
        }))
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
            .map_err(|_| API)?;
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
            .map_err(|_| API)?;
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

    pub async fn set_conditions(
        &mut self,
        ready: bool,
        synced: bool,
        degraded: bool,
        reason: &'static str,
        message: &str,
    ) -> Result<(), &'static str> {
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
        let conditions =
            [("Ready", ready), ("Synced", synced), ("Degraded", degraded)].map(condition);
        self.save_status(json!({
            "observedGeneration": generation,
            "conditions": conditions
        }))
        .await
    }

    /// Standard GamjaStack/GamjaPreview condition transition for a reconcile outcome reason.
    pub async fn set_outcome_condition(
        &mut self,
        reason: &'static str,
        message: &str,
    ) -> Result<(), &'static str> {
        let ready = reason == READY;
        let degraded = !ready
            && reason != APPLYING
            && reason != EXPIRED
            && (self.deleting || !matches!(reason, DRIFTED | STACK_BUSY | FOREIGN));
        self.set_conditions(ready, ready, degraded, reason, message)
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

    pub async fn sync_config_map(
        &self,
        name: &str,
        data: BTreeMap<String, String>,
    ) -> Result<(), &'static str> {
        let api = Api::<ConfigMap>::namespaced(self.ctx.client.clone(), &self.ns);
        let owner = self.obj.controller_owner_ref(&self.gvk).ok_or(API)?;
        let pp = PostParams::default();
        if let Some(mut cm) = api.get_opt(name).await.map_err(|_| API)? {
            if !is_owned_by_controller(cm.owner_references(), &self.uid) {
                return Err(API);
            }
            if cm.data.as_ref() != Some(&data) {
                cm.data = Some(data);
                api.replace(name, &pp, &cm).await.map_err(|_| API)?;
            }
        } else {
            let mut cm = ConfigMap {
                data: Some(data),
                ..Default::default()
            };
            cm.metadata.name = Some(name.to_owned());
            cm.metadata.owner_references = Some(vec![owner]);
            api.create(&pp, &cm).await.map_err(|_| API)?;
        }
        Ok(())
    }

    pub async fn sync_secret(
        &self,
        name: &str,
        data: BTreeMap<String, Vec<u8>>,
    ) -> Result<(), &'static str> {
        let api = Api::<Secret>::namespaced(self.ctx.client.clone(), &self.ns);
        let owner = self.obj.controller_owner_ref(&self.gvk).ok_or(API)?;
        let encoded: BTreeMap<String, ByteString> =
            data.into_iter().map(|(k, v)| (k, ByteString(v))).collect();
        let pp = PostParams::default();
        if let Some(mut secret) = api.get_opt(name).await.map_err(|_| API)? {
            if !is_owned_by_controller(secret.owner_references(), &self.uid) {
                return Err(API);
            }
            if secret.data.as_ref() != Some(&encoded) {
                secret.data = Some(encoded);
                api.replace(name, &pp, &secret).await.map_err(|_| API)?;
            }
        } else {
            let mut secret = Secret {
                data: Some(encoded),
                type_: Some("Opaque".into()),
                ..Default::default()
            };
            secret.metadata.name = Some(name.to_owned());
            secret.metadata.owner_references = Some(vec![owner]);
            api.create(&pp, &secret).await.map_err(|_| API)?;
        }
        Ok(())
    }

    pub async fn delete_owned_config_map(&self, name: &str) -> Result<(), &'static str> {
        let api = Api::<ConfigMap>::namespaced(self.ctx.client.clone(), &self.ns);
        let Some(cm) = api.get_opt(name).await.map_err(|_| API)? else {
            return Ok(());
        };
        if !is_owned_by_controller(cm.owner_references(), &self.uid) {
            return Ok(());
        }
        match api.delete(name, &DeleteParams::default()).await {
            Ok(_) => Ok(()),
            Err(kube::Error::Api(err)) if err.code == 404 => Ok(()),
            Err(_) => Err(API),
        }
    }

    pub async fn delete_owned_secret(&self, name: &str) -> Result<(), &'static str> {
        let api = Api::<Secret>::namespaced(self.ctx.client.clone(), &self.ns);
        let Some(secret) = api.get_opt(name).await.map_err(|_| API)? else {
            return Ok(());
        };
        if !is_owned_by_controller(secret.owner_references(), &self.uid) {
            return Ok(());
        }
        match api.delete(name, &DeleteParams::default()).await {
            Ok(_) => Ok(()),
            Err(kube::Error::Api(err)) if err.code == 404 => Ok(()),
            Err(_) => Err(API),
        }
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

/// Build the per-namespace metadata-only related watch stream for Secrets and ConfigMaps
/// (never requesting cluster-wide Secret or ConfigMap access).
pub fn related_watch_stream(
    client: kube::Client,
    kind: &'static str,
    index: TenantWatchIndex,
    rx: mpsc::UnboundedReceiver<(String, watch::Receiver<()>)>,
    watch_owned_secrets: bool,
) -> Pin<Box<dyn Stream<Item = ObjectRef<DynamicObject>> + Send>> {
    use kube_runtime::WatchStreamExt;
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
                        && let Some(owner) = o.owner_references().iter().find(|r| {
                            r.controller == Some(true)
                                && r.kind == kind
                                && r.api_version == api_ver_secret
                        })
                    {
                        names.insert(owner.name.clone());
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
                    o.owner_references()
                        .iter()
                        .find(|r| {
                            r.controller == Some(true)
                                && r.kind == kind
                                && r.api_version == api_ver_cm
                        })
                        .map(|r| ObjectRef::new_with(&r.name, gvk_cm.clone()).within(&ns))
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
