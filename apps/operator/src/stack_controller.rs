//! Reconciliation uses only signed public clients. The status subresource doubles
//! as a durable cleanup journal, guarded by the API server's resourceVersion.
use futures_util::FutureExt;
mod watches;
use crate::{
    ControllerContext, IdentityError,
    secret_resolver::{Resolver, Version},
};
use flate2::{Compression, write::GzEncoder};
use k8s_openapi::{
    api::core::v1::{ConfigMap, Event},
    jiff::Timestamp,
};
use kube::{
    Api, Resource, ResourceExt,
    api::{DynamicObject, Patch, PatchParams, PostParams},
    core::{ApiResource, GroupVersionKind},
};
use serde_json::{Value, json};
use stack::{
    engine::*,
    lower::{MainTarget, lower},
    outputs::Outputs,
    spec::{self, StackSpec},
};
use stack_client::{DriverSet, StackRegistryClient};
use std::{collections::BTreeMap, io::Write, sync::Arc};
use transport::{
    http_client::{HttpClient, HttpClientConfig},
    public_client::PublicClient,
};

const FINALIZER: &str = "stack.gamja.io/cleanup";
const POLICY: &str = "stack.gamja.io/drift-policy";
const INVALID: &str = "ValidationFailed";
const SECRET: &str = "SecretResolveFailed";
const API: &str = "KubernetesError";
const DENIED: &str = "AccessDenied";
const FOREIGN: &str = "ManagedElsewhere";
const PLAN: &str = "PlanError";
const APPLY: &str = "ApplyFailed";
const READY: &str = "Reconciled";
type Result<T> = std::result::Result<T, &'static str>;
type Journal = BTreeMap<String, Option<Version>>;

pub struct StackController {
    pub cluster_uid: String,
}

fn resource() -> ApiResource {
    ApiResource::from_gvk(&GroupVersionKind::gvk(
        "stack.gamja.io",
        "v1alpha1",
        "GamjaStack",
    ))
}

struct Run<'a> {
    ctx: &'a ControllerContext,
    api: Api<DynamicObject>,
    obj: DynamicObject,
    name: String,
    ns: String,
    uid: String,
    cluster: &'a str,
    deleting: bool,
}

fn engine_error(err: EngineError, fallback: &'static str) -> &'static str {
    match err {
        EngineError::State(StateError::ManagedElsewhere { .. }) => FOREIGN,
        EngineError::StackBusy { .. } | EngineError::State(StateError::StackBusy { .. }) => {
            "StackBusy"
        }
        EngineError::Driver {
            source: DriverError::AccessDenied { .. },
            ..
        } => DENIED,
        EngineError::PlanErrors(_) => PLAN,
        _ => fallback,
    }
}

impl StackController {
    /// Always reload before reconciling a watch notification or scheduled retry.
    pub async fn reconcile(&self, ctx: &ControllerContext, ns: &str, name: &str) -> Result<()> {
        let api = Api::<DynamicObject>::namespaced_with(ctx.client.clone(), ns, &resource());
        let Some(obj) = api.get_opt(name).await.map_err(|_| API)? else {
            return Ok(());
        };
        let mut run = Run {
            ctx,
            api,
            uid: obj.uid().ok_or(API)?,
            deleting: obj.metadata.deletion_timestamp.is_some(),
            obj,
            name: name.into(),
            ns: ns.into(),
            cluster: &self.cluster_uid,
        };
        let started = std::time::Instant::now();
        let result = run.execute().await;
        let reason = result.err().unwrap_or(READY);
        ctx.metrics
            .record_reconcile("GamjaStack", reason, started.elapsed());
        if let Err(reason) = result {
            run.condition(reason).await?;
            run.event(reason, true).await;
        }
        result
    }
}

impl Run<'_> {
    async fn finalizer(&mut self, add: bool) -> Result<()> {
        let mut items = self.obj.finalizers().to_vec();
        if add {
            items.push(FINALIZER.into())
        } else {
            items.retain(|f| f != FINALIZER)
        }
        let patch = json!({"metadata":{"resourceVersion":self.obj.resource_version().ok_or(API)?,"finalizers":items}});
        self.obj = self
            .api
            .patch(&self.name, &PatchParams::default(), &Patch::Merge(patch))
            .await
            .map_err(|_| API)?;
        Ok(())
    }

    async fn save(&mut self, status: Value) -> Result<()> {
        let patch = json!({"metadata":{"resourceVersion":self.obj.resource_version().ok_or(API)?},"status":status});
        self.obj = self
            .api
            .patch_status(&self.name, &PatchParams::default(), &Patch::Merge(patch))
            .await
            .map_err(|_| API)?;
        Ok(())
    }

    async fn checkpoint(&mut self, journal: &Journal) -> Result<()> {
        let versions: Vec<_> = journal
            .iter()
            .map(|(name, v)| {
                let mut entry = json!({"name":name});
                if let Some(version) = v {
                    entry["version"] = json!(version)
                }
                entry
            })
            .collect();
        self.save(json!({"secretVersions":versions})).await
    }

    async fn condition(&mut self, reason: &'static str) -> Result<()> {
        let generation = self.obj.metadata.generation.ok_or(API)?;
        let ready = reason == READY;
        let degraded = !ready
            && reason != "Applying"
            && (self.deleting || !matches!(reason, "Drifted" | "StackBusy" | FOREIGN));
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
            json!({"type":kind,"status":status,"reason":reason,"message":reason,"observedGeneration":generation,"lastTransitionTime":time})
        };
        let conditions =
            [("Ready", ready), ("Synced", ready), ("Degraded", degraded)].map(condition);
        self.save(json!({"observedGeneration":generation,"conditions":conditions}))
            .await
    }

    async fn event(&self, reason: &str, warning: bool) {
        let events = Api::<Event>::namespaced(self.ctx.client.clone(), &self.ns);
        let now = Timestamp::now().to_string();
        let Ok(event) = serde_json::from_value(json!({
            "metadata":{"generateName":format!("{}-",self.name)},
            "involvedObject":self.obj.object_ref(&resource()),"reason":reason,"message":reason,
            "source":{"component":"gamja-operator"},"type":if warning{"Warning"}else{"Normal"},
            "count":1,"firstTimestamp":now,"lastTimestamp":now
        })) else {
            return;
        };
        let _ = events.create(&PostParams::default(), &event).await;
    }

    async fn execute(&mut self) -> Result<()> {
        let finalized = self.obj.finalizers().iter().any(|f| f == FINALIZER);
        if !finalized {
            if self.deleting {
                return Ok(());
            }
            self.finalizer(true).await?;
        }
        let prior = self.obj.data["status"]["deployment"].clone();
        // Do not redirect a destroy or a secret cleanup through an edited role.
        if self.deleting && prior.is_null() {
            return self.finalizer(false).await;
        }
        let (stack_name, role, input) = if self.deleting {
            (
                prior["name"].as_str().ok_or(INVALID)?.to_owned(),
                prior["roleArn"].as_str().ok_or(INVALID)?.to_owned(),
                None,
            )
        } else {
            let spec: StackSpec =
                serde_json::from_value(self.obj.data["spec"].clone()).map_err(|_| INVALID)?;
            let role = spec
                .role_arn
                .clone()
                .filter(|s| !s.trim().is_empty())
                .ok_or("RoleArnRequired")?;
            (
                spec.name.clone(),
                role,
                Some(spec::validate(&spec).map_err(|_| INVALID)?),
            )
        };
        let deployment = json!({"name":stack_name,"roleArn":role,"clusterUid":self.cluster});
        if !prior.is_null() && prior != deployment {
            return Err(INVALID);
        }
        let arn = contracts::authz::arn::parse_arn(&role).map_err(|_| INVALID)?;
        if arn.service != "iam"
            || !arn.resource.starts_with("role/")
            || arn.namespace.is_empty()
            || input
                .as_ref()
                .and_then(|s| s.as_spec().account.as_ref())
                .is_some_and(|a| a != &arn.namespace)
        {
            return Err(INVALID);
        }
        let creds = &self.ctx.credentials;
        creds
            .credentials_for(&self.ns, &role)
            .await
            .map_err(|e| match e {
                IdentityError::NamespaceNotEnrolled { .. }
                | IdentityError::MissingServiceAccount { .. } => "NamespaceNotEnrolled",
                _ => DENIED,
            })?;
        let cfg = &self.ctx.config;
        let client = Arc::new(
            PublicClient::new(
                &cfg.gamja_endpoint,
                &cfg.region,
                creds.for_namespace(&self.ns, &role).map_err(|_| DENIED)?,
                Arc::new(auth::sigv4::SigV4Signer),
                HttpClient::new(HttpClientConfig::default()).map_err(|_| DENIED)?,
            )
            .map_err(|_| DENIED)?,
        );
        let target = StackTarget::new(&arn.namespace, &stack_name, "main");
        let manager = format!("operator:{}/{}/{}", self.cluster, self.ns, self.name);
        let registry = StackRegistryClient::public(client.clone(), vec![]);
        let (summary, _, stored) = registry.get(&target).await.map_err(|_| PLAN)?;
        if summary
            .manager
            .as_ref()
            .is_some_and(|owner| owner != &manager)
        {
            return Err(FOREIGN);
        }
        if prior.is_null() {
            self.save(json!({"deployment":deployment})).await?;
        }
        let ns = self.ns.clone();
        let uid = self.uid.clone();
        let resolver = Resolver {
            client: &client,
            cluster_uid: self.cluster,
            namespace: &ns,
            uid: &uid,
        };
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
        let scope = MainTarget {
            account: &arn.namespace,
            region: &cfg.region,
        };
        let (graph, compressed, outputs) = if let Some(input) = input {
            let resolved = resolver
                .resolve(self.ctx.client.clone(), input, &mut journal, self)
                .await
                .map_err(|_| SECRET)?;
            spec::ResolvedStackSpec::try_from(resolved.clone()).map_err(|_| SECRET)?;
            let graph = lower(&resolved, &scope).map_err(|_| INVALID)?;
            let outputs =
                Outputs::for_target(&resolved, &graph, &scope, &cfg.gamja_endpoint, &cfg.region);
            let mut gzip = GzEncoder::new(vec![], Compression::fast());
            gzip.write_all(spec::to_toml(resolved.as_spec()).as_bytes())
                .map_err(|_| INVALID)?;
            (graph, gzip.finish().map_err(|_| INVALID)?, Some(outputs))
        } else {
            (
                ResourceGraph::new(vec![]).map_err(|_| INVALID)?,
                stored,
                None,
            )
        };
        let state = StackRegistryClient::public(client.clone(), compressed).managed(
            manager,
            false,
            self.deleting,
        );
        let drivers = DriverSet::standard(client.clone());
        let plan = plan(&target, &graph, &state, &drivers, &PlanOptions::default())
            .await
            .map_err(|e| engine_error(e, PLAN))?;
        if plan.has_errors() {
            return Err(PLAN);
        }
        let digest = format!("sha256:{}", graph.spec_digest().0);
        let mut counts = json!({"total":graph.len(),"create":0,"update":0,"delete":0,"orphan":0});
        for change in &plan.changes {
            let key = match change.action {
                ChangeAction::Create => "create",
                ChangeAction::Delete => "delete",
                ChangeAction::Orphan => "orphan",
                ChangeAction::NoOp => continue,
                _ => "update",
            };
            counts[key] = json!(counts[key].as_u64().unwrap_or_default() + 1);
        }
        let drift = !self.deleting
            && plan.has_changes()
            && self.obj.data["status"]["lastAppliedDigest"] == digest;
        self.save(json!({"resources":counts})).await?;
        if drift {
            self.condition("Drifted").await?;
            if self
                .obj
                .annotations()
                .get(POLICY)
                .is_some_and(|v| v == "report")
            {
                return Ok(());
            }
        }
        if plan.has_changes()
            || summary.manager.is_none()
            || summary.spec_digest != graph.spec_digest().0
        {
            if !drift {
                self.condition("Applying").await?;
            }
            let opts = ApplyOptions {
                holder: uid.clone(),
                ..ApplyOptions::with_expected_plan(&plan)
            };
            let report = apply(&target, &graph, &state, &drivers, &opts)
                .boxed()
                .await
                .map_err(|e| engine_error(e, APPLY))?;
            for change in report.applied {
                let reason = match change.action {
                    ChangeAction::Create => "Created",
                    ChangeAction::Delete => "Deleted",
                    ChangeAction::Orphan => "Orphaned",
                    ChangeAction::NoOp => continue,
                    _ => "Updated",
                };
                self.event(reason, false).await;
            }
            if report.failed.is_some() {
                return Err(APPLY);
            }
        }
        if let Some(data) = outputs {
            self.outputs(data).await?;
            self.save(
                json!({"lastAppliedDigest":digest,"lastSyncTime":Timestamp::now().to_string()}),
            )
            .await?;
            self.condition(READY).await
        } else {
            for (name, version) in journal {
                resolver
                    .cleanup(&name, version.as_ref())
                    .await
                    .map_err(|_| SECRET)?;
            }
            state.delete(&target).await.map_err(|_| APPLY)?;
            self.event("Destroyed", false).await;
            self.finalizer(false).await
        }
    }

    async fn outputs(&self, data: BTreeMap<String, String>) -> Result<()> {
        let api = Api::<ConfigMap>::namespaced(self.ctx.client.clone(), &self.ns);
        let name = format!("{}-gamja", self.name);
        let owner = self.obj.controller_owner_ref(&resource()).ok_or(API)?;
        let pp = PostParams::default();
        if let Some(mut cm) = api.get_opt(&name).await.map_err(|_| API)? {
            if !cm
                .owner_references()
                .iter()
                .any(|r| r.uid == self.uid && r.controller == Some(true))
            {
                return Err(API);
            }
            if cm.data.as_ref() != Some(&data) {
                cm.data = Some(data);
                api.replace(&name, &pp, &cm).await.map_err(|_| API)?;
            }
        } else {
            let mut cm = ConfigMap {
                data: Some(data),
                ..Default::default()
            };
            cm.metadata.name = Some(name);
            cm.metadata.owner_references = Some(vec![owner]);
            api.create(&pp, &cm).await.map_err(|_| API)?;
        }
        Ok(())
    }
}

#[async_trait::async_trait]
impl crate::secret_resolver::Checkpoint for Run<'_> {
    async fn save(
        &mut self,
        entries: &Journal,
    ) -> std::result::Result<(), crate::secret_resolver::Failure> {
        self.checkpoint(entries)
            .await
            .map_err(|_| crate::secret_resolver::Failure::Rejected)
    }
}
