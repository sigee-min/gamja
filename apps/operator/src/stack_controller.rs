//! Reconciliation uses only signed public clients. The status subresource doubles
//! as a durable cleanup journal, guarded by the API server's resourceVersion.
use crate::{
    ControllerContext,
    reconcile::{
        APPLY, APPLYING, CrRun, DRIFTED, FOREIGN, INVALID, OutputIntent, PLAN, READY, SECRET,
        WatchedController, build_public_client, change_action_labels, deploy_error,
        engine_error_reason, manager_id, plan_resource_counts, validate_role_arn,
        verify_post_apply,
    },
};
use flate2::{Compression, write::GzEncoder};
use futures_util::FutureExt;
use k8s_openapi::jiff::Timestamp;
use kube::ResourceExt;
use serde_json::json;
use stack::{
    deploy::DeployError,
    engine::*,
    lower::{MainTarget, lower},
    outputs::Outputs,
    spec::{self, StackSpec},
};
use stack_client::{DriverSet, StackRegistryClient};
use std::io::Write;

const KIND: &str = "GamjaStack";
const POLICY: &str = "stack.gamja.io/drift-policy";
type Result<T> = std::result::Result<T, &'static str>;

#[derive(Clone)]
pub struct StackController {
    pub cluster_uid: String,
}

impl WatchedController for StackController {
    const KIND: &'static str = KIND;

    fn extract_stack_spec(obj: &kube::api::DynamicObject) -> Option<StackSpec> {
        serde_json::from_value(obj.data["spec"].clone()).ok()
    }

    async fn reconcile_watched(
        &self,
        ctx: ControllerContext,
        ns: String,
        name: String,
        expected_uid: Option<&str>,
    ) -> std::result::Result<Option<std::time::Duration>, ()> {
        self.reconcile_for_uid(&ctx, &ns, &name, expected_uid)
            .await
            .map(|()| None)
            .map_err(|_| ())
    }
}

impl StackController {
    /// Always reload before reconciling a watch notification or scheduled retry.
    pub async fn reconcile(&self, ctx: &ControllerContext, ns: &str, name: &str) -> Result<()> {
        self.reconcile_for_uid(ctx, ns, name, None).await
    }

    async fn reconcile_for_uid(
        &self,
        ctx: &ControllerContext,
        ns: &str,
        name: &str,
        expected_uid: Option<&str>,
    ) -> Result<()> {
        let Some(mut cr) =
            CrRun::load(ctx, ns, name, &self.cluster_uid, KIND, expected_uid).await?
        else {
            return Ok(());
        };
        let started = std::time::Instant::now();
        let result = execute(&mut cr).await;
        cr.finish_outcome(started, result.err().map(|r| (r, r)))
            .await?;
        result
    }
}

async fn execute(cr: &mut CrRun<'_>) -> Result<()> {
    // Do not redirect a destroy or a secret cleanup through an edited role.
    let Some(prior) = cr.prepare_lifecycle().await? else {
        return Ok(());
    };
    let (stack_name, role, account, input) = if cr.deleting {
        let role_raw = prior["roleArn"].as_str().ok_or(INVALID)?;
        let (role, account) = validate_role_arn(Some(role_raw), None)?;
        (
            prior["name"].as_str().ok_or(INVALID)?.to_owned(),
            role,
            account,
            None,
        )
    } else {
        let spec: StackSpec =
            serde_json::from_value(cr.obj.data["spec"].clone()).map_err(|_| INVALID)?;
        let (role, account) = validate_role_arn(spec.role_arn.as_deref(), spec.account.as_deref())?;
        let validated = spec::validate(&spec).map_err(|_| INVALID)?;
        (spec.name.clone(), role, account, Some(validated))
    };
    let deployment = json!({"name": stack_name, "roleArn": role, "clusterUid": cr.cluster});
    if !prior.is_null() && prior != deployment {
        return Err(INVALID);
    }
    let client = build_public_client(cr.ctx, &cr.ns, &role).await?;
    let target = StackTarget::new(&account, &stack_name, "main");
    let manager = manager_id(cr.cluster, &cr.ns, &cr.name);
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
        cr.save_status(json!({"deployment": deployment})).await?;
    }
    let mut journal = cr.load_secret_journal()?;
    let cfg = &cr.ctx.config;
    let scope = MainTarget {
        account: &account,
        region: &cfg.region,
    };
    let (graph, compressed, outputs) = if let Some(input) = input {
        let resolved = cr.resolve_secrets(&client, input, &mut journal).await?;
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
        manager.clone(),
        false,
        cr.deleting,
    );
    let drivers = DriverSet::standard(client.clone());
    let pre_drift = DriftReport::from_plan(
        plan(&target, &graph, &state, &drivers, &PlanOptions::default())
            .await
            .map_err(|e| engine_error_reason(&e, PLAN))?,
    );
    if pre_drift.plan.has_errors() {
        return Err(engine_error_reason(
            &EngineError::PlanErrors(pre_drift.plan.errors),
            PLAN,
        ));
    }
    let digest = format!("sha256:{}", graph.spec_digest().0);
    let counts = plan_resource_counts(&pre_drift.plan, graph.len());
    let drift_detected =
        !cr.deleting && pre_drift.has_drift && cr.obj.data["status"]["lastAppliedDigest"] == digest;
    cr.save_status(json!({"resources": counts})).await?;
    if drift_detected {
        cr.set_outcome_condition(DRIFTED, DRIFTED).await?;
        if cr
            .obj
            .annotations()
            .get(POLICY)
            .is_some_and(|v| v == "report")
        {
            return Ok(());
        }
    }
    if pre_drift.has_drift
        || summary.manager.is_none()
        || summary.spec_digest != graph.spec_digest().0
    {
        if !drift_detected {
            cr.set_outcome_condition(APPLYING, APPLYING).await?;
        }
        let opts = ApplyOptions {
            holder: cr.uid.clone(),
            ..ApplyOptions::with_expected_plan(&pre_drift.plan)
        };
        let report = apply(&target, &graph, &state, &drivers, &opts)
            .boxed()
            .await
            .map_err(|e| engine_error_reason(&e, APPLY))?;
        for retained in report.retained_indexes {
            cr.emit_event("IndexRetained", &retained.to_string(), false)
                .await;
        }
        for change in report.applied {
            if let Some((_, reason)) = change_action_labels(change.action) {
                cr.emit_event(reason, reason, false).await;
            }
        }
        if let Some(failed) = report.failed {
            return Err(deploy_error(DeployError::ApplyFailed(failed)).reason);
        }
        let post_drift = drift(&target, &graph, &state, &drivers, &PlanOptions::default())
            .await
            .map_err(|e| engine_error_reason(&e, PLAN))?;
        let pending_reason = if drift_detected { DRIFTED } else { APPLYING };
        if post_drift.has_drift && !post_drift.plan.has_errors() {
            cr.ensure_unchanged().await?;
            cr.save_status(json!({
                "resources": plan_resource_counts(&post_drift.plan, graph.len())
            }))
            .await?;
            return Err(pending_reason);
        }
        verify_post_apply(
            &registry,
            &target,
            &manager,
            &graph.spec_digest().0,
            &post_drift,
            pending_reason,
        )
        .await
        .map_err(|e| e.reason)?;
    }
    if let Some(data) = outputs {
        cr.apply_outputs(OutputIntent::publish_config_map(data))
            .await?;
        cr.ensure_unchanged().await?;
        cr.save_status_with_outcome(
            json!({
                "lastAppliedDigest": digest,
                "lastSyncTime": Timestamp::now().to_string()
            }),
            READY,
            READY,
        )
        .await
    } else {
        cr.retire_outputs(&client, journal, false).await?;
        cr.ensure_unchanged().await?;
        state.delete(&target).await.map_err(|_| APPLY)?;
        cr.ensure_unchanged().await?;
        cr.emit_event("Destroyed", "Destroyed", false).await;
        cr.set_finalizer(false).await
    }
}
