//! Reconciliation uses only signed public clients. The status subresource doubles
//! as a durable cleanup journal, guarded by the API server's resourceVersion.
use crate::{
    ControllerContext,
    reconcile::{
        APPLY, APPLYING, CrRun, DRIFTED, INVALID, Journal, PLAN, READY, ReconcileError,
        SecretOutput, WatchedController, build_public_client, deploy_error, engine_error_reason,
        plan_resource_counts, registry_get_owned, validate_role_arn,
    },
};
use flate2::{Compression, write::GzEncoder};
use futures_util::FutureExt;
use k8s_openapi::jiff::Timestamp;
use kube::ResourceExt;
use serde_json::{Value, json};
use stack::{
    deploy::DeployError,
    engine::*,
    lower::{MainTarget, lower},
    outputs::Outputs,
    spec::{self, StackSpec},
};
use stack_client::{DriverSet, StackRegistryClient};
use std::{io::Write, time::Duration};
use transport::public_client::PublicClient;

const POLICY: &str = "stack.gamja.io/drift-policy";
type Result<T> = std::result::Result<T, &'static str>;

#[derive(Clone)]
pub struct StackController {
    pub cluster_uid: String,
}

impl WatchedController for StackController {
    const KIND: &'static str = "GamjaStack";

    fn extract_stack_spec(obj: &kube::api::DynamicObject) -> Option<StackSpec> {
        serde_json::from_value(obj.data["spec"].clone()).ok()
    }

    fn cluster_uid(&self) -> &str {
        &self.cluster_uid
    }

    async fn reconcile_resource(
        &self,
        cr: &mut CrRun<'_>,
        prior: &Value,
    ) -> std::result::Result<Option<Duration>, ReconcileError> {
        // Do not redirect a destroy or a secret cleanup through an edited role.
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
            let (role, account) =
                validate_role_arn(spec.role_arn.as_deref(), spec.account.as_deref())?;
            let validated = spec::validate(&spec).map_err(|_| INVALID)?;
            (spec.name.clone(), role, account, Some(validated))
        };
        let deployment = json!({"name": stack_name, "roleArn": role, "clusterUid": cr.cluster});
        if !prior.is_null() && prior != &deployment {
            return Err(INVALID.into());
        }
        let client = build_public_client(cr.ctx, &cr.ns, &role).await?;
        let target = StackTarget::new(&account, &stack_name, "main");
        let manager = cr.manager_id();
        let (registry, found) = registry_get_owned(&client, &target, &manager).await?;
        if prior.is_null() {
            cr.save_status(json!({"deployment": deployment})).await?;
        }
        // No record, so nothing to apply or delete in the registry.
        if cr.deleting && found.is_none() {
            let journal = cr.load_secret_journal()?;
            return complete_delete(cr, &client, journal, None).await;
        }
        let (summary, stored) = found.unwrap_or_default();
        let cfg = &cr.ctx.config;
        let scope = MainTarget {
            account: &account,
            region: &cfg.region,
        };
        let (graph, compressed, outputs, delete_journal) = if let Some(input) = input {
            let resolved = cr.resolve_secrets(&client, input).await?;
            let graph = lower(&resolved, &scope).map_err(|_| INVALID)?;
            let outputs =
                Outputs::for_target(&resolved, &graph, &scope, &cfg.gamja_endpoint, &cfg.region);
            let mut gzip = GzEncoder::new(vec![], Compression::fast());
            gzip.write_all(spec::to_toml(resolved.as_spec()).as_bytes())
                .map_err(|_| INVALID)?;
            (
                graph,
                gzip.finish().map_err(|_| INVALID)?,
                Some(outputs),
                None,
            )
        } else {
            (
                ResourceGraph::new(vec![]).map_err(|_| INVALID)?,
                stored,
                None,
                Some(cr.load_secret_journal()?),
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
            return Err(
                engine_error_reason(&EngineError::PlanErrors(pre_drift.plan.errors), PLAN).into(),
            );
        }
        let digest = format!("sha256:{}", graph.spec_digest().0);
        let counts = plan_resource_counts(&pre_drift.plan, graph.len());
        let drift_detected = !cr.deleting
            && pre_drift.has_drift
            && cr.obj.data["status"]["lastAppliedDigest"] == digest;
        cr.save_status(json!({"resources": counts})).await?;
        if drift_detected {
            cr.save_status_with_outcome(json!({}), DRIFTED, DRIFTED)
                .await?;
            if cr
                .obj
                .annotations()
                .get(POLICY)
                .is_some_and(|v| v == "report")
            {
                return Ok(None);
            }
        }
        if pre_drift.has_drift
            || summary.manager.is_none()
            || summary.spec_digest != graph.spec_digest().0
        {
            if !drift_detected {
                cr.save_status_with_outcome(json!({}), APPLYING, APPLYING)
                    .await?;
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
            cr.emit_change_events(&report.applied).await;
            if let Some(failed) = report.failed {
                return Err(deploy_error(DeployError::ApplyFailed(failed)).reason.into());
            }
            let post_drift = drift(&target, &graph, &state, &drivers, &PlanOptions::default())
                .await
                .map_err(|e| engine_error_reason(&e, PLAN))?;
            let pending_reason = if drift_detected { DRIFTED } else { APPLYING };
            cr.verify_post_apply(
                &registry,
                &target,
                &post_drift,
                pending_reason,
                Some(graph.len()),
            )
            .await
            .map_err(|e| e.reason)?;
        }
        if let Some(data) = outputs {
            cr.publish_outputs(data, SecretOutput::Unmanaged).await?;
            cr.ensure_unchanged().await?;
            cr.save_status_with_outcome(
                json!({
                    "lastAppliedDigest": digest,
                    "lastSyncTime": Timestamp::now().to_string()
                }),
                READY,
                READY,
            )
            .await?;
            Ok(None)
        } else {
            let journal = delete_journal.unwrap_or_default();
            complete_delete(cr, &client, journal, Some((&state, &target))).await
        }
    }
}

/// The only end of a deletion; `record` is what the registry still holds.
async fn complete_delete(
    cr: &mut CrRun<'_>,
    client: &PublicClient,
    journal: Journal,
    record: Option<(&StackRegistryClient, &StackTarget)>,
) -> std::result::Result<Option<Duration>, ReconcileError> {
    cr.retire_outputs(client, journal, false).await?;
    cr.ensure_unchanged().await?;
    if let Some((state, target)) = record {
        state.delete(target).await.map_err(|_| APPLY)?;
        cr.ensure_unchanged().await?;
    }
    cr.emit_event("Destroyed", "Destroyed", false).await;
    cr.set_finalizer(false).await?;
    Ok(None)
}

impl StackController {
    /// Always reload before reconciling a watch notification or scheduled retry.
    pub async fn reconcile(&self, ctx: &ControllerContext, ns: &str, name: &str) -> Result<()> {
        CrRun::reconcile(self, ctx, ns, name, None)
            .await
            .map(|_| ())
            .map_err(|err| err.reason)
    }
}
