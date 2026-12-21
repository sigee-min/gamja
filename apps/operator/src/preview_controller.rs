//! `GamjaPreview` controller (`stack.gamja.io/v1alpha1`): full-stack PR previews via
//! `stack::deploy::{deploy_branch, destroy_branch}`, KSA trust override, envFrom outputs,
//! TTL expiry, finalizer cleanup, and leader-only orphan sweep.

mod sweep;

pub use sweep::{
    DEFAULT_ORPHAN_GRACE_PERIOD, DEFAULT_ORPHAN_SWEEP_INTERVAL, OrphanCandidate, SweepLimits,
    SweepScope, orphan_candidate,
};

use crate::{
    ControllerContext,
    reconcile::{
        API, APPLYING, CrRun, EXPIRED, FOREIGN, INVALID, OutputIntent, PLAN, READY, ReconcileError,
        SECRET, SecretOutput, WatchedController, build_public_client, change_action_labels,
        deploy_error, engine_error_reason, fetch_exported_secrets, manager_id,
        plan_resource_counts, validate_role_arn, verify_post_apply,
    },
};
use k8s_openapi::jiff::Timestamp;
use model::time::{Clock, SystemClock};
use parking_lot::Mutex;
use serde_json::{Value, json};
use stack::{
    deploy::{DeployError, branch_outputs, deploy_branch, destroy_branch, drift_branch},
    engine::{ApplyOptions, EngineError, StackTarget},
    spec::{self, PreviewSpec, Trust},
    target::{BranchName, ResolverOptions},
};
use stack_client::{StackDeployClient, StackRegistryClient};
use std::{sync::Arc, time::Duration};

pub const KIND: &str = "GamjaPreview";

#[derive(Clone)]
pub struct PreviewController {
    pub cluster_uid: String,
    pub clock: Arc<dyn Clock>,
    pub sweep_interval: Duration,
    pub orphan_grace: Duration,
    sweep_limits: SweepLimits,
    sweep: Arc<Mutex<sweep::SweepState>>,
}

impl PreviewController {
    pub fn new(cluster_uid: impl Into<String>) -> Self {
        Self {
            cluster_uid: cluster_uid.into(),
            clock: Arc::new(SystemClock),
            sweep_interval: DEFAULT_ORPHAN_SWEEP_INTERVAL,
            orphan_grace: DEFAULT_ORPHAN_GRACE_PERIOD,
            sweep_limits: SweepLimits::default(),
            sweep: Arc::default(),
        }
    }

    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    pub fn with_sweep_config(mut self, interval: Duration, grace: Duration) -> Self {
        self.sweep_interval = interval;
        self.orphan_grace = grace;
        self
    }

    pub fn with_sweep_limits(mut self, limits: SweepLimits) -> Self {
        self.sweep_limits = limits;
        self
    }
}

impl WatchedController for PreviewController {
    const KIND: &'static str = KIND;
    const WATCH_OWNED_SECRETS: bool = true;

    fn extract_stack_spec(obj: &kube::api::DynamicObject) -> Option<spec::StackSpec> {
        serde_json::from_value::<PreviewSpec>(obj.data["spec"].clone())
            .ok()
            .map(|s| s.stack)
    }

    async fn reconcile_watched(
        &self,
        ctx: ControllerContext,
        ns: String,
        name: String,
        expected_uid: Option<&str>,
    ) -> Result<Option<Duration>, ()> {
        self.reconcile_for_uid(&ctx, &ns, &name, expected_uid)
            .await
            .map_err(|_| ())
    }

    fn sweep_interval(&self) -> Option<Duration> {
        Some(self.sweep_interval)
    }

    async fn sweep_tick(&self, ctx: &ControllerContext) {
        let _ = self.sweep_once(ctx).await;
    }

    fn reset_sweep(&self) {
        self.reset_sweep_state();
    }
}

impl PreviewController {
    /// Always reload before reconciling a watch notification or scheduled retry.
    /// Returns an optional requeue hint (remaining TTL) on success.
    pub async fn reconcile(
        &self,
        ctx: &ControllerContext,
        ns: &str,
        name: &str,
    ) -> Result<Option<Duration>, ReconcileError> {
        self.reconcile_for_uid(ctx, ns, name, None).await
    }

    async fn reconcile_for_uid(
        &self,
        ctx: &ControllerContext,
        ns: &str,
        name: &str,
        expected_uid: Option<&str>,
    ) -> Result<Option<Duration>, ReconcileError> {
        let Some(mut cr) =
            CrRun::load(ctx, ns, name, &self.cluster_uid, KIND, expected_uid).await?
        else {
            return Ok(None);
        };
        let started = std::time::Instant::now();
        let result = self.execute(&mut cr).await;
        let err = result
            .as_ref()
            .err()
            .map(|e| (e.reason, e.message.as_str()));
        cr.finish_outcome(started, err).await?;
        result
    }

    async fn execute(&self, cr: &mut CrRun<'_>) -> Result<Option<Duration>, ReconcileError> {
        let Some(prior) = cr.prepare_lifecycle().await? else {
            return Ok(None);
        };
        if cr.deleting {
            return self.execute_delete(cr, &prior).await;
        }
        self.execute_apply_or_expire(cr, &prior).await
    }

    async fn execute_delete(
        &self,
        cr: &mut CrRun<'_>,
        prior: &Value,
    ) -> Result<Option<Duration>, ReconcileError> {
        let role_raw = prior["roleArn"].as_str().ok_or(INVALID)?;
        let (role, account) = validate_role_arn(Some(role_raw), None)?;
        let prior_account = prior["account"].as_str().ok_or(INVALID)?;
        let prior_cluster = prior["clusterUid"].as_str().ok_or(INVALID)?;
        if prior_account != account || prior_cluster != cr.cluster {
            return Err(INVALID.into());
        }
        let base = prior["base"].as_str().ok_or(INVALID)?.to_owned();
        let branch_str = prior["branch"].as_str().ok_or(INVALID)?;
        let branch = BranchName::parse(branch_str).map_err(|_| INVALID)?;
        let client = build_public_client(cr.ctx, &cr.ns, &role).await?;
        let manager = manager_id(cr.cluster, &cr.ns, &cr.name);
        let deploy_client =
            StackDeployClient::public(client.clone()).with_apply_options(ApplyOptions {
                holder: cr.uid.clone(),
                ..Default::default()
            });
        cr.ensure_unchanged().await?;
        destroy_branch(&deploy_client, &account, &base, &branch, &manager)
            .await
            .map_err(deploy_error)?;
        let journal = cr.load_secret_journal()?;
        cr.retire_outputs(&client, journal, true).await?;
        cr.ensure_unchanged().await?;
        cr.emit_event("Destroyed", "Preview destroyed", false).await;
        cr.set_finalizer(false).await?;
        Ok(None)
    }

    async fn execute_apply_or_expire(
        &self,
        cr: &mut CrRun<'_>,
        prior: &Value,
    ) -> Result<Option<Duration>, ReconcileError> {
        let mut preview_spec: PreviewSpec = serde_json::from_value(cr.obj.data["spec"].clone())
            .map_err(|e| ReconcileError::new(INVALID, format!("invalid preview spec: {e}")))?;
        let (role, account) = validate_role_arn(
            preview_spec.stack.role_arn.as_deref(),
            preview_spec.stack.account.as_deref(),
        )?;
        if preview_spec.stack.account.is_none() {
            preview_spec.stack.account = Some(account.clone());
        }
        let validated = spec::validate_preview(&preview_spec, &cr.name).map_err(|errors| {
            let msg = errors
                .iter()
                .map(|e| format!("{:?} at {}", e.kind, e.path))
                .collect::<Vec<_>>()
                .join("; ");
            ReconcileError::new(INVALID, msg)
        })?;

        let created_at_ms = resolve_created_at_ms(cr, prior, self.clock.as_ref());
        let created_at_str = format_timestamp_ms(created_at_ms)?;
        let expires_at_ms =
            created_at_ms.saturating_add(validated.ttl.as_millis().min(u64::MAX as u128) as u64);
        let expires_at_str = format_timestamp_ms(expires_at_ms)?;

        let deployment = json!({
            "account": account,
            "base": validated.base,
            "branch": validated.branch.as_str(),
            "clusterUid": cr.cluster,
            "createdAt": created_at_str,
            "roleArn": role,
        });
        if !prior.is_null() {
            for field in ["account", "base", "branch", "clusterUid", "roleArn"] {
                if prior[field] != deployment[field] {
                    return Err(ReconcileError::new(
                        INVALID,
                        format!("immutable preview field '{field}' cannot change"),
                    ));
                }
            }
        }

        let manager = manager_id(cr.cluster, &cr.ns, &cr.name);
        self.register_sweep_scope(
            manager.clone(),
            SweepScope {
                account: account.clone(),
                namespace: cr.ns.clone(),
                role_arn: role.clone(),
            },
        );

        let client = build_public_client(cr.ctx, &cr.ns, &role).await?;
        let branch_target = StackTarget::new(
            &account,
            &validated.base,
            validated.branch.registry_target(),
        );
        let registry = StackRegistryClient::public(client.clone(), vec![]);
        let (summary, _, _) = registry.get(&branch_target).await.map_err(|_| PLAN)?;
        if summary
            .manager
            .as_ref()
            .is_some_and(|owner| owner != &manager)
        {
            return Err(FOREIGN.into());
        }
        if prior.is_null() {
            cr.save_status(json!({
                "deployment": deployment,
                "branch": validated.branch.as_str(),
                "expiresAt": expires_at_str,
            }))
            .await?;
        }

        let deploy_client =
            StackDeployClient::public(client.clone()).with_apply_options(ApplyOptions {
                holder: cr.uid.clone(),
                ..Default::default()
            });
        let now_ms = self.clock.now_ms();

        // TTL expiry: destroy branch resources and mark Ready=False/Expired without deleting CR.
        if now_ms >= expires_at_ms {
            let generation = cr.obj.metadata.generation;
            let already_expired = cr.obj.data["status"]["expired"].as_bool() == Some(true)
                && cr.obj.data["status"]["observedGeneration"].as_i64() == generation;
            if already_expired {
                cr.apply_outputs(OutputIntent::Retire {
                    include_secret: true,
                })
                .await?;
                return Ok(None);
            }
            cr.ensure_unchanged().await?;
            destroy_branch(
                &deploy_client,
                &account,
                &validated.base,
                &validated.branch,
                &manager,
            )
            .await
            .map_err(deploy_error)?;
            let journal = cr.load_secret_journal()?;
            cr.retire_outputs(&client, journal, true).await?;
            cr.ensure_unchanged().await?;
            cr.save_status_with_outcome(
                json!({
                    "branch": validated.branch.as_str(),
                    "expiresAt": expires_at_str,
                    "expired": true,
                    "outputs": Value::Null,
                    "secretVersions": [],
                    "resources": {"total": 0, "create": 0, "update": 0, "delete": 0, "orphan": 0},
                }),
                EXPIRED,
                "Preview TTL expired",
            )
            .await?;
            cr.emit_event(EXPIRED, "Preview TTL expired", false).await;
            return Ok(None);
        }

        // Resolve any KubernetesSecret references before invoking shared deploy_branch.
        let mut journal = cr.load_secret_journal()?;
        let resolved = cr
            .resolve_secrets(&client, validated.stack, &mut journal)
            .await?;
        spec::ResolvedStackSpec::try_from(resolved.clone()).map_err(|_| SECRET)?;

        let spec_digest = format!("sha256:{}", spec::digest(&resolved));
        let was_expired = cr.obj.data["status"]["expired"].as_bool() == Some(true);
        let already_applied =
            !was_expired && cr.obj.data["status"]["lastAppliedDigest"] == spec_digest;
        if !already_applied {
            cr.set_outcome_condition(APPLYING, APPLYING).await?;
        }

        let resolver_opts = ResolverOptions {
            trust_override: Some(Trust::KubernetesServiceAccount {
                namespace: cr.ns.clone(),
                name: validated.app_service_account.clone(),
            }),
            base_stack: Some(validated.base.clone()),
        };

        let pre_drift = drift_branch(
            &deploy_client,
            &resolved,
            &validated.branch,
            &manager,
            &resolver_opts,
        )
        .await
        .map_err(plan_deploy_error)?;
        if pre_drift.plan.has_errors() {
            return Err(plan_deploy_error(DeployError::Engine(
                EngineError::PlanErrors(pre_drift.plan.errors),
            )));
        }

        let (outputs, counts) = if pre_drift.has_drift
            || was_expired
            || summary.manager.is_none()
            || summary.spec_digest != pre_drift.plan.spec_digest.0
        {
            if !already_applied {
                cr.set_outcome_condition(APPLYING, APPLYING).await?;
            }
            cr.ensure_unchanged().await?;
            let report = deploy_branch(
                &deploy_client,
                &resolved,
                &validated.branch,
                &manager,
                &resolver_opts,
            )
            .await
            .map_err(deploy_error)?;
            for change in &report.apply.applied {
                if let Some((_, event_reason)) = change_action_labels(change.action) {
                    cr.emit_event(event_reason, event_reason, false).await;
                }
            }
            let post_drift = drift_branch(
                &deploy_client,
                &resolved,
                &validated.branch,
                &manager,
                &resolver_opts,
            )
            .await
            .map_err(plan_deploy_error)?;
            if post_drift.has_drift && !post_drift.plan.has_errors() {
                cr.ensure_unchanged().await?;
                let (_, branch_record, _) = registry.get(&branch_target).await.map_err(|_| PLAN)?;
                cr.save_status(json!({
                    "resources": plan_resource_counts(
                        &post_drift.plan,
                        branch_record.inventory().len(),
                    )
                }))
                .await?;
                return Err(APPLYING.into());
            }
            let inventory_len = verify_post_apply(
                &registry,
                &branch_target,
                &manager,
                &post_drift.plan.spec_digest.0,
                &post_drift,
                APPLYING,
            )
            .await?;
            (
                report.outputs,
                plan_resource_counts(&post_drift.plan, inventory_len),
            )
        } else {
            let inventory_len = verify_post_apply(
                &registry,
                &branch_target,
                &manager,
                &pre_drift.plan.spec_digest.0,
                &pre_drift,
                APPLYING,
            )
            .await?;
            let outputs =
                branch_outputs(&deploy_client, &resolved, &validated.branch, &resolver_opts)
                    .await
                    .map_err(deploy_error)?;
            (
                outputs,
                plan_resource_counts(&pre_drift.plan, inventory_len),
            )
        };

        cr.ensure_unchanged().await?;
        let secret = if resolved.as_spec().outputs.export_secrets.is_empty() {
            SecretOutput::Absent
        } else {
            SecretOutput::Present(
                fetch_exported_secrets(&client, &resolved.as_spec().outputs.export_secrets).await?,
            )
        };
        let outputs_status = cr
            .apply_outputs(OutputIntent::Publish {
                config_map: outputs,
                secret,
            })
            .await?
            .ok_or(API)?;
        cr.ensure_unchanged().await?;
        let sync_time = format_timestamp_ms(self.clock.now_ms())?;
        cr.save_status_with_outcome(
            json!({
                "branch": validated.branch.as_str(),
                "expiresAt": expires_at_str,
                "expired": false,
                "outputs": outputs_status,
                "lastAppliedDigest": spec_digest,
                "lastSyncTime": sync_time,
                "resources": counts,
            }),
            READY,
            READY,
        )
        .await?;

        let remaining_ms = expires_at_ms.saturating_sub(self.clock.now_ms());
        Ok(Some(Duration::from_millis(remaining_ms.max(1))))
    }
}

fn plan_deploy_error(err: DeployError) -> ReconcileError {
    match err {
        DeployError::Engine(ref engine) if !matches!(engine, EngineError::PlanErrors(_)) => {
            ReconcileError::new(engine_error_reason(engine, PLAN), engine.to_string())
        }
        other => deploy_error(other),
    }
}

fn resolve_created_at_ms(cr: &CrRun<'_>, prior: &Value, clock: &dyn Clock) -> u64 {
    if let Some(ts) = prior["createdAt"]
        .as_str()
        .and_then(|s| s.parse::<Timestamp>().ok())
    {
        return ts.as_millisecond().max(0) as u64;
    }
    if let Some(ts) = &cr.obj.metadata.creation_timestamp {
        return ts.0.as_millisecond().max(0) as u64;
    }
    clock.now_ms()
}

fn format_timestamp_ms(ms: u64) -> Result<String, &'static str> {
    let signed = i64::try_from(ms).map_err(|_| API)?;
    Timestamp::from_millisecond(signed)
        .map(|ts| ts.to_string())
        .map_err(|_| API)
}
