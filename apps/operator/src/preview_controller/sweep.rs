//! Leader-only orphan sweep for `GamjaPreview` branch deployments whose CR no longer exists.
//!
//! Strictly destroys only registry deployments with `target = branch/*` and
//! `manager = operator:{thisClusterUID}/...` after the configured grace period (default 1 h).
//! Never touches `main`, another cluster's deployments, or CLI deployments.

use super::{KIND, PreviewController};
use crate::{
    ControllerContext,
    reconcile::{api_resource, build_public_client, parse_operator_manager, validate_role_arn},
};
use kube::{
    Api, ResourceExt,
    api::{DynamicObject, ListParams},
};
use stack::{
    deploy::destroy_branch,
    engine::{ApplyOptions, StackTarget},
    target::{BranchName, Target},
};
use stack_client::{StackDeployClient, StackRegistryClient};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::Duration,
};
use transport::public_client::PublicClient;

/// Default interval between leader-only orphan sweeps (10 minutes).
pub const DEFAULT_ORPHAN_SWEEP_INTERVAL: Duration = Duration::from_secs(600);
/// Default grace period after a preview CR disappears before destroying its branch (1 hour).
pub const DEFAULT_ORPHAN_GRACE_PERIOD: Duration = Duration::from_secs(3600);

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct SweepScope {
    pub account: String,
    pub namespace: String,
    pub role_arn: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrphanCandidate {
    pub stack: String,
    pub branch: BranchName,
    pub manager: String,
    pub cr_namespace: String,
    pub cr_name: String,
}

/// Pure eligibility filter for orphan sweep candidates.
///
/// Refuses:
/// - any non-branch target (including `main`),
/// - any deployment without a manager or managed by `cli`,
/// - any deployment managed by another cluster UID.
pub fn orphan_candidate(
    this_cluster_uid: &str,
    registry_key: &str,
    manager: Option<&str>,
) -> Option<OrphanCandidate> {
    let (stack, raw_target) = registry_key.split_once('/')?;
    if stack.is_empty() {
        return None;
    }
    let Target::Branch(branch) = Target::parse(raw_target).ok()? else {
        return None;
    };
    let manager_str = manager?;
    let (cluster_uid, cr_ns, cr_name) = parse_operator_manager(manager_str)?;
    if cluster_uid != this_cluster_uid {
        return None;
    }
    Some(OrphanCandidate {
        stack: stack.to_owned(),
        branch,
        manager: manager_str.to_owned(),
        cr_namespace: cr_ns.to_owned(),
        cr_name: cr_name.to_owned(),
    })
}

impl PreviewController {
    /// Register a known tenant credential scope for orphan sweep discovery.
    pub fn register_sweep_scope(&self, key: impl Into<String>, scope: SweepScope) {
        self.known_scopes.lock().insert(key.into(), scope);
    }

    /// Execute one orphan sweep pass across all discovered accounts.
    /// Returns the number of orphaned branch deployments destroyed in this pass.
    pub async fn sweep_once(&self, ctx: &ControllerContext) -> usize {
        let scopes_by_account = self.discover_scopes(ctx).await;
        let now_ms = self.clock.now_ms();
        let grace_ms = self.orphan_grace.as_millis().min(u64::MAX as u128) as u64;
        let preview_res = api_resource(KIND);
        let mut seen_targets = BTreeSet::new();
        let mut listed_accounts = BTreeSet::new();
        let mut destroyed = 0usize;

        for (account, scopes) in scopes_by_account {
            let Some((listing_client, items)) =
                list_account_deployments(ctx, &account, &scopes).await
            else {
                continue;
            };
            listed_accounts.insert(account.clone());

            for (key, summary) in items {
                let Some(cand) =
                    orphan_candidate(&self.cluster_uid, &key, summary.manager.as_deref())
                else {
                    continue;
                };
                let target = StackTarget::new(&account, &cand.stack, cand.branch.registry_target());
                seen_targets.insert(target.clone());

                let api = Api::<DynamicObject>::namespaced_with(
                    ctx.client.clone(),
                    &cand.cr_namespace,
                    &preview_res,
                );
                match api.get_opt(&cand.cr_name).await {
                    Ok(Some(_)) => {
                        self.first_missing.lock().remove(&target);
                        continue;
                    }
                    Err(_) => {
                        // Never destroy on a transient Kubernetes API error.
                        continue;
                    }
                    Ok(None) => {}
                }

                let first_seen = *self
                    .first_missing
                    .lock()
                    .entry(target.clone())
                    .or_insert(now_ms);
                if now_ms.saturating_sub(first_seen) < grace_ms {
                    continue;
                }

                let destroy_client = self
                    .client_for_orphan(ctx, &cand.manager, listing_client.clone())
                    .await;
                let deploy_client =
                    StackDeployClient::public(destroy_client).with_apply_options(ApplyOptions {
                        holder: format!("orphan-sweep-{}", self.cluster_uid),
                        ..Default::default()
                    });
                let started = std::time::Instant::now();
                match destroy_branch(
                    &deploy_client,
                    &account,
                    &cand.stack,
                    &cand.branch,
                    &cand.manager,
                )
                .await
                {
                    Ok(_) => {
                        self.first_missing.lock().remove(&target);
                        self.known_scopes.lock().remove(&cand.manager);
                        ctx.metrics.record_reconcile(
                            "GamjaPreviewOrphanSweep",
                            "Destroyed",
                            started.elapsed(),
                        );
                        destroyed += 1;
                    }
                    Err(err) => {
                        ctx.metrics.record_reconcile(
                            "GamjaPreviewOrphanSweep",
                            "Failed",
                            started.elapsed(),
                        );
                        model::log::warn(
                            "gamja-operator",
                            "orphan preview sweep failed",
                            &[
                                model::log::Field::display("target", &target),
                                model::log::Field::display("error", &err),
                            ],
                        );
                    }
                }
            }
        }

        // Prune first_missing entries for accounts we listed where the deployment is already gone.
        self.first_missing.lock().retain(|target, _| {
            !listed_accounts.contains(&target.account) || seen_targets.contains(target)
        });

        destroyed
    }

    async fn client_for_orphan(
        &self,
        ctx: &ControllerContext,
        manager: &str,
        fallback: Arc<PublicClient>,
    ) -> Arc<PublicClient> {
        let recorded = self.known_scopes.lock().get(manager).cloned();
        if let Some(scope) = recorded
            && let Ok(client) = build_public_client(ctx, &scope.namespace, &scope.role_arn).await
        {
            return client;
        }
        fallback
    }

    async fn discover_scopes(&self, ctx: &ControllerContext) -> BTreeMap<String, Vec<SweepScope>> {
        let mut unique: BTreeMap<String, BTreeSet<SweepScope>> = BTreeMap::new();
        for scope in self.known_scopes.lock().values() {
            unique
                .entry(scope.account.clone())
                .or_default()
                .insert(scope.clone());
        }
        for (kind, role_ptr, acct_ptr) in [
            ("GamjaStack", "/spec/roleArn", "/spec/account"),
            (KIND, "/spec/stack/roleArn", "/spec/stack/account"),
        ] {
            let api = Api::<DynamicObject>::all_with(ctx.client.clone(), &api_resource(kind));
            let Ok(list) = api.list(&ListParams::default()).await else {
                continue;
            };
            for obj in list.items {
                let Some(ns) = obj.namespace() else {
                    continue;
                };
                let role_raw = obj.data.pointer(role_ptr).and_then(|v| v.as_str());
                let acct_raw = obj.data.pointer(acct_ptr).and_then(|v| v.as_str());
                if let Ok((role_arn, account)) = validate_role_arn(role_raw, acct_raw) {
                    unique
                        .entry(account.clone())
                        .or_default()
                        .insert(SweepScope {
                            account,
                            namespace: ns,
                            role_arn,
                        });
                }
            }
        }
        unique
            .into_iter()
            .map(|(account, scopes)| (account, scopes.into_iter().collect()))
            .collect()
    }
}

async fn list_account_deployments(
    ctx: &ControllerContext,
    account: &str,
    scopes: &[SweepScope],
) -> Option<(
    Arc<PublicClient>,
    Vec<(String, contracts::stack_rpc::Summary)>,
)> {
    for scope in scopes {
        let Ok(client) = build_public_client(ctx, &scope.namespace, &scope.role_arn).await else {
            continue;
        };
        let registry = StackRegistryClient::public(client.clone(), vec![]);
        let mut all = Vec::new();
        let mut cursor = None;
        let mut ok = true;
        loop {
            match registry.list(account, String::new(), cursor).await {
                Ok((items, next)) => {
                    all.extend(items);
                    if next.is_none() {
                        break;
                    }
                    cursor = next;
                }
                Err(_) => {
                    ok = false;
                    break;
                }
            }
        }
        if ok {
            return Some((client, all));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn orphan_candidate_refuses_main_foreign_cluster_and_cli() {
        // Accepts matching cluster + branch target.
        let ok = orphan_candidate(
            "cluster-a",
            "shop/branch/pr-12",
            Some("operator:cluster-a/preview-12/pr-12"),
        )
        .expect("eligible orphan");
        assert_eq!(ok.stack, "shop");
        assert_eq!(ok.branch.as_str(), "pr-12");
        assert_eq!(ok.cr_namespace, "preview-12");
        assert_eq!(ok.cr_name, "pr-12");

        // Refuses main target even when managed by this cluster.
        assert!(
            orphan_candidate(
                "cluster-a",
                "shop/main",
                Some("operator:cluster-a/shop/shop")
            )
            .is_none()
        );
        // Refuses another cluster's branch deployment.
        assert!(
            orphan_candidate(
                "cluster-a",
                "shop/branch/pr-12",
                Some("operator:cluster-b/preview-12/pr-12")
            )
            .is_none()
        );
        // Refuses CLI branch deployment.
        assert!(orphan_candidate("cluster-a", "shop/branch/pr-12", Some("cli")).is_none());
        // Refuses unmanaged deployment.
        assert!(orphan_candidate("cluster-a", "shop/branch/pr-12", None).is_none());
    }
}
