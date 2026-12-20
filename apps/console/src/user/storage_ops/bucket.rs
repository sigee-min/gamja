//! Bucket usage, quota, and ILM lifecycle rule summaries for User Space buckets.

use crate::{
    router::user::UserHttpAuth,
    user_ops::{ApiResult, UserOpsService},
};
use contracts::authz::Arn;
use contracts::{ops::IlmAction, validation::validate_bucket_name};
use model::Error;
use serde::Serialize;
use std::sync::Arc;

#[derive(Clone, Debug, Serialize)]
pub struct BucketIlmRuleSummary {
    pub id: String,
    pub prefix: String,
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub after_days: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_profile_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_profile_revision: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rf1_warning: Option<String>,
    pub enabled: bool,
}

/// Usage totals require full object-read access and a complete bounded scan.
#[derive(Clone, Debug, Serialize)]
pub struct BucketQuotaIlmSummary {
    pub bucket: String,
    pub soft_bytes: Option<u64>,
    pub hard_bytes: Option<u64>,
    pub used_bytes: Option<u64>,
    pub object_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub storage_profile_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub storage_profile_revision: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rf1_warning: Option<String>,
    pub ilm_rules: Vec<BucketIlmRuleSummary>,
}

impl UserOpsService {
    pub async fn bucket_summary(
        &self,
        auth: &UserHttpAuth,
        bucket: &str,
    ) -> ApiResult<BucketQuotaIlmSummary> {
        validate_bucket_name(bucket)?;
        self.require_authz(
            auth,
            "s3:ListBucket",
            &Arn::s3_bucket(bucket).to_gamja_arn(),
            "bucket summary access denied",
        )
        .await?;
        let buckets = Arc::clone(&self.bucket_storage);
        let b_name = bucket.to_owned();
        let (spaces, live_instance) = tokio::task::spawn_blocking(move || {
            let live_instance = match buckets.catalog().bucket_lifecycle(&b_name)? {
                contracts::containers::BucketLifecycle::Active(c) => c.bucket_instance(),
                _ => return Err(Error::NotFound),
            };
            let (spaces, _) = buckets.collect_usage(Some(&[b_name]), 2048)?;
            Ok::<_, Error>((spaces, live_instance))
        })
        .await
        .map_err(|_| Error::ResourceExhausted("bucket summary failed".into()))??;
        let live_incarnation = live_instance.id();
        let live_owner_generation = live_instance.owner_generation;

        let full_read = self
            .authorize_authz(
                auth,
                contracts::iam_actions::s3::GET_OBJECT,
                &Arn::s3_object(bucket, "*").to_gamja_arn(),
            )
            .await
            .unwrap_or(false);
        let (used_bytes, object_count) = match spaces.into_iter().next() {
            Some(space) if full_read && !space.truncated => (space.logical_bytes, space.item_count),
            _ => (None, None),
        };

        let controller = self.controller.clone();
        let bucket_owned = bucket.to_owned();
        let principal = auth.principal.clone();
        let (
            soft_bytes,
            hard_bytes,
            ilm_rules,
            storage_profile_id,
            storage_profile_revision,
            rf1_warning,
        ) = tokio::task::spawn_blocking(move || {
            let quotas = controller
                .as_ref()
                .and_then(|c| c.list_tenant_quotas().ok())
                .unwrap_or_default();
            let matched_quota = quotas
                .iter()
                .find(|q| q.tenant_id == bucket_owned)
                .or_else(|| quotas.iter().find(|q| q.tenant_id == principal));
            let profiles = controller
                .as_ref()
                .and_then(|c| c.list_storage_profiles().ok())
                .unwrap_or_default();
            let bindings = controller
                .as_ref()
                .and_then(|c| c.list_bucket_profile_bindings().ok())
                .unwrap_or_default();
            let matched_binding = bindings.iter().find(|b| {
                b.bucket_incarnation == live_incarnation
                    && b.owner_generation == live_owner_generation
            });
            let bound_profile = matched_binding
                .and_then(|b| profiles.iter().find(|p| p.profile_id == b.profile_id));
            let bucket_rf1_warning = bound_profile.and_then(|p| {
                p.is_explicit_cold_rf1()
                    .then(|| contracts::ops::COLD_RF1_RISK_STATEMENT.to_owned())
            });
            let policies = controller
                .as_ref()
                .and_then(|c| c.list_ilm_policies().ok())
                .unwrap_or_default();
            let mut rules = Vec::new();
            let prefixed = format!("bucket:{bucket_owned}");
            for p in policies {
                if p.dataset == bucket_owned || p.dataset == prefixed || p.dataset == "*" {
                    for r in p.rules {
                        let (
                            action,
                            days,
                            target_profile_id,
                            target_profile_revision,
                            rule_rf1_warning,
                        ) = match r.action {
                            IlmAction::TransitionCold {
                                after_days,
                                target_profile_id,
                                target_profile_revision,
                            } => {
                                let warning = target_profile_id.as_deref().and_then(|tid| {
                                    profiles
                                        .iter()
                                        .find(|prof| prof.profile_id == tid)
                                        .and_then(|prof| {
                                            prof.is_explicit_cold_rf1().then(|| {
                                                contracts::ops::COLD_RF1_RISK_STATEMENT.to_owned()
                                            })
                                        })
                                });
                                (
                                    "transition_cold".to_owned(),
                                    Some(after_days),
                                    target_profile_id,
                                    target_profile_revision,
                                    warning,
                                )
                            }
                            IlmAction::Expire { after_days } => {
                                ("expire".to_owned(), Some(after_days), None, None, None)
                            }
                        };
                        rules.push(BucketIlmRuleSummary {
                            id: r.id,
                            prefix: r.prefix,
                            action,
                            after_days: days,
                            target_profile_id,
                            target_profile_revision,
                            rf1_warning: rule_rf1_warning,
                            enabled: r.enabled,
                        });
                    }
                }
            }
            Ok::<_, Error>((
                matched_quota.map(|q| q.limits.soft_bytes),
                matched_quota.map(|q| q.limits.hard_bytes),
                rules,
                matched_binding.map(|b| b.profile_id.clone()),
                matched_binding.map(|b| b.profile_revision),
                bucket_rf1_warning,
            ))
        })
        .await
        .map_err(|_| Error::ResourceExhausted("quota/ilm lookup failed".into()))??;

        Ok(BucketQuotaIlmSummary {
            bucket: bucket.to_owned(),
            soft_bytes,
            hard_bytes,
            used_bytes,
            object_count,
            storage_profile_id,
            storage_profile_revision,
            rf1_warning,
            ilm_rules,
        })
    }
}
