//! Policy-read authorization filtering and viewer-scoped condition redaction for [`EvalTrace`].

use super::{Authorizer, EvalSnapshot};
use crate::{VerificationFreshness, authz::types::AuthzRequest};
use contracts::{
    authz::{EvalTrace, NoTrace, PolicySource, PolicySourceTrace, Principal, parse_arn},
    iam_actions::{iam, s3},
};
use model::Result;

impl Authorizer {
    /// Filter an [`EvalTrace`] for `viewer` (or unscoped local admin when `None`):
    /// - Policies `viewer` cannot read (`iam:GetPolicy` / `iam:GetRolePolicy` /
    ///   `s3:GetBucketPolicy` / `iam:GetNamespace`) are redacted to
    ///   `{ source, policy_arn, hidden: true }` with all statements cleared.
    /// - Condition actual values in readable policies have [`Redactable::redact_for_viewer`]
    ///   applied using `same_account = viewer.is_none() || viewer.namespace == target_namespace
    ///   || viewer.namespace == "root"`.
    pub fn filter_trace_for_viewer(
        &self,
        viewer: Option<&Principal>,
        target_namespace: &str,
        mut trace: EvalTrace,
    ) -> Result<EvalTrace> {
        let same_account = match viewer {
            None => true,
            Some(p) => p.namespace() == target_namespace || p.namespace() == "root",
        };
        let snapshot = if viewer.is_some() {
            Some(self.eval_snapshot(VerificationFreshness::CachedDataPlane)?)
        } else {
            None
        };

        for source in &mut trace.sources {
            let readable = match (viewer, snapshot.as_ref()) {
                (None, _) => true,
                (Some(p), Some(snap)) => {
                    self.can_viewer_read_source(p, source, same_account, snap)?
                }
                (Some(_), None) => false,
            };
            if readable {
                source.hidden = false;
                for stmt in &mut source.statements {
                    for cond in &mut stmt.conditions {
                        if let Some(actual) = &mut cond.actual {
                            actual.redact_for_viewer(same_account);
                        }
                    }
                }
            } else {
                source.hidden = true;
                source.statements.clear();
            }
        }

        Ok(trace)
    }

    fn can_viewer_read_source(
        &self,
        viewer: &Principal,
        source: &PolicySourceTrace,
        same_account: bool,
        snapshot: &EvalSnapshot,
    ) -> Result<bool> {
        let Some((action, resource)) =
            read_permission_for_source(source.source, &source.policy_arn, same_account)
        else {
            return Ok(true);
        };
        let mut req = AuthzRequest::new(action, resource);
        req.bucket_instance = self.store().simulation_instance(resource)?;
        let decision = self.evaluate_inner(
            viewer,
            &req,
            VerificationFreshness::CachedDataPlane,
            snapshot,
            &mut NoTrace,
        )?;
        Ok(decision.is_allow())
    }
}

fn read_permission_for_source(
    source: PolicySource,
    policy_arn: &str,
    same_account: bool,
) -> Option<(&'static str, &str)> {
    match source {
        PolicySource::Identity => {
            if let Ok(parsed) = parse_arn(policy_arn) {
                if parsed.service == "iam" && parsed.resource.starts_with("policy/") {
                    Some((iam::GET_POLICY, policy_arn))
                } else {
                    Some((iam::GET_ROLE_POLICY, policy_arn))
                }
            } else {
                Some((iam::GET_POLICY, policy_arn))
            }
        }
        PolicySource::PermissionBoundary => Some((iam::GET_POLICY, policy_arn)),
        PolicySource::Resource => {
            if let Ok(parsed) = parse_arn(policy_arn) {
                if parsed.service == "s3" {
                    Some((s3::GET_BUCKET_POLICY, policy_arn))
                } else if parsed.service == "iam" && parsed.resource.starts_with("role/") {
                    Some((iam::GET_ROLE_POLICY, policy_arn))
                } else {
                    Some((iam::GET_POLICY, policy_arn))
                }
            } else {
                Some((s3::GET_BUCKET_POLICY, policy_arn))
            }
        }
        PolicySource::Scp => Some((iam::GET_NAMESPACE, policy_arn)),
        PolicySource::SessionPolicy => {
            if same_account {
                None
            } else {
                Some((iam::GET_POLICY, "*"))
            }
        }
    }
}
