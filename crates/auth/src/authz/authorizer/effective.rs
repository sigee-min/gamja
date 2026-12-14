//! `EffectiveSet` cache lookup and policy-document assembly for [`Authorizer`].

use super::Authorizer;
use crate::authz::{store::publication::Grant, types::ResourcePolicyRecord};
type AdmittedSet = (Arc<EffectiveSet>, Option<Arc<Grant>>);
use crate::authz::{
    cache::{EffectiveCacheKey, session_digest},
    context::cache_identity_key,
    types::{AuthzRequest, extract_s3_bucket_from_resource},
};
use contracts::authz::{
    Arn, AuthMethod, AuthzDoc, EffectiveSet, EffectiveSetInput, PolicyKind, Principal,
    PrincipalKind, builtin::peer_policy_for_role_name,
};
use model::Result;
use std::{collections::BTreeMap, sync::Arc};

impl Authorizer {
    pub(super) fn load_or_build_effective_set(
        &self,
        principal: &Principal,
        req: &AuthzRequest<'_>,
        policy_epoch: u64,
        resource_epoch: u64,
    ) -> Result<AdmittedSet> {
        let bucket = extract_s3_bucket_from_resource(req.resource);
        let admission = match (bucket.as_deref(), req.bucket_instance) {
            (Some(name), Some(instance)) => {
                let Some(admission) = self.store.admit_policy(name, instance)? else {
                    let input = self.build_effective_input(principal, req, Some(name))?;
                    return Ok((Arc::new(EffectiveSet::build(input)?), None));
                };
                Some(admission)
            }
            _ => None,
        };
        let grant = admission.as_ref().map(|a| a.grant.clone());
        let principal_or_role_id = cache_identity_key(principal);
        let sess_digest = session_digest(
            req.inline_policy_json,
            req.session_policy_json,
            req.resource_policy_json,
            req.resource_policy_namespace,
        );
        let cache_key = EffectiveCacheKey {
            principal_or_role_id,
            policy_epoch,
            resource_epoch,
            session_doc_digest: sess_digest,
            publication: grant.as_ref().map(|g| g.identity()),
            resource_bucket: bucket.clone(),
            bucket_instance: req.bucket_instance,
        };

        if let Some(hit) = self.cache.get_effective(&cache_key) {
            return Ok((hit.set, grant));
        }

        let input = if let (Some(admission), Some(name)) = (admission, bucket.as_deref()) {
            let row = match admission.initial {
                Some(row) => row,
                None => {
                    self.store.validate_fill(name, &admission.grant)?;
                    self.store.resource_policy_for(name, req.bucket_instance)?
                }
            };
            if row.as_ref().map_or(0, |p| p.revision) != admission.grant.identity().1 {
                return Err(model::Error::Unauthorized);
            }
            self.assemble_effective_input(principal, req, row)?
        } else {
            self.build_effective_input(principal, req, bucket.as_deref())?
        };
        let built = Arc::new(EffectiveSet::build(input)?);
        self.cache.insert_effective(cache_key, Arc::clone(&built));
        Ok((built, grant))
    }

    pub(super) fn build_effective_input(
        &self,
        principal: &Principal,
        req: &AuthzRequest<'_>,
        bucket: Option<&str>,
    ) -> Result<EffectiveSetInput> {
        let row = bucket
            .map(|name| self.store.resource_policy_for(name, req.bucket_instance))
            .transpose()?
            .flatten();
        self.assemble_effective_input(principal, req, row)
    }

    fn assemble_effective_input(
        &self,
        principal: &Principal,
        req: &AuthzRequest<'_>,
        row: Option<ResourcePolicyRecord>,
    ) -> Result<EffectiveSetInput> {
        let mut input = EffectiveSetInput::default();
        let mut ns_boundaries = BTreeMap::new();

        match principal.kind() {
            PrincipalKind::RoleSession => {
                // Fail closed: an OIDC bearer RoleSession must have gone through verified
                // role assumption (carrying a non-empty role_session_name), never raw `aud`
                // pass-through.
                let bearer_role_verified = principal.auth_method() != AuthMethod::OidcBearer
                    || principal.role_session_name().is_some_and(|s| !s.is_empty());
                if bearer_role_verified
                    && let Some(role_name) = principal.role_name()
                    && let Some(bundle) = self
                        .store
                        .load_role_bundle(principal.namespace(), role_name)?
                    && bundle.role.enabled
                {
                    for pol in &bundle.attached_policies {
                        let doc_id = Arn::iam_policy(&pol.namespace, &pol.name).to_gamja_arn();
                        input.identity_docs.push(AuthzDoc {
                            doc_id,
                            authoring_namespace: pol.namespace.clone(),
                            kind: PolicyKind::Managed,
                            policy: self
                                .cache
                                .compile_cached(&pol.policy_json, PolicyKind::Managed)?,
                        });
                    }
                    if let Some(ref inline_json) = bundle.role.inline_policy_json {
                        let doc_id =
                            Arn::iam_role(&bundle.role.namespace, &bundle.role.name).to_gamja_arn();
                        input.identity_docs.push(AuthzDoc {
                            doc_id,
                            authoring_namespace: bundle.role.namespace.clone(),
                            kind: PolicyKind::Inline,
                            policy: self.cache.compile_cached(inline_json, PolicyKind::Inline)?,
                        });
                    }
                    if let Some(ref pb) = bundle.permission_boundary {
                        let doc_id = Arn::iam_policy(&pb.namespace, &pb.name).to_gamja_arn();
                        input.permission_boundary = Some(AuthzDoc {
                            doc_id,
                            authoring_namespace: pb.namespace.clone(),
                            kind: PolicyKind::Boundary,
                            policy: self
                                .cache
                                .compile_cached(&pb.policy_json, PolicyKind::Boundary)?,
                        });
                    }
                    ns_boundaries = bundle.namespace_boundaries;
                }
            }
            PrincipalKind::Peer => {
                if let Some(role_name) = principal.role_name()
                    && let Some(policy) = peer_policy_for_role_name(role_name)
                {
                    let doc_id = Arn::iam_policy("root", &format!("peer-builtin-{role_name}"))
                        .to_gamja_arn();
                    input.identity_docs.push(AuthzDoc {
                        doc_id,
                        authoring_namespace: "root".to_owned(),
                        kind: PolicyKind::Managed,
                        policy,
                    });
                }
            }
            PrincipalKind::StaticKey => {
                if let Some(inline_json) = req.inline_policy_json {
                    self.store
                        .load_ns_boundary_cached(principal.namespace(), &mut ns_boundaries)?;
                    let doc_id = principal.arn().to_owned();
                    input.identity_docs.push(AuthzDoc {
                        doc_id,
                        authoring_namespace: principal.namespace().to_owned(),
                        kind: PolicyKind::Inline,
                        policy: self.cache.compile_cached(inline_json, PolicyKind::Inline)?,
                    });
                }
            }
            PrincipalKind::Service | PrincipalKind::Anonymous => {}
        }

        if let Some(session_json) = req.session_policy_json {
            input.session_policy = Some(AuthzDoc {
                doc_id: "session:inline".to_owned(),
                authoring_namespace: principal.namespace().to_owned(),
                kind: PolicyKind::Session,
                policy: self
                    .cache
                    .compile_cached(session_json, PolicyKind::Session)?,
            });
        }

        if let Some(res_pol) = row {
            self.store
                .load_ns_boundary_cached(&res_pol.authoring_namespace, &mut ns_boundaries)?;
            let doc_id = Arn::s3_bucket(&res_pol.bucket).to_gamja_arn();
            input.resource_policy = Some(AuthzDoc {
                doc_id,
                authoring_namespace: res_pol.authoring_namespace,
                kind: PolicyKind::Resource,
                policy: self
                    .cache
                    .compile_cached(&res_pol.policy_json, PolicyKind::Resource)?,
            });
        } else if let Some(res_json) = req.resource_policy_json {
            let res_ns = req.resource_policy_namespace.unwrap_or("root").to_owned();
            self.store
                .load_ns_boundary_cached(&res_ns, &mut ns_boundaries)?;
            let doc_id = req.resource.to_owned();
            input.resource_policy = Some(AuthzDoc {
                doc_id,
                authoring_namespace: res_ns,
                kind: PolicyKind::Resource,
                policy: self.cache.compile_cached(res_json, PolicyKind::Resource)?,
            });
        }

        for (ns, ns_rec) in ns_boundaries {
            if let Some(ref b_json) = ns_rec.boundary_policy_json {
                let doc_id = Arn::iam_namespace(&ns).to_gamja_arn();
                input.namespace_boundaries.insert(
                    ns.clone(),
                    AuthzDoc {
                        doc_id,
                        authoring_namespace: ns,
                        kind: PolicyKind::Boundary,
                        policy: self.cache.compile_cached(b_json, PolicyKind::Boundary)?,
                    },
                );
            }
        }

        Ok(input)
    }
}
