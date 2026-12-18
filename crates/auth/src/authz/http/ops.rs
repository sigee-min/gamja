//! Authn/authz guards and mutation/explain/capabilities executors for `/auth/v1/authz/*`.

use super::types::{
    HttpBoundaryBody, HttpCapabilitiesBody, HttpExplainBody, HttpNamespaceBody,
    HttpResourcePolicyBody, HttpRoleBody, QueryOpts, dry_run_entity_reply, dry_run_namespace_reply,
    validate_policy_or_lint_error,
};
use crate::{
    Authority,
    authz::{
        bootstrap::PolicyDocInput,
        types::{ActorAuthority, AuthzRequest, MutateReply, PolicyInput, RoleUpsertInput},
    },
    http::wire,
};
use bytes::Bytes;
use contracts::authz::{
    AuthMethod, AuthenticatedPrincipalSpec, Decision, PolicyKind, Principal, PrincipalKind,
    canonical_role_key, format_assumed_role_user_arn, parse_arn, validate_namespace,
};
use contracts::iam_actions::iam;
use http::Response;
use http_body_util::Full;
use model::{Error, Result};
use std::collections::BTreeMap;

pub(crate) struct CallerAuth {
    pub(super) actor: ActorAuthority,
    pub(super) principal: Option<Principal>,
}

impl Authority {
    pub(crate) async fn authorize_authz_route_authenticated(
        &self,
        cookie: &str,
        csrf: Option<&str>,
    ) -> Result<CallerAuth> {
        let (_, session, _) = self.checked_session(cookie, csrf).await?;
        match session.principal {
            crate::session::Principal::LocalAdmin => {
                if self
                    .admin_record()
                    .await?
                    .is_none_or(|admin| admin.disabled)
                {
                    return Err(Error::Unauthorized);
                }
                Ok(CallerAuth {
                    actor: ActorAuthority::root(),
                    principal: None,
                })
            }
            crate::session::Principal::External { identity, role_arn } => {
                if self
                    .scim_enrichment(&identity)
                    .await?
                    .is_some_and(|s| !s.active)
                {
                    return Err(Error::Unauthorized);
                }
                if let Ok((ns, role_name)) = canonical_role_key(&role_arn) {
                    let store = self.authz_store().clone();
                    let (ns_c, rn_c) = (ns.clone(), role_name.clone());
                    let role_exists = self
                        .run_authz_blocking(move || store.get_role(&ns_c, &rn_c))
                        .await?
                        .is_some();
                    if role_exists {
                        let principal =
                            build_session_principal(&identity, &role_arn, &ns, &role_name)?;
                        let actor = ActorAuthority::from_principal(&principal);
                        return Ok(CallerAuth {
                            actor,
                            principal: Some(principal),
                        });
                    }
                }
                Err(Error::Unauthorized)
            }
        }
    }

    pub(super) async fn authorize_authz_route(
        &self,
        cookie: &str,
        csrf: Option<&str>,
        action: &str,
        resource: &str,
    ) -> Result<CallerAuth> {
        let caller = self
            .authorize_authz_route_authenticated(cookie, csrf)
            .await?;
        if let Some(ref principal) = caller.principal {
            let authorizer = self.authorizer().clone();
            let p_owned = principal.clone();
            let act = action.to_owned();
            let res = resource.to_owned();
            let decision = self
                .run_authz_blocking(move || {
                    authorizer.authorize(&p_owned, &AuthzRequest::new(&act, &res))
                })
                .await?;
            if decision != Decision::Allow {
                return Err(Error::Unauthorized);
            }
        }
        Ok(caller)
    }

    pub(super) async fn exec_upsert_namespace(
        &self,
        actor: ActorAuthority,
        namespace: String,
        body: HttpNamespaceBody,
        opts: &QueryOpts,
    ) -> Result<Response<Full<Bytes>>> {
        let boundary_json = body
            .boundary_policy_json
            .map(PolicyDocInput::into_json_string)
            .transpose()?;
        let (boundary_policy, lint) = if let Some(json_str) = boundary_json {
            match validate_policy_or_lint_error(json_str, PolicyKind::Boundary, opts.validate)? {
                Ok((p, l)) => (Some(PolicyInput::Validated(p)), l),
                Err(resp) => return Ok(resp),
            }
        } else {
            (None, None)
        };
        if opts.dry_run {
            return dry_run_namespace_reply(&namespace, lint);
        }
        let store = self.authz_store().clone();
        let (item, epoch) = self
            .run_authz_blocking(move || {
                store.upsert_namespace_with_policy(
                    &actor,
                    namespace,
                    body.display_name,
                    body.description,
                    boundary_policy,
                )
            })
            .await?;
        wire::json(&MutateReply { item, epoch, lint })
    }

    pub(super) async fn exec_put_namespace_boundary(
        &self,
        actor: ActorAuthority,
        namespace: String,
        body: HttpBoundaryBody,
        opts: &QueryOpts,
    ) -> Result<Response<Full<Bytes>>> {
        if !actor.is_root_admin {
            return Err(Error::Unauthorized);
        }
        validate_namespace(&namespace)?;
        let policy_json = body.policy_json.into_json_string()?;
        let (policy, lint) = match validate_policy_or_lint_error(
            policy_json,
            PolicyKind::Boundary,
            opts.validate,
        )? {
            Ok(v) => v,
            Err(resp) => return Ok(resp),
        };
        if opts.dry_run {
            return dry_run_namespace_reply(&namespace, lint);
        }
        let store = self.authz_store().clone();
        let (item, epoch) = self
            .run_authz_blocking(move || {
                store.set_namespace_boundary_with_policy(
                    &actor,
                    &namespace,
                    Some(PolicyInput::Validated(policy)),
                )
            })
            .await?;
        wire::json(&MutateReply { item, epoch, lint })
    }

    pub(super) async fn exec_upsert_policy(
        &self,
        actor: ActorAuthority,
        namespace: String,
        name: String,
        description: Option<String>,
        policy: PolicyDocInput,
        opts: &QueryOpts,
    ) -> Result<Response<Full<Bytes>>> {
        let policy_json = policy.into_json_string()?;
        let (policy, lint) =
            match validate_policy_or_lint_error(policy_json, PolicyKind::Managed, opts.validate)? {
                Ok(v) => v,
                Err(resp) => return Ok(resp),
            };
        if opts.dry_run {
            return dry_run_entity_reply(&namespace, &name, lint);
        }
        let store = self.authz_store().clone();
        let (item, epoch) = self
            .run_authz_blocking(move || {
                store.upsert_policy_with_policy(
                    &actor,
                    namespace,
                    name,
                    description,
                    PolicyInput::Validated(policy),
                )
            })
            .await?;
        wire::json(&MutateReply { item, epoch, lint })
    }

    pub(super) async fn exec_upsert_role(
        &self,
        actor: ActorAuthority,
        namespace: String,
        name: String,
        body: HttpRoleBody,
        opts: &QueryOpts,
    ) -> Result<Response<Full<Bytes>>> {
        let trust_json = body.trust_policy_json.into_json_string()?;
        let inline_json = body
            .inline_policy_json
            .map(PolicyDocInput::into_json_string)
            .transpose()?;
        let (trust_policy, lint) = match validate_policy_or_lint_error(
            trust_json,
            PolicyKind::RoleTrust,
            opts.validate,
        )? {
            Ok(v) => v,
            Err(resp) => return Ok(resp),
        };
        let inline_policy = if let Some(inline_str) = inline_json {
            match validate_policy_or_lint_error(inline_str, PolicyKind::Inline, opts.validate)? {
                Ok((p, _)) => Some(PolicyInput::Validated(p)),
                Err(resp) => return Ok(resp),
            }
        } else {
            None
        };
        if opts.dry_run {
            return dry_run_entity_reply(&namespace, &name, lint);
        }
        let store = self.authz_store().clone();
        let (item, epoch) = self
            .run_authz_blocking(move || {
                store.upsert_role_with_policies(
                    &actor,
                    RoleUpsertInput {
                        namespace,
                        name,
                        description: body.description,
                        trust_policy: PolicyInput::Validated(trust_policy),
                        attached_policies: body.attached_policies,
                        inline_policy,
                        permission_boundary: body.permission_boundary,
                        max_session_secs: body.max_session_secs,
                        allow_console_admin: body.allow_console_admin,
                        enabled: body.enabled,
                    },
                )
            })
            .await?;
        self.sts_cache.invalidate_role(&item.arn());
        wire::json(&MutateReply { item, epoch, lint })
    }

    pub(super) async fn exec_put_resource_policy(
        &self,
        actor: ActorAuthority,
        bucket: String,
        body: HttpResourcePolicyBody,
        opts: &QueryOpts,
    ) -> Result<Response<Full<Bytes>>> {
        let policy_json = body.policy_json.into_json_string()?;
        let (policy, lint) = match validate_policy_or_lint_error(
            policy_json,
            PolicyKind::Resource,
            opts.validate,
        )? {
            Ok(v) => v,
            Err(resp) => return Ok(resp),
        };
        if opts.dry_run {
            return wire::json(&serde_json::json!({
                "dry_run": true,
                "bucket": bucket,
                "lint": lint,
            }));
        }
        let store = self.authz_store().clone();
        let (item, epoch) = self
            .run_authz_blocking(move || {
                store.put_resource_policy_with_policy(
                    &actor,
                    bucket,
                    body.authoring_namespace,
                    PolicyInput::Validated(policy),
                )
            })
            .await?;
        wire::json(&MutateReply { item, epoch, lint })
    }

    pub(super) async fn exec_explain(
        &self,
        caller: CallerAuth,
        body: HttpExplainBody,
    ) -> Result<Response<Full<Bytes>>> {
        let target_principal = resolve_explain_principal(
            caller.principal.as_ref(),
            body.role_arn.as_deref(),
            body.principal_arn.as_deref(),
            body.session_name.as_deref(),
            body.tags,
            body.claims,
        )?;
        let session_policy_json = body
            .session_policy
            .map(PolicyDocInput::into_json_string)
            .transpose()?;
        let authorizer = self.authorizer().clone();
        let viewer = caller.principal;
        let res = self
            .run_authz_blocking(move || {
                let mut req = authorizer.control_plane_request(&body.action, &body.resource)?;
                req.source_ip = body.source_ip;
                req.secure_transport = body.secure_transport;
                req.s3_prefix = body.s3_prefix.as_deref();
                req.s3_delimiter = body.s3_delimiter.as_deref();
                req.session_policy_json = session_policy_json.as_deref();
                let trace = authorizer.explain(&target_principal, &req)?;
                authorizer.filter_trace_for_viewer(
                    viewer.as_ref(),
                    target_principal.namespace(),
                    trace,
                )
            })
            .await?;
        wire::json(&res)
    }

    async fn resolve_capability_target(
        &self,
        caller: &CallerAuth,
        role_arn: Option<&str>,
    ) -> Result<Principal> {
        if let Some(ra) = role_arn
            && let Some(ref cp) = caller.principal
        {
            let authorizer = self.authorizer().clone();
            let cp_owned = cp.clone();
            let ra_owned = ra.to_owned();
            let allowed = self
                .run_authz_blocking(move || {
                    authorizer.authorize(
                        &cp_owned,
                        &AuthzRequest::new(iam::SIMULATE_PRINCIPAL_POLICY, &ra_owned),
                    )
                })
                .await?;
            if allowed != Decision::Allow {
                return Err(Error::Unauthorized);
            }
        }
        resolve_explain_principal(
            caller.principal.as_ref(),
            role_arn,
            None,
            None,
            BTreeMap::new(),
            BTreeMap::new(),
        )
    }

    /// Resolve exactly the same session and target used by the Console capability gate.
    pub async fn console_action_principal(
        &self,
        cookie: &str,
        csrf: &str,
        role_arn: Option<&str>,
    ) -> Result<Principal> {
        let _permit = self.enter()?;
        let caller = self
            .authorize_authz_route_authenticated(cookie, Some(csrf))
            .await?;
        self.resolve_capability_target(&caller, role_arn).await
    }

    async fn eval_capabilities_for_caller(
        &self,
        caller: &CallerAuth,
        role_arn: Option<&str>,
        checks: Vec<(String, String)>,
    ) -> Result<Vec<crate::authz::CapabilityResult>> {
        let target_principal = self.resolve_capability_target(caller, role_arn).await?;
        let authorizer = self.authorizer().clone();
        self.run_authz_blocking(move || {
            authorizer.control_plane_capabilities(&target_principal, &checks)
        })
        .await
    }

    pub(super) async fn exec_capabilities(
        &self,
        caller: CallerAuth,
        body: HttpCapabilitiesBody,
    ) -> Result<Response<Full<Bytes>>> {
        let checks = body
            .checks
            .into_iter()
            .map(|c| (c.action, c.resource))
            .collect();
        let results = self
            .eval_capabilities_for_caller(&caller, body.role_arn.as_deref(), checks)
            .await?;
        wire::json(&serde_json::json!({ "results": results }))
    }

    /// Evaluate `(action, resource)` checks directly in-process for a cookie-authenticated session.
    pub async fn evaluate_session_capabilities(
        &self,
        cookie: &str,
        csrf: Option<&str>,
        role_arn: Option<&str>,
        checks: &[(String, String)],
    ) -> Result<Vec<bool>> {
        let _permit = self.enter()?;
        let caller = self
            .authorize_authz_route_authenticated(cookie, csrf)
            .await?;
        let results = self
            .eval_capabilities_for_caller(&caller, role_arn, checks.to_vec())
            .await?;
        Ok(results.into_iter().map(|r| r.decision.is_allow()).collect())
    }

    /// Execute blocking authorization/store work on Tokio's blocking pool bounded by
    /// `Authority`'s `state_slots`, transferring the owned permit into the blocking closure
    /// so it remains held until completion.
    pub async fn run_authz_blocking<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> Result<T> + Send + 'static,
    ) -> Result<T> {
        self.run_state_blocking("authority state worker failed", work)
            .await
    }
}

pub(crate) fn principal_claims(
    identity: &crate::identity::Identity,
) -> std::collections::BTreeMap<String, Vec<String>> {
    let mut claims = identity.claims.clone();
    if !identity.groups.is_empty() {
        claims
            .entry("groups".to_owned())
            .or_insert_with(|| identity.groups.clone());
    }
    if !identity.roles.is_empty() {
        claims
            .entry("roles".to_owned())
            .or_insert_with(|| identity.roles.clone());
    }
    claims
}

pub(crate) fn build_session_principal(
    identity: &crate::identity::Identity,
    role_arn: &str,
    ns: &str,
    role_name: &str,
) -> Result<Principal> {
    let arn = format_assumed_role_user_arn(role_arn, &identity.subject)?;
    let auth_method = match identity.provider {
        crate::identity::IdentityProvider::Saml => AuthMethod::SamlCookie,
        crate::identity::IdentityProvider::Oidc => AuthMethod::OidcCookie,
        _ => AuthMethod::SigV4,
    };
    Principal::authenticated(AuthenticatedPrincipalSpec {
        kind: PrincipalKind::RoleSession,
        arn,
        namespace: ns.to_owned(),
        userid: format!("{role_name}:{}", identity.subject),
        role_name: Some(role_name.to_owned()),
        role_session_name: Some(identity.subject.clone()),
        source_identity: identity.source_identity.clone(),
        issuer: (!identity.issuer.is_empty()).then(|| identity.issuer.clone()),
        sub: (!identity.subject.is_empty()).then(|| identity.subject.clone()),
        aud: identity.aud.clone(),
        tags: identity.tags.clone(),
        transitive_tag_keys: identity.transitive_tag_keys.clone(),
        claims: principal_claims(identity),
        auth_method,
        expires_at: None,
        revocation_epoch: None,
        scim_active: true,
        access_key_id: None,
        service_account_id: None,
        peer_node_id: None,
    })
}

/// Build a target [`Principal`] for `Authorizer::explain` from role/assumed-role ARN, tags, and claims.
pub fn resolve_explain_principal(
    caller: Option<&Principal>,
    role_arn: Option<&str>,
    principal_arn: Option<&str>,
    session_name: Option<&str>,
    tags: BTreeMap<String, String>,
    claims: BTreeMap<String, Vec<String>>,
) -> Result<Principal> {
    let Some(arn_str) = role_arn.or(principal_arn) else {
        if let Some(p) = caller {
            return Ok(p.clone());
        }
        return Principal::authenticated(AuthenticatedPrincipalSpec {
            kind: PrincipalKind::RoleSession,
            arn: "arn:gamja:sts::root:assumed-role/Administrator/local-admin".to_owned(),
            namespace: "root".to_owned(),
            userid: "Administrator:local-admin".to_owned(),
            role_name: Some("Administrator".to_owned()),
            role_session_name: Some("local-admin".to_owned()),
            source_identity: None,
            issuer: None,
            sub: None,
            aud: Vec::new(),
            tags,
            transitive_tag_keys: Vec::new(),
            claims,
            auth_method: AuthMethod::OidcCookie,
            expires_at: None,
            revocation_epoch: None,
            scim_active: true,
            access_key_id: None,
            service_account_id: None,
            peer_node_id: None,
        });
    };
    if arn_str == "anonymous" {
        return Ok(Principal::anonymous());
    }
    if let Ok((ns, role_name)) = canonical_role_key(arn_str) {
        let sess = session_name.unwrap_or("explain-session");
        let assumed_arn = format_assumed_role_user_arn(arn_str, sess)?;
        return Principal::authenticated(AuthenticatedPrincipalSpec {
            kind: PrincipalKind::RoleSession,
            arn: assumed_arn,
            namespace: ns,
            userid: format!("{role_name}:{sess}"),
            role_name: Some(role_name),
            role_session_name: Some(sess.to_owned()),
            source_identity: None,
            issuer: None,
            sub: None,
            aud: Vec::new(),
            tags,
            transitive_tag_keys: Vec::new(),
            claims,
            auth_method: AuthMethod::SigV4,
            expires_at: None,
            revocation_epoch: None,
            scim_active: true,
            access_key_id: None,
            service_account_id: None,
            peer_node_id: None,
        });
    }
    let parsed = parse_arn(arn_str)?;
    if parsed.service == "sts"
        && let Some(tail) = parsed.resource.strip_prefix("assumed-role/")
    {
        let (role_name, sess) = tail
            .split_once('/')
            .ok_or_else(|| Error::InvalidArgument("invalid assumed-role ARN".into()))?;
        return Principal::authenticated(AuthenticatedPrincipalSpec {
            kind: PrincipalKind::RoleSession,
            arn: arn_str.to_owned(),
            namespace: parsed.namespace,
            userid: format!("{role_name}:{sess}"),
            role_name: Some(role_name.to_owned()),
            role_session_name: Some(sess.to_owned()),
            source_identity: None,
            issuer: None,
            sub: None,
            aud: Vec::new(),
            tags,
            transitive_tag_keys: Vec::new(),
            claims,
            auth_method: AuthMethod::SigV4,
            expires_at: None,
            revocation_epoch: None,
            scim_active: true,
            access_key_id: None,
            service_account_id: None,
            peer_node_id: None,
        });
    }
    Err(Error::InvalidArgument(
        "explain requires role_arn, assumed-role ARN, or 'anonymous'".into(),
    ))
}

pub(super) enum PublishIamOutcome {
    Response(Response<Full<Bytes>>),
    RetryOnce,
}

impl Authority {
    pub(super) async fn observe_iam(
        &self,
        allow: crate::sigv4::stack::StackAllow<contracts::stack_rpc::iam::Observe>,
        pool: transport::AgentPool,
    ) -> Result<Response<Full<Bytes>>> {
        use crate::authz::{
            store::decode_json,
            types::{ManagedPolicyRecord, RoleRecord},
        };
        use contracts::stack_rpc::{iam::Observation, mutation::Kind};
        let kind = allow.context().kind;
        let row = pool.observe_stack_iam(allow.into_evaluation()).await?;
        let live = row
            .map(|row| -> Result<_> {
                let document = match kind {
                    Kind::IamPolicy => {
                        serde_json::to_value(decode_json::<ManagedPolicyRecord>(&row.document)?)
                    }
                    Kind::IamRole => {
                        serde_json::to_value(decode_json::<RoleRecord>(&row.document)?)
                    }
                    _ => return Err(Error::Unauthorized),
                }
                .map_err(Error::backend)?;
                Ok(Observation {
                    document,
                    arn: row.arn,
                    revision: row.revision,
                    incarnation: row.incarnation,
                })
            })
            .transpose()?;
        wire::json(&live)
    }

    pub(super) async fn publish_iam(
        &self,
        allow: crate::sigv4::stack::StackAllow,
        body: Bytes,
        pool: transport::AgentPool,
    ) -> Result<PublishIamOutcome> {
        use contracts::stack_rpc::{
            self,
            mutation::{Action, Effect, Kind, ServiceCall, ServiceReply},
        };
        let actor = ActorAuthority::from_principal(allow.caller());
        let recover = allow.context().action == Action::Recover;
        let role = (allow.context().kind == Kind::IamRole).then(|| {
            contracts::authz::Arn::iam_role(&allow.context().target.account, &allow.context().name)
                .to_gamja_arn()
        });
        let mut call = ServiceCall {
            evaluation: allow.into_evaluation(),
            effect: if recover {
                Effect::Recover
            } else {
                Effect::InspectReceipt
            },
        };
        let mut reply = pool.publish_stack_resource(&call).await?;
        if matches!(reply, ServiceReply::SecondBoundaryExpired) {
            return if recover {
                Err(Error::Unauthorized)
            } else {
                Ok(PublishIamOutcome::RetryOnce)
            };
        }
        if !recover && matches!(reply, ServiceReply::Missing) {
            let store = self.authz_store().clone();
            call = self
                .run_authz_blocking(move || {
                    let evaluation = &call.evaluation;
                    let projection = store.stack_image(
                        &actor,
                        &evaluation.context,
                        &evaluation.guards,
                        &body,
                    )?;
                    call.effect = Effect::Iam(Box::new(projection));
                    Ok(call)
                })
                .await?;
            reply = pool.publish_stack_resource(&call).await?;
            if matches!(reply, ServiceReply::SecondBoundaryExpired) {
                return Ok(PublishIamOutcome::RetryOnce);
            }
            if matches!(reply, ServiceReply::Published(_)) {
                self.authz_store()
                    .local_epochs_handle()
                    .observe_policy(call.evaluation.guards.policy_advance()?);
            }
        }
        if matches!(reply, ServiceReply::Published(_))
            && let Some(arn) = role
        {
            self.sts_cache.invalidate_role(&arn);
        }
        Ok(PublishIamOutcome::Response(Response::new(Full::new(
            Bytes::from(stack_rpc::encode(&reply)?),
        ))))
    }
}

impl crate::authz::AuthzStore {
    fn stack_image(
        &self,
        actor: &ActorAuthority,
        c: &contracts::stack_rpc::mutation::MutationContext,
        guards: &contracts::stack_rpc::mutation::EpochGuards,
        body: &[u8],
    ) -> Result<contracts::stack_rpc::iam::Projection> {
        use contracts::stack_rpc::mutation::{Action, Kind};
        fn changes<T>(
            step: crate::cas::CasStep<T>,
        ) -> Result<Vec<crate::table_store::AuthRecordMutation>> {
            match step {
                crate::cas::CasStep::Apply { changes, .. } => Ok(changes),
                _ => Err(Error::Unauthorized),
            }
        }
        let ns = &c.target.account;
        let name = &c.name;
        let bind = |namespace: Option<&String>, key: Option<&String>| {
            if namespace.is_some_and(|n| n != ns)
                || key.is_some_and(|k| k != name)
                || (c.action == Action::Create && key.is_none())
            {
                return Err(Error::Unauthorized);
            }
            Ok(())
        };
        let plan = match (c.kind, &c.action) {
            (Kind::IamPolicy, Action::Delete(_)) => {
                changes(self.plan_delete_policy(actor, ns, name)?()?)?
            }
            (Kind::IamRole, Action::Delete(_)) => {
                changes(self.plan_delete_role(actor, ns, name)?()?)?
            }
            (Kind::IamPolicy, Action::Create | Action::Update(_)) => {
                let b: super::types::HttpPolicyBody =
                    serde_json::from_slice(body).map_err(|_| Error::Unauthorized)?;
                bind(b.namespace.as_ref(), b.name.as_ref())?;
                changes(self.plan_upsert_policy(
                    actor,
                    ns.clone(),
                    name.clone(),
                    b.description,
                    PolicyInput::Raw(b.policy_json.into_json_string()?),
                )?()?)?
            }
            (Kind::IamRole, Action::Create | Action::Update(_)) => {
                let b: HttpRoleBody =
                    serde_json::from_slice(body).map_err(|_| Error::Unauthorized)?;
                bind(b.namespace.as_ref(), b.name.as_ref())?;
                changes(self.plan_upsert_role(
                    actor,
                    RoleUpsertInput {
                        namespace: ns.clone(),
                        name: name.clone(),
                        description: b.description,
                        trust_policy: PolicyInput::Raw(b.trust_policy_json.into_json_string()?),
                        attached_policies: b.attached_policies,
                        inline_policy: b
                            .inline_policy_json
                            .map(PolicyDocInput::into_json_string)
                            .transpose()?
                            .map(PolicyInput::Raw),
                        permission_boundary: b.permission_boundary,
                        max_session_secs: b.max_session_secs,
                        allow_console_admin: b.allow_console_admin,
                        enabled: b.enabled,
                    },
                )?()?)?
            }
            _ => return Err(Error::Unauthorized),
        };
        let id = self.authz.resolve_ro()?.ok_or(Error::FeatureNotActive)?;
        let actions = plan
            .iter()
            .map(|p| self.authz.record_action(id, p))
            .collect::<Vec<_>>();
        contracts::stack_rpc::iam::Projection::capture(c, guards, &actions)
    }
}
