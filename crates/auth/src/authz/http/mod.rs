//! HTTP admin and introspection route dispatcher for `/auth/v1/authz/*`.

pub mod denials;
pub mod ops;
mod types;

use crate::{
    Authority,
    authz::types::{MAX_CAPABILITIES_BATCH, MutateReply},
    http::wire,
};
use bytes::Bytes;
use contracts::{
    authz::Arn,
    iam_actions::{ACTION_CATALOG, iam, s3 as s3_actions},
};
use http::{Method, Request, Response};
use http_body_util::{BodyExt, Full};
use model::{Error, Result};
use types::{
    ActionCatalogItem, HttpBoundaryBody, HttpCapabilitiesBody, HttpExplainBody, HttpNamespaceBody,
    HttpPolicyBody, HttpResourcePolicyBody, HttpRoleBody, extract_resource_bucket,
    parse_query_opts, read_authz_json_body, reject_unsupported_dry_run, split_ns_entity,
};

/// Constructed only by the admin router after transport, route, origin and freshness checks.
#[derive(Clone)]
pub struct StackIamGate {
    pub action: &'static str,
    pub resource: String,
    pub region: String,
    pub transport: crate::http::front_door::FrontDoorTransport,
    pub sync_deadline_ms: u64,
}

pub enum IamAccess {
    Publish(crate::sigv4::stack::StackAllow),
    Observe(crate::sigv4::stack::StackAllow<contracts::stack_rpc::iam::Observe>),
}

impl StackIamGate {
    pub async fn authorize(
        &self,
        authority: &Authority,
        request: crate::SigV4Request<'_>,
    ) -> Result<IamAccess> {
        use contracts::stack_rpc::{iam::Target, mutation::MutationContext};
        let raw = crate::http::front_door::single_header(
            request.headers,
            contracts::headers::STACK_MUTATION,
        )
        .ok_or(Error::Unauthorized)?;
        let verifier = crate::sigv4::stack::StackVerifier {
            region: &self.region,
            services: &["iam"],
            max_clock_skew_secs: 300,
            sync_deadline_ms: self.sync_deadline_ms,
        };
        let check = |arn| {
            let mut check = crate::authz::AuthzRequest::new(self.action, arn);
            check.source_ip = self.transport.source_ip;
            check.secure_transport = self.transport.secure_transport;
            check
        };
        if raw.starts_with(contracts::stack_rpc::iam::Observe::PREFIX) {
            return authority
                .authorize_iam_read(request, &verifier, check(&self.resource))
                .await
                .map(IamAccess::Observe);
        }
        let context = MutationContext::decode(raw, request.body)?;
        let target = Target::new(&context)?;
        if self.resource != target.arn && !(request.method == "POST" && self.resource == "*") {
            return Err(Error::Unauthorized);
        }
        authority
            .authorize_stack(request, &verifier, check(&target.arn), |_, _| async {
                Ok(None)
            })
            .await
            .map(IamAccess::Publish)
    }
}

impl Authority {
    async fn authz_store_op<T: Send + 'static>(
        &self,
        work: impl FnOnce(&crate::authz::store::AuthzStore) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let store = self.authz_store().clone();
        self.run_authz_blocking(move || work(&store)).await
    }

    async fn authz_get_json<T: serde::Serialize + Send + 'static>(
        &self,
        work: impl FnOnce(&crate::authz::store::AuthzStore) -> Result<Option<T>> + Send + 'static,
    ) -> Result<Response<Full<Bytes>>> {
        wire::json(&self.authz_store_op(work).await?.ok_or(Error::NotFound)?)
    }

    /// Handle `/auth/v1/authz/*` administrative, linting, explain, and capabilities routes.
    pub(crate) async fn handle_authz_route<B>(
        &self,
        method: &Method,
        path: &str,
        query: &str,
        cookie: &str,
        csrf: &str,
        request: Request<B>,
    ) -> Result<Response<Full<Bytes>>>
    where
        B: BodyExt<Data = Bytes>,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let opts = parse_query_opts(query)?;
        let sub = path.strip_prefix("/auth/v1/authz").ok_or(Error::NotFound)?;
        // A malformed stack request must never fall through to cookie dispatch.
        if request
            .headers()
            .contains_key(contracts::headers::STACK_MUTATION)
        {
            let (mut parts, body) = request.into_parts();
            let gate = parts
                .extensions
                .remove::<StackIamGate>()
                .ok_or(Error::Unauthorized)?;
            let pool = parts
                .extensions
                .remove::<transport::AgentPool>()
                .ok_or(Error::Unauthorized)?;
            let body = wire::body(Request::new(body)).await?;
            let sigv4 = crate::SigV4Request {
                method: method.as_str(),
                path,
                query,
                headers: &parts.headers,
                body: &body,
            };
            return match gate.authorize(self, sigv4).await? {
                IamAccess::Publish(allow) => {
                    match self.publish_iam(allow, body.clone(), pool.clone()).await? {
                        ops::PublishIamOutcome::Response(resp) => Ok(resp),
                        ops::PublishIamOutcome::RetryOnce => {
                            let IamAccess::Publish(fresh) = gate.authorize(self, sigv4).await?
                            else {
                                return Err(Error::Unauthorized);
                            };
                            match self.publish_iam(fresh, body, pool).await? {
                                ops::PublishIamOutcome::Response(resp) => Ok(resp),
                                ops::PublishIamOutcome::RetryOnce => Err(Error::Unauthorized),
                            }
                        }
                    }
                }
                IamAccess::Observe(allow) => self.observe_iam(allow, pool).await,
            };
        }
        if matches!(sub.split('/').nth(1), Some("policies" | "roles"))
            && request.headers().contains_key(http::header::AUTHORIZATION)
        {
            return Err(Error::Unauthorized);
        }

        let deleted_json =
            |epoch: u64| wire::json(&serde_json::json!({ "deleted": true, "epoch": epoch }));
        match (method, sub) {
            (&Method::GET, "/actions") => {
                self.authorize_authz_route(cookie, None, "iam:ListPolicies", "*")
                    .await?;
                let actions: Vec<ActionCatalogItem> = ACTION_CATALOG
                    .iter()
                    .map(|spec| ActionCatalogItem {
                        name: spec.name,
                        resource_type: spec.resource_type,
                        read_only: spec.read_only,
                        context_keys: spec.context_keys,
                    })
                    .collect();
                wire::json(&serde_json::json!({ "actions": actions }))
            }
            (&Method::GET, "/namespaces") => {
                self.authorize_authz_route(cookie, None, "iam:ListNamespaces", "*")
                    .await?;
                let (cursor, limit) = (opts.cursor, opts.limit);
                wire::json(
                    &self
                        .authz_store_op(move |s| s.list_namespaces(cursor.as_deref(), limit))
                        .await?,
                )
            }
            (&Method::POST, "/namespaces") => {
                let caller = self
                    .authorize_authz_route(cookie, Some(csrf), "iam:CreateNamespace", "*")
                    .await?;
                let body: HttpNamespaceBody = read_authz_json_body(request).await?;
                let ns = body
                    .namespace
                    .clone()
                    .ok_or_else(|| Error::InvalidArgument("missing namespace".into()))?;
                self.exec_upsert_namespace(caller.actor, ns, body, &opts)
                    .await
            }
            (&Method::GET, p) if let Some(tail) = p.strip_prefix("/namespaces/") => {
                if tail.ends_with("/boundary") {
                    return Err(Error::NotFound);
                }
                self.authorize_authz_route(
                    cookie,
                    None,
                    "iam:GetNamespace",
                    &format!("arn:gamja:iam::{tail}:namespace/{tail}"),
                )
                .await?;
                let ns = tail.to_owned();
                self.authz_get_json(move |s| s.get_namespace(&ns)).await
            }
            (&Method::PUT, p) if let Some(tail) = p.strip_prefix("/namespaces/") => {
                if let Some(ns) = tail.strip_suffix("/boundary") {
                    let caller = self
                        .authorize_authz_route(
                            cookie,
                            Some(csrf),
                            "iam:PutNamespaceBoundary",
                            &format!("arn:gamja:iam::{ns}:namespace/{ns}"),
                        )
                        .await?;
                    let body: HttpBoundaryBody = read_authz_json_body(request).await?;
                    return self
                        .exec_put_namespace_boundary(caller.actor, ns.to_owned(), body, &opts)
                        .await;
                }
                let caller = self
                    .authorize_authz_route(
                        cookie,
                        Some(csrf),
                        "iam:UpdateNamespace",
                        &format!("arn:gamja:iam::{tail}:namespace/{tail}"),
                    )
                    .await?;
                let body: HttpNamespaceBody = read_authz_json_body(request).await?;
                let ns = body.namespace.clone().unwrap_or_else(|| tail.to_owned());
                if ns != tail {
                    return Err(Error::InvalidArgument(
                        "namespace path/body mismatch".into(),
                    ));
                }
                self.exec_upsert_namespace(caller.actor, ns, body, &opts)
                    .await
            }
            (&Method::DELETE, p) if let Some(tail) = p.strip_prefix("/namespaces/") => {
                if let Some(ns) = tail.strip_suffix("/boundary") {
                    let caller = self
                        .authorize_authz_route(
                            cookie,
                            Some(csrf),
                            "iam:DeleteNamespaceBoundary",
                            &format!("arn:gamja:iam::{ns}:namespace/{ns}"),
                        )
                        .await?;
                    reject_unsupported_dry_run(&opts)?;
                    let ns_o = ns.to_owned();
                    let (item, epoch) = self
                        .authz_store_op(move |s| {
                            s.set_namespace_boundary(&caller.actor, &ns_o, None)
                        })
                        .await?;
                    return wire::json(&MutateReply {
                        item,
                        epoch,
                        lint: None,
                    });
                }
                let caller = self
                    .authorize_authz_route(
                        cookie,
                        Some(csrf),
                        "iam:DeleteNamespace",
                        &format!("arn:gamja:iam::{tail}:namespace/{tail}"),
                    )
                    .await?;
                reject_unsupported_dry_run(&opts)?;
                let ns = tail.to_owned();
                deleted_json(
                    self.authz_store_op(move |s| s.delete_namespace(&caller.actor, &ns))
                        .await?,
                )
            }
            (&Method::GET, "/policies") => {
                let caller = self
                    .authorize_authz_route(cookie, None, "iam:ListPolicies", "*")
                    .await?;
                let ns = opts
                    .namespace
                    .unwrap_or_else(|| caller.actor.caller_namespace.clone());
                let (cursor, limit) = (opts.cursor, opts.limit);
                wire::json(
                    &self
                        .authz_store_op(move |s| s.list_policies(&ns, cursor.as_deref(), limit))
                        .await?,
                )
            }
            (&Method::POST, "/policies") => {
                let caller = self
                    .authorize_authz_route(cookie, Some(csrf), "iam:CreatePolicy", "*")
                    .await?;
                let body: HttpPolicyBody = read_authz_json_body(request).await?;
                let ns = body
                    .namespace
                    .unwrap_or_else(|| caller.actor.caller_namespace.clone());
                let name = body
                    .name
                    .ok_or_else(|| Error::InvalidArgument("missing policy name".into()))?;
                self.exec_upsert_policy(
                    caller.actor,
                    ns,
                    name,
                    body.description,
                    body.policy_json,
                    &opts,
                )
                .await
            }
            (&Method::GET, p) if let Some(rest) = p.strip_prefix("/policies/") => {
                let (ns, name) = split_ns_entity(rest)?;
                self.authorize_authz_route(
                    cookie,
                    None,
                    "iam:GetPolicy",
                    &format!("arn:gamja:iam::{ns}:policy/{name}"),
                )
                .await?;
                let (ns_o, name_o) = (ns.to_owned(), name.to_owned());
                self.authz_get_json(move |s| s.get_policy(&ns_o, &name_o))
                    .await
            }
            (&Method::PUT, p) if let Some(rest) = p.strip_prefix("/policies/") => {
                let (ns_path, name_path) = split_ns_entity(rest)?;
                let caller = self
                    .authorize_authz_route(
                        cookie,
                        Some(csrf),
                        "iam:UpdatePolicy",
                        &format!("arn:gamja:iam::{ns_path}:policy/{name_path}"),
                    )
                    .await?;
                let body: HttpPolicyBody = read_authz_json_body(request).await?;
                let ns = body.namespace.unwrap_or_else(|| ns_path.to_owned());
                let name = body.name.unwrap_or_else(|| name_path.to_owned());
                if ns != ns_path || name != name_path {
                    return Err(Error::InvalidArgument("policy path/body mismatch".into()));
                }
                self.exec_upsert_policy(
                    caller.actor,
                    ns,
                    name,
                    body.description,
                    body.policy_json,
                    &opts,
                )
                .await
            }
            (&Method::DELETE, p) if let Some(rest) = p.strip_prefix("/policies/") => {
                let (ns, name) = split_ns_entity(rest)?;
                let caller = self
                    .authorize_authz_route(
                        cookie,
                        Some(csrf),
                        "iam:DeletePolicy",
                        &format!("arn:gamja:iam::{ns}:policy/{name}"),
                    )
                    .await?;
                reject_unsupported_dry_run(&opts)?;
                let (ns_o, name_o) = (ns.to_owned(), name.to_owned());
                deleted_json(
                    self.authz_store_op(move |s| s.delete_policy(&caller.actor, &ns_o, &name_o))
                        .await?,
                )
            }
            (&Method::GET, "/roles") => {
                let caller = self
                    .authorize_authz_route(cookie, None, "iam:ListRoles", "*")
                    .await?;
                let ns = opts
                    .namespace
                    .unwrap_or_else(|| caller.actor.caller_namespace.clone());
                let (cursor, limit) = (opts.cursor, opts.limit);
                wire::json(
                    &self
                        .authz_store_op(move |s| s.list_roles(&ns, cursor.as_deref(), limit))
                        .await?,
                )
            }
            (&Method::POST, "/roles") => {
                let caller = self
                    .authorize_authz_route(cookie, Some(csrf), "iam:CreateRole", "*")
                    .await?;
                let body: HttpRoleBody = read_authz_json_body(request).await?;
                let ns = body
                    .namespace
                    .clone()
                    .unwrap_or_else(|| caller.actor.caller_namespace.clone());
                let name = body
                    .name
                    .clone()
                    .ok_or_else(|| Error::InvalidArgument("missing role name".into()))?;
                self.exec_upsert_role(caller.actor, ns, name, body, &opts)
                    .await
            }
            (&Method::GET, p) if let Some(rest) = p.strip_prefix("/roles/") => {
                let (ns, name) = split_ns_entity(rest)?;
                self.authorize_authz_route(
                    cookie,
                    None,
                    "iam:GetRole",
                    &Arn::iam_role(ns, name).to_gamja_arn(),
                )
                .await?;
                let (ns_o, name_o) = (ns.to_owned(), name.to_owned());
                self.authz_get_json(move |s| s.get_role(&ns_o, &name_o))
                    .await
            }
            (&Method::PUT, p) if let Some(rest) = p.strip_prefix("/roles/") => {
                let (ns_path, name_path) = split_ns_entity(rest)?;
                let caller = self
                    .authorize_authz_route(
                        cookie,
                        Some(csrf),
                        "iam:UpdateRole",
                        &Arn::iam_role(ns_path, name_path).to_gamja_arn(),
                    )
                    .await?;
                let body: HttpRoleBody = read_authz_json_body(request).await?;
                let ns = body.namespace.clone().unwrap_or_else(|| ns_path.to_owned());
                let name = body.name.clone().unwrap_or_else(|| name_path.to_owned());
                if ns != ns_path || name != name_path {
                    return Err(Error::InvalidArgument("role path/body mismatch".into()));
                }
                self.exec_upsert_role(caller.actor, ns, name, body, &opts)
                    .await
            }
            (&Method::DELETE, p) if let Some(rest) = p.strip_prefix("/roles/") => {
                let (ns, name) = split_ns_entity(rest)?;
                let caller = self
                    .authorize_authz_route(
                        cookie,
                        Some(csrf),
                        "iam:DeleteRole",
                        &Arn::iam_role(ns, name).to_gamja_arn(),
                    )
                    .await?;
                reject_unsupported_dry_run(&opts)?;
                let (ns_o, name_o) = (ns.to_owned(), name.to_owned());
                let epoch = self
                    .authz_store_op(move |s| s.delete_role(&caller.actor, &ns_o, &name_o))
                    .await?;
                self.sts_cache
                    .invalidate_role(&Arn::iam_role(ns, name).to_gamja_arn());
                deleted_json(epoch)
            }
            (&Method::GET, "/resource-policies") => {
                self.authorize_authz_route(cookie, None, s3_actions::GET_BUCKET_POLICY, "*")
                    .await?;
                let (cursor, limit) = (opts.cursor, opts.limit);
                wire::json(
                    &self
                        .authz_store_op(move |s| s.list_resource_policies(cursor.as_deref(), limit))
                        .await?,
                )
            }
            (&Method::POST, "/resource-policies") => {
                let caller = self
                    .authorize_authz_route(cookie, Some(csrf), s3_actions::PUT_BUCKET_POLICY, "*")
                    .await?;
                let body: HttpResourcePolicyBody = read_authz_json_body(request).await?;
                let bucket = body
                    .bucket
                    .clone()
                    .ok_or_else(|| Error::InvalidArgument("missing bucket name".into()))?;
                self.exec_put_resource_policy(caller.actor, bucket, body, &opts)
                    .await
            }
            (&Method::GET, p) if p.starts_with("/resource-policies/") => {
                let bucket = extract_resource_bucket(p)?;
                self.authorize_authz_route(
                    cookie,
                    None,
                    s3_actions::GET_BUCKET_POLICY,
                    &Arn::s3_bucket(bucket).to_gamja_arn(),
                )
                .await?;
                let b_owned = bucket.to_owned();
                self.authz_get_json(move |s| s.get_resource_policy(&b_owned))
                    .await
            }
            (&Method::PUT, p) if p.starts_with("/resource-policies/") => {
                let bucket_path = extract_resource_bucket(p)?;
                let caller = self
                    .authorize_authz_route(
                        cookie,
                        Some(csrf),
                        s3_actions::PUT_BUCKET_POLICY,
                        &Arn::s3_bucket(bucket_path).to_gamja_arn(),
                    )
                    .await?;
                let body: HttpResourcePolicyBody = read_authz_json_body(request).await?;
                let bucket = body
                    .bucket
                    .clone()
                    .unwrap_or_else(|| bucket_path.to_owned());
                if bucket != bucket_path {
                    return Err(Error::InvalidArgument("bucket path/body mismatch".into()));
                }
                self.exec_put_resource_policy(caller.actor, bucket, body, &opts)
                    .await
            }
            (&Method::DELETE, p) if p.starts_with("/resource-policies/") => {
                let bucket = extract_resource_bucket(p)?;
                let caller = self
                    .authorize_authz_route(
                        cookie,
                        Some(csrf),
                        s3_actions::DELETE_BUCKET_POLICY,
                        &Arn::s3_bucket(bucket).to_gamja_arn(),
                    )
                    .await?;
                reject_unsupported_dry_run(&opts)?;
                let b_owned = bucket.to_owned();
                deleted_json(
                    self.authz_store_op(move |s| s.delete_resource_policy(&caller.actor, &b_owned))
                        .await?,
                )
            }
            (&Method::POST, "/explain") => {
                let caller = self
                    .authorize_authz_route(cookie, Some(csrf), iam::SIMULATE_PRINCIPAL_POLICY, "*")
                    .await?;
                let body: HttpExplainBody = read_authz_json_body(request).await?;
                self.exec_explain(caller, body).await
            }
            (&Method::POST, "/capabilities") => {
                let caller = self
                    .authorize_authz_route_authenticated(cookie, Some(csrf))
                    .await?;
                let body: HttpCapabilitiesBody = read_authz_json_body(request).await?;
                if body.checks.len() > MAX_CAPABILITIES_BATCH {
                    return Err(Error::InvalidArgument(
                        "capabilities batch exceeds 256 checks".into(),
                    ));
                }
                self.exec_capabilities(caller, body).await
            }
            _ => Err(Error::NotFound),
        }
    }
}
