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
            let verified = gate.authorize(self, sigv4).await?;
            return match verified {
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
                let store = self.authz_store().clone();
                let (cursor, limit) = (opts.cursor, opts.limit);
                let page = self
                    .run_authz_blocking(move || store.list_namespaces(cursor.as_deref(), limit))
                    .await?;
                wire::json(&page)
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
            (&Method::GET, p) if p.starts_with("/namespaces/") => {
                let tail = p.strip_prefix("/namespaces/").unwrap_or("");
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
                let store = self.authz_store().clone();
                let ns = tail.to_owned();
                let rec = self
                    .run_authz_blocking(move || store.get_namespace(&ns))
                    .await?
                    .ok_or(Error::NotFound)?;
                wire::json(&rec)
            }
            (&Method::PUT, p) if p.starts_with("/namespaces/") => {
                self.handle_namespace_put(p, cookie, csrf, &opts, request)
                    .await
            }
            (&Method::DELETE, p) if p.starts_with("/namespaces/") => {
                self.handle_namespace_delete(p, cookie, csrf, &opts).await
            }
            (&Method::GET, "/policies") => {
                let caller = self
                    .authorize_authz_route(cookie, None, "iam:ListPolicies", "*")
                    .await?;
                let ns = opts
                    .namespace
                    .unwrap_or_else(|| caller.actor.caller_namespace.clone());
                let store = self.authz_store().clone();
                let (cursor, limit) = (opts.cursor, opts.limit);
                let page = self
                    .run_authz_blocking(move || store.list_policies(&ns, cursor.as_deref(), limit))
                    .await?;
                wire::json(&page)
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
            (&Method::GET, p) if p.starts_with("/policies/") => {
                let (ns, name) = split_ns_entity(p.strip_prefix("/policies/").unwrap_or(""))?;
                self.authorize_authz_route(
                    cookie,
                    None,
                    "iam:GetPolicy",
                    &format!("arn:gamja:iam::{ns}:policy/{name}"),
                )
                .await?;
                let store = self.authz_store().clone();
                let (ns_o, name_o) = (ns.to_owned(), name.to_owned());
                let rec = self
                    .run_authz_blocking(move || store.get_policy(&ns_o, &name_o))
                    .await?
                    .ok_or(Error::NotFound)?;
                wire::json(&rec)
            }
            (&Method::PUT, p) if p.starts_with("/policies/") => {
                let (ns_path, name_path) =
                    split_ns_entity(p.strip_prefix("/policies/").unwrap_or(""))?;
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
            (&Method::DELETE, p) if p.starts_with("/policies/") => {
                let (ns, name) = split_ns_entity(p.strip_prefix("/policies/").unwrap_or(""))?;
                let caller = self
                    .authorize_authz_route(
                        cookie,
                        Some(csrf),
                        "iam:DeletePolicy",
                        &format!("arn:gamja:iam::{ns}:policy/{name}"),
                    )
                    .await?;
                reject_unsupported_dry_run(&opts)?;
                let store = self.authz_store().clone();
                let (ns_o, name_o) = (ns.to_owned(), name.to_owned());
                let epoch = self
                    .run_authz_blocking(move || store.delete_policy(&caller.actor, &ns_o, &name_o))
                    .await?;
                wire::json(&serde_json::json!({ "deleted": true, "epoch": epoch }))
            }
            (&Method::GET, "/roles") => {
                let caller = self
                    .authorize_authz_route(cookie, None, "iam:ListRoles", "*")
                    .await?;
                let ns = opts
                    .namespace
                    .unwrap_or_else(|| caller.actor.caller_namespace.clone());
                let store = self.authz_store().clone();
                let (cursor, limit) = (opts.cursor, opts.limit);
                let page = self
                    .run_authz_blocking(move || store.list_roles(&ns, cursor.as_deref(), limit))
                    .await?;
                wire::json(&page)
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
            (&Method::GET, p) if p.starts_with("/roles/") => {
                let (ns, name) = split_ns_entity(p.strip_prefix("/roles/").unwrap_or(""))?;
                self.authorize_authz_route(
                    cookie,
                    None,
                    "iam:GetRole",
                    &Arn::iam_role(ns, name).to_gamja_arn(),
                )
                .await?;
                let store = self.authz_store().clone();
                let (ns_o, name_o) = (ns.to_owned(), name.to_owned());
                let rec = self
                    .run_authz_blocking(move || store.get_role(&ns_o, &name_o))
                    .await?
                    .ok_or(Error::NotFound)?;
                wire::json(&rec)
            }
            (&Method::PUT, p) if p.starts_with("/roles/") => {
                let (ns_path, name_path) =
                    split_ns_entity(p.strip_prefix("/roles/").unwrap_or(""))?;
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
            (&Method::DELETE, p) if p.starts_with("/roles/") => {
                let (ns, name) = split_ns_entity(p.strip_prefix("/roles/").unwrap_or(""))?;
                let caller = self
                    .authorize_authz_route(
                        cookie,
                        Some(csrf),
                        "iam:DeleteRole",
                        &Arn::iam_role(ns, name).to_gamja_arn(),
                    )
                    .await?;
                reject_unsupported_dry_run(&opts)?;
                let store = self.authz_store().clone();
                let (ns_o, name_o) = (ns.to_owned(), name.to_owned());
                let epoch = self
                    .run_authz_blocking(move || store.delete_role(&caller.actor, &ns_o, &name_o))
                    .await?;
                self.sts_cache
                    .invalidate_role(&Arn::iam_role(ns, name).to_gamja_arn());
                wire::json(&serde_json::json!({ "deleted": true, "epoch": epoch }))
            }
            (&Method::GET, "/resource-policies") => {
                self.authorize_authz_route(cookie, None, s3_actions::GET_BUCKET_POLICY, "*")
                    .await?;
                let store = self.authz_store().clone();
                let (cursor, limit) = (opts.cursor, opts.limit);
                let page = self
                    .run_authz_blocking(move || {
                        store.list_resource_policies(cursor.as_deref(), limit)
                    })
                    .await?;
                wire::json(&page)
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
                let store = self.authz_store().clone();
                let b_owned = bucket.to_owned();
                let rec = self
                    .run_authz_blocking(move || store.get_resource_policy(&b_owned))
                    .await?
                    .ok_or(Error::NotFound)?;
                wire::json(&rec)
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
                let store = self.authz_store().clone();
                let b_owned = bucket.to_owned();
                let epoch = self
                    .run_authz_blocking(move || {
                        store.delete_resource_policy(&caller.actor, &b_owned)
                    })
                    .await?;
                wire::json(&serde_json::json!({ "deleted": true, "epoch": epoch }))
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

    async fn handle_namespace_put<B>(
        &self,
        subpath: &str,
        cookie: &str,
        csrf: &str,
        opts: &types::QueryOpts,
        request: Request<B>,
    ) -> Result<Response<Full<Bytes>>>
    where
        B: BodyExt<Data = Bytes>,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let tail = subpath.strip_prefix("/namespaces/").unwrap_or("");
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
                .exec_put_namespace_boundary(caller.actor, ns.to_owned(), body, opts)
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
        self.exec_upsert_namespace(caller.actor, ns, body, opts)
            .await
    }

    async fn handle_namespace_delete(
        &self,
        subpath: &str,
        cookie: &str,
        csrf: &str,
        opts: &types::QueryOpts,
    ) -> Result<Response<Full<Bytes>>> {
        let tail = subpath.strip_prefix("/namespaces/").unwrap_or("");
        if let Some(ns) = tail.strip_suffix("/boundary") {
            let caller = self
                .authorize_authz_route(
                    cookie,
                    Some(csrf),
                    "iam:DeleteNamespaceBoundary",
                    &format!("arn:gamja:iam::{ns}:namespace/{ns}"),
                )
                .await?;
            reject_unsupported_dry_run(opts)?;
            let store = self.authz_store().clone();
            let ns_owned = ns.to_owned();
            let (item, epoch) = self
                .run_authz_blocking(move || {
                    store.set_namespace_boundary(&caller.actor, &ns_owned, None)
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
        reject_unsupported_dry_run(opts)?;
        let store = self.authz_store().clone();
        let ns = tail.to_owned();
        let epoch = self
            .run_authz_blocking(move || store.delete_namespace(&caller.actor, &ns))
            .await?;
        wire::json(&serde_json::json!({ "deleted": true, "epoch": epoch }))
    }
}
