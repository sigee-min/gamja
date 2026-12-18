//! Public stack registry. Only ID Vault sees the signed HTTP request. The
//! agent receives typed operations over its separate ID Vault mTLS route.
use super::{HttpReqCtx, amz_error_resp, verify_sigv4};
use crate::{
    IdVaultService,
    authz_bridge::VerifiedCaller,
    crypto::{open_aead, seal_aead},
    tables::set_ttl,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::Bytes;
use contracts::{
    authz::{Arn, normalize_account_to_namespace},
    headers::amz,
    iam_actions::stack as actions,
    public_api::{ServiceId, is_stack_path},
    stack_rpc::{self, Call, Operation, Reply, Response, StackError, StackTarget},
    validation::validate_segment_id,
};
use gateway_kit::runtime::spawn_blocking_mutation;
use http::{Method, StatusCode};
use http_body_util::Full;
use model::{Error, Result};
use serde::{Serialize, de::DeserializeOwned};
use stack::registry::Registry;
use transport::ext_rpc::stack::{REQUEST_LIMIT, delegated_call};

// Bound abandoned public leases even if the signing key expires.
// Longer deployments can renew while their credentials remain valid.
const MAX_LEASE_TTL_MS: u64 = 60_000;

type HttpReply = http::Response<Full<Bytes>>;

pub(super) async fn handle(svc: &IdVaultService, ctx: HttpReqCtx<'_>) -> HttpReply {
    if ctx.method != Method::POST
        || !is_stack_path(ctx.path)
        || !ctx.query.is_empty()
        || ctx.headers.contains_key(amz::TARGET)
        || ctx
            .headers
            .get(amz::CONTENT_SHA256)
            .is_some_and(|v| v == auth::sigv4::UNSIGNED_PAYLOAD)
    {
        return amz_error_resp(&Error::Unauthorized);
    }
    let body = ctx.body.clone();
    let path = ctx.path.to_owned();
    let headers = ctx.headers;
    let caller = match verify_sigv4(svc, ctx, &[ServiceId::Stack.sigv4_name()]).await {
        Ok(caller) => caller,
        Err(e) => return amz_error_resp(&e),
    };
    let Some(date) = headers.get(amz::DATE).and_then(|v| v.to_str().ok()) else {
        return amz_error_resp(&Error::Unauthorized);
    };
    let date = date.to_owned();
    let svc = svc.clone();
    match spawn_blocking_mutation("stack registry", move || {
        let boundary = Boundary {
            svc: &svc,
            caller: &caller,
        };
        if body.len() > REQUEST_LIMIT {
            return response(Err(StackError::SpecTooLarge {
                bytes: body.len(),
                limit: REQUEST_LIMIT,
            }));
        }
        let req = stack_rpc::decode(&body)
            .map_err(|_| Error::InvalidArgument("invalid registry frame".into()))?;
        boundary.execute(req, &path, &date, &body)
    })
    .await
    {
        Ok(reply) => reply,
        Err(e) => {
            model::log::warn(
                "id-vault.stack-registry",
                "stack registry request failed",
                &[model::log::Field::display("error", &e)],
            );
            amz_error_resp(&e)
        }
    }
}

fn response(reply: Reply<Registry>) -> Result<HttpReply> {
    let status = reply
        .as_ref()
        .err()
        .map_or(StatusCode::OK.as_u16(), StackError::http_status);
    http::Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "application/octet-stream")
        .body(Full::new(Bytes::from(stack_rpc::encode(&reply)?)))
        .map_err(Error::backend)
}

struct Boundary<'a> {
    svc: &'a IdVaultService,
    caller: &'a VerifiedCaller,
}

impl Boundary<'_> {
    fn authorize(&self, action: &str, resource: &str) -> Result<()> {
        self.svc
            .iam
            .authorize_caller(self.caller, action, resource, &Default::default())
    }

    fn resource(&self, stack: &str, target: &str) -> Result<String> {
        validate_segment_id(stack)?;
        let branch = if target == "main" {
            None
        } else {
            let name = target.strip_prefix("branch/").ok_or(Error::Unauthorized)?;
            validate_segment_id(name)?;
            Some(name)
        };
        Ok(Arn::stack(
            &self.svc.iam.region,
            self.caller.principal.namespace(),
            stack,
            branch,
        )
        .to_gamja_arn())
    }

    // A scope is authenticated along with its token. Use the exact session,
    // including its access key, even if two sessions share a role ARN.
    fn scope(&self, kind: &str, target: &StackTarget, detail: &str) -> Result<Vec<u8>> {
        serde_json::to_vec(&(
            kind,
            &self.svc.iam.region,
            self.caller.principal.arn(),
            self.caller.principal.userid(),
            self.caller
                .access_key_id
                .as_deref()
                .ok_or(Error::Unauthorized)?,
            target,
            detail,
        ))
        .map_err(Error::backend)
    }

    fn publication<'a>(
        &'a self,
        target: &'a StackTarget,
        destroy: bool,
    ) -> Result<stack_rpc::publication::Publication<'a>> {
        let p = &self.caller.principal;
        Ok(stack_rpc::publication::Publication {
            session: stack_rpc::publication::SigningSession::verified(
                self.caller
                    .access_key_id
                    .as_deref()
                    .ok_or(Error::Unauthorized)?,
            )?,
            account: p.namespace(),
            arn: p.arn(),
            userid: p.userid(),
            region: &self.svc.iam.region,
            target,
            destroy,
        })
    }

    fn seal(&self, scope: &[u8], value: &impl Serialize) -> Result<String> {
        let key = self
            .svc
            .keys
            .tenant_dek(self.caller.principal.namespace())?;
        let data = serde_json::to_vec(value).map_err(Error::backend)?;
        Ok(URL_SAFE_NO_PAD.encode(seal_aead(&key, scope, &data, 1)?))
    }

    fn open<T: DeserializeOwned>(&self, scope: &[u8], token: &str) -> Result<T> {
        let key = self
            .svc
            .keys
            .tenant_dek(self.caller.principal.namespace())?;
        let sealed = URL_SAFE_NO_PAD
            .decode(token)
            .map_err(|_| Error::Unauthorized)?;
        let data = open_aead(&key, scope, &sealed).map_err(|_| Error::Unauthorized)?;
        serde_json::from_slice(&data).map_err(|_| Error::Unauthorized)
    }

    /// Conditional token consumption is shared across replicas. Retain the
    /// digest through both sides of the verifier's five-minute skew window.
    fn consume(&self, path: &str, date: &str, body: &[u8]) -> Result<()> {
        let key = self
            .caller
            .access_key_id
            .as_deref()
            .ok_or(Error::Unauthorized)?;
        let mut digest = blake3::Hasher::new();
        digest
            .update(key.as_bytes())
            .update(date.as_bytes())
            .update(path.as_bytes())
            .update(body);
        let pk = format!("STACK#REQUEST#{}", digest.finalize().to_hex());
        let store = &self.svc.store;
        let expiry = self
            .svc
            .authority
            .authorizer()
            .clock()
            .now_secs()
            .saturating_add(601);
        store
            .put_json_if_absent(store.ids.idp_tokens, &pk, "sigv4", &expiry, |item| {
                set_ttl(item, Some(expiry))
            })
            .map_err(|e| match e {
                Error::Conflict(_) => Error::Unauthorized,
                other => other,
            })
    }

    fn execute(
        &self,
        mut req: Call<Registry>,
        path: &str,
        date: &str,
        body: &[u8],
    ) -> Result<HttpReply> {
        use Operation::*;
        let ns = self.caller.principal.namespace();
        let target = &mut req.target;
        if normalize_account_to_namespace(&target.account) != ns {
            return Err(Error::Unauthorized);
        }
        target.account = ns.to_owned();
        let mut lease_scope = None;
        let mut list_scope = None;
        if let ListDeployments { prefix, page } = &mut req.op {
            self.authorize(
                actions::LIST_STACKS,
                &Arn::stack(&self.svc.iam.region, ns, "*", None).to_gamja_arn(),
            )?;
            let scope = self.scope("stack-list", target, prefix)?;
            if let Some(token) = page {
                *token = self.open(&scope, token)?;
            }
            list_scope = Some(scope);
        } else {
            let resource = self.resource(&target.stack, &target.target)?;
            let write_action = |destroy| {
                if destroy {
                    actions::DESTROY_STACK
                } else {
                    actions::APPLY_STACK
                }
            };
            let action = match &mut req.op {
                GetDeployment { .. } => actions::GET_STACK,
                DeleteDeployment => actions::DESTROY_STACK,
                AcquireLease {
                    holder, destroy, ..
                } => {
                    lease_scope = Some((self.scope("stack-lease", target, holder)?, *destroy));
                    write_action(*destroy)
                }
                RenewLease { lease, .. }
                | CheckLease { lease }
                | ReleaseLease { lease }
                | Journal { lease, .. }
                | FinalizeUnchanged { lease, .. }
                | Commit { lease, .. } => {
                    let scope = self.scope("stack-lease", target, &lease.holder)?;
                    // Only a successful acquisition can issue this pair. The agent
                    // still compares the original token and holder atomically
                    // against the live registry header on every operation.
                    let (destroy, token): (bool, String) =
                        self.open(&scope, lease.sealed_token()?)?;
                    self.publication(target, destroy)?.verify(lease, &token)?;
                    if lease.expires_at_ms <= self.svc.authority.authorizer().clock().now_ms() {
                        return Err(Error::Unauthorized);
                    }
                    lease.token = token;
                    lease_scope = Some((scope, destroy));
                    write_action(destroy)
                }
                ListDeployments { .. } => return Err(Error::Unauthorized),
            };
            self.authorize(action, &resource)?;
            if let AcquireLease { ttl_ms, .. } | RenewLease { ttl_ms, .. } = &req.op
                && !(1..=MAX_LEASE_TTL_MS).contains(ttl_ms)
            {
                return Err(Error::InvalidArgument(
                    format!("stack lease TTL must be between 1 and {MAX_LEASE_TTL_MS} ms").into(),
                ));
            }
        }
        let pool = self
            .svc
            .stack_pool
            .as_ref()
            .ok_or_else(|| Error::Backend("registry unavailable".into()))?;
        if !matches!(
            req.op,
            GetDeployment { .. } | ListDeployments { .. } | CheckLease { .. }
        ) {
            self.consume(path, date, body)?;
        }
        let mut reply = delegated_call::<Registry>(pool, &req)?;
        match &mut reply {
            Ok(Response::Lease(lease)) => {
                let (scope, destroy) = lease_scope.ok_or(Error::Unauthorized)?;
                if !matches!(req.op, AcquireLease { .. } | RenewLease { .. }) {
                    return Err(Error::Unauthorized);
                }
                let sealed = self.seal(&scope, &(destroy, &lease.token))?;
                lease.token = self
                    .publication(&req.target, destroy)?
                    .issue(lease, &sealed)?;
            }
            Ok(Response::Page { items, next }) => {
                let scope = list_scope.ok_or(Error::Unauthorized)?;
                let mut visible = Vec::new();
                for (key, summary) in items.drain(..) {
                    let (name, target) = key.split_once('/').ok_or(Error::Unauthorized)?;
                    let arn = self.resource(name, target)?;
                    match self
                        .authorize(actions::LIST_STACKS, &arn)
                        .and_then(|_| self.authorize(actions::GET_STACK, &arn))
                    {
                        Ok(()) => visible.push((key, summary)),
                        Err(Error::Unauthorized) => continue,
                        Err(e) => return Err(e),
                    }
                }
                *items = visible;
                if let Some(cursor) = next {
                    *cursor = self.seal(&scope, cursor)?;
                }
            }
            Err(StackError::Storage(message)) => {
                model::log::warn(
                    "id-vault.stack-registry",
                    "stack registry storage error",
                    &[model::log::Field::str("detail", message)],
                );
                *message = "registry operation failed".into();
            }
            _ => {}
        }
        response(reply)
    }
}

#[cfg(test)]
mod tests;
