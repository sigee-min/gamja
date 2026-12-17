//! Only the signed /Execute path can ask the owner for a SCRAM challenge.
//! The two calls have independent live authorization and share no local state.
use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use contracts::{
    authz::Arn,
    headers::STACK_MUTATION,
    rdb::ScramVerifier,
    stack_rpc::{
        mutation::{Action, Effect, MutationContext, ServiceCall, ServiceReply},
        rdb::{Admission, Plan, Request as CatalogRequest},
    },
};
use gateway_kit::{plane::PlaneClass, security::FrontDoorTransport, sigv4::VerificationFreshness};
use secret::{RolePassword, RolePasswordRequest};

fn deny() -> DataApiError {
    DataApiError::access_denied("signed catalog request denied")
}

fn owner_error(error: model::Error) -> DataApiError {
    match error {
        model::Error::Unauthorized => deny(),
        model::Error::Conflict(_) => DataApiError::bad_request("catalog changed, replan"),
        _ => DataApiError::timeout("catalog publication unconfirmed"),
    }
}

impl RdsDataApiApp {
    pub(super) async fn handle_stack(
        &self,
        preauth: PreAuthPermit,
        sig: SigV4Request<'_>,
        transport: FrontDoorTransport,
    ) -> Result<Vec<u8>, DataApiError> {
        let raw = sig
            .headers
            .get(STACK_MUTATION)
            .and_then(|h| h.to_str().ok())
            .ok_or_else(deny)?;
        let c = MutationContext::decode(raw, sig.body).map_err(|_| deny())?;
        let req = CatalogRequest::parse(&c, sig.body).map_err(|_| deny())?;
        let cluster = c.dependencies.get("cluster").ok_or_else(deny)?;
        let arn =
            Arn::rdb_cluster(self.verifier.region(), &c.target.account, cluster).to_gamja_arn();
        let verifier = &self.verifier.inner;
        let pool = verifier.stack_pool.as_ref().ok_or_else(deny)?;
        let resolver = self.secret_resolver.as_ref().ok_or_else(deny)?;
        let authorize = || {
            let mut check = auth::authz::AuthzRequest::new(iam::EXECUTE_STATEMENT, &arn);
            check.source_ip = transport.source_ip;
            check.secure_transport = transport.secure_transport;
            verifier.authorize_stack(sig, check, |_, _| async { Ok(None) })
        };
        let evaluation = authorize().await.map_err(|_| deny())?.into_evaluation();
        let _permit = preauth
            .handoff(PlaneClass::Control)
            .map_err(data_api_plane_error)?;
        let credentials = |secret| {
            self.verifier.verify_and_authorize_with_freshness(
                sig,
                iam::EXECUTE_STATEMENT,
                &arn,
                Some(secret),
                transport,
                VerificationFreshness::LiveControlPlane,
            )
        };
        let id = credentials(&req.admin_secret_arn).await?;
        if id.namespace != evaluation.account || id.principal != evaluation.userid {
            return Err(deny());
        }
        let admin = resolver
            .resolve_db_secret(&req.admin_secret_arn, &id.secret_creds)
            .await?;
        if admin.password.is_empty() || admin.username.trim().is_empty() {
            return Err(deny());
        }
        let challenge = ServiceCall {
            evaluation,
            effect: Effect::RdbChallenge {
                admin: admin.username.clone(),
            },
        };
        let ServiceReply::RdbChallenge {
            salt,
            iterations,
            nonce,
        } = pool
            .publish_stack_resource(&challenge)
            .await
            .map_err(owner_error)?
        else {
            return Err(deny());
        };
        let salt = STANDARD.decode(salt).map_err(|_| deny())?;
        let mut derived =
            ScramVerifier::from_password_with_salt(&admin.password, &salt, iterations);
        let proof = model::crypto::hmac_sha256(&derived.server_key, &nonce);
        use zeroize::Zeroize;
        derived.server_key.zeroize();
        derived.stored_key.zeroize();
        drop(admin.password);
        let mut current = None;
        let mut role_verifier = None;
        let password = match &req.plan {
            Plan::Observe {
                password_secret_arn: Some(arn),
            } => Some((arn, RolePasswordRequest::Observe)),
            Plan::Role {
                password: Some(p), ..
            } if c.action != Action::Recover => Some((
                &p.password_secret_arn,
                RolePasswordRequest::Apply {
                    expected_version: &p.version_id,
                },
            )),
            _ => None,
        };
        if let Some((arn, request)) = password {
            let other = credentials(arn).await?;
            if other.access_key != id.access_key || other.principal != id.principal {
                return Err(deny());
            }
            match resolver
                .resolve_role_password(arn, &c.name, request, &other.secret_creds)
                .await?
            {
                RolePassword::Current(v) if matches!(req.plan, Plan::Observe { .. }) => {
                    current = Some(v)
                }
                RolePassword::Verified { version, verifier } if matches!(&req.plan,Plan::Role{password:Some(p),..} if p.version_id==version) => {
                    role_verifier = Some(verifier.to_string())
                }
                _ => return Err(deny()),
            }
        }
        let evaluation = authorize().await.map_err(|_| deny())?.into_evaluation();
        if evaluation.userid != id.principal
            || evaluation.arn != challenge.evaluation.arn
            || !evaluation
                .guards
                .same_authority(&challenge.evaluation.guards)
        {
            return Err(deny());
        }
        let call = ServiceCall {
            evaluation,
            effect: Effect::Rdb(Box::new(Admission {
                body: sig.body.to_vec(),
                admin: admin.username,
                proof,
                role_verifier,
            })),
        };
        match pool
            .publish_stack_resource(&call)
            .await
            .map_err(owner_error)?
        {
            ServiceReply::Published(id) => to_json_vec(&serde_json::json!({"incarnation":id})),
            ServiceReply::Missing => to_json_vec(&serde_json::json!({"missing":true})),
            ServiceReply::RdbState {
                catalog,
                incarnation,
                revision,
                applied,
            } => {
                let reviewed = match &req.plan {
                    Plan::Observe {
                        password_secret_arn,
                    } => password_secret_arn.as_ref(),

                    _ => None,
                };
                let applied = applied.filter(|p| Some(&p.password_secret_arn) == reviewed);
                to_json_vec(
                    &serde_json::json!({"catalog":catalog,"incarnation":incarnation,"revision":revision,"applied":applied,"currentVersionId":current}),
                )
            }
            _ => Err(deny()),
        }
    }
}
