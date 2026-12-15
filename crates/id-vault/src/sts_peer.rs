//! id-vault composition of the internal cluster-mTLS peer RPCs (`transport::id_vault_rpc`).
//!
//! Minting and revocation delegate to the same `auth::Authority` STS code path as the public
//! AWS STS engine, so service sessions keep one `_gamja.auth.sessions` record layout.

use crate::{IdVaultService, audit::AuditInput};
use contracts::iam_actions::sts as sts_act;
use gateway_kit::runtime::{spawn_blocking_mutation, spawn_blocking_read};
use model::Result;
use pki::PeerPrincipal;
use std::sync::Arc;
use transport::id_vault_rpc::{
    AssumeRoleAsServiceRequest, IdVaultRpcHandler, ImportAutoRagSecretRequest,
    ImportedAutoRagSecret, PATH_STS_REVOKE_CREDENTIAL, ResolveServiceSecretRequest,
    ResolvedServiceSecret, RevokeStsCredentialRequest, ServiceStsCredentials, service_principal,
};

impl IdVaultRpcHandler for IdVaultService {
    async fn assume_role_with_web_identity(
        &self,
        caller: &PeerPrincipal,
        request: transport::id_vault_rpc::AssumeRoleWithWebIdentityRequest,
    ) -> Result<ServiceStsCredentials> {
        let session_name = match caller.role {
            pki::PeerRole::GatewayRegistry => "gw-registry",
            pki::PeerRole::GatewayWebdav => "gw-webdav",
            _ => return Err(model::Error::Unauthorized),
        };
        if request.role_session_name != session_name {
            return Err(model::Error::Unauthorized);
        }
        let verified = self
            .sts
            .verify_external_web_identity(request.token.expose_secret())
            .await?;
        let role = self
            .iam
            .get_role_by_arn(&request.role_arn)?
            .filter(|r| r.enabled)
            .ok_or(model::Error::Unauthorized)?;
        self.audit.record(AuditInput {
            tenant: &role.namespace,
            actor: &peer_actor(caller),
            action: sts_act::ASSUME_ROLE_WITH_WEB_IDENTITY,
            target: &request.role_arn,
            outcome: ISSUE_INTENT,
        })?;
        let assumed = self
            .iam
            .authority
            .issue_verified_web_identity(auth::sts::VerifiedWebIdentityInput {
                identity: verified.identity,
                token_exp: verified.token_exp,
                email_verified: verified.email_verified,
                role_arn: &request.role_arn,
                session_name,
                duration_seconds: request.duration_seconds,
                session_policy_json: None,
                tags: &[],
                transitive_tag_keys: &[],
                source_identity: None,
            })
            .await?;
        Ok(assumed.into())
    }

    async fn assume_role_as_service(
        &self,
        caller: &PeerPrincipal,
        service_principal: &'static str,
        request: AssumeRoleAsServiceRequest,
    ) -> Result<ServiceStsCredentials> {
        // The audit record is the durable intent and commits BEFORE the session exists: a failed
        // audit append mints nothing and charges no quota, and the mint is the last fallible step,
        // so no failure can leave a live, quota-charged session the caller never received.
        let tenant = self
            .iam
            .get_role_by_arn(&request.role_arn)?
            .map_or_else(|| "root".to_owned(), |role| role.namespace);
        self.audit.record(AuditInput {
            tenant: &tenant,
            actor: &peer_actor(caller),
            action: sts_act::ASSUME_ROLE,
            target: &request.role_arn,
            outcome: ISSUE_INTENT,
        })?;
        let assumed = self
            .iam
            .authority
            .assume_role_as_service(service_principal, (&request).into())
            .await?;
        Ok(assumed.into())
    }

    async fn revoke_sts_credential(
        &self,
        caller: &PeerPrincipal,
        request: RevokeStsCredentialRequest,
    ) -> Result<()> {
        let principal = service_principal(caller.role).ok_or(model::Error::Unauthorized)?;
        self.iam
            .authority
            .revoke_service_sts_credential(principal, &request.access_key_id)
            .await?;
        self.audit.record(AuditInput {
            tenant: "root",
            actor: &peer_actor(caller),
            action: PATH_STS_REVOKE_CREDENTIAL,
            target: &request.access_key_id,
            outcome: "ok",
        })?;
        Ok(())
    }

    async fn resolve_service_secret(
        &self,
        caller: &PeerPrincipal,
        request: ResolveServiceSecretRequest,
    ) -> Result<ResolvedServiceSecret> {
        let principal = service_principal(caller.role).ok_or(model::Error::Unauthorized)?;
        let secrets = Arc::clone(&self.secrets);
        spawn_blocking_read("resolve Auto-RAG secret", move || {
            secrets.resolve_service_secret(request, principal)
        })
        .await
    }

    async fn import_auto_rag_secret(
        &self,
        caller: &PeerPrincipal,
        request: ImportAutoRagSecretRequest,
    ) -> Result<ImportedAutoRagSecret> {
        let secrets = Arc::clone(&self.secrets);
        let actor = peer_actor(caller);
        spawn_blocking_mutation("import Auto-RAG secret", move || {
            secrets.import_auto_rag_secret(request, &actor)
        })
        .await
    }
}

/// Audit outcome of a service-session mint: recorded before the credential becomes live.
const ISSUE_INTENT: &str = "intent";

fn peer_actor(caller: &PeerPrincipal) -> String {
    format!("arn:gamja:peer:::{}/{}", caller.role, caller.node_id)
}
