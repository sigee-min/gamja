//! Official AWS STS (`AWSSecurityTokenServiceV20110615`) Query XML engine backed directly by
//! `auth::Authority` (`_gamja.auth.{policies, sessions}`) with AWS-standard `ASIA...` credentials.
//!
//! Supports `AssumeRoleWithWebIdentity`, `AssumeRole`, and `GetCallerIdentity`.

use crate::{
    audit::{AuditInput, AuditLog},
    authz_bridge::{IamBridge, VerifiedCaller},
    idp::{
        jwks::{AwsTagsClaim, TOKEN_PURPOSE_CLIENT},
        oauth::OidcIdp,
    },
    sts_xml::{new_request_id, parse_sts_tags, req_param},
};
use auth::{
    identity::{Identity, IdentityProvider, LocalIdpIdentityKind},
    sts::{VerifiedWebIdentityInput, assume::AssumeRoleRequest},
};
use contracts::iam_actions::sts as sts_act;
use model::{
    Error, Result,
    encoding::xml_escape,
    time::{format_rfc3339_utc, now_secs},
};
use std::{collections::BTreeMap, sync::Arc};

pub use crate::sts_xml::format_sts_error_xml;

#[derive(Clone)]
pub struct StsService {
    pub iam: Arc<IamBridge>,
    pub idp: Arc<OidcIdp>,
    pub audit: Arc<AuditLog>,
}

impl StsService {
    pub fn new(iam: Arc<IamBridge>, idp: Arc<OidcIdp>, audit: Arc<AuditLog>) -> Self {
        Self { iam, idp, audit }
    }

    /// Dispatch a Query XML request (`application/x-www-form-urlencoded` or query params).
    pub async fn handle_query(
        &self,
        params: &BTreeMap<String, String>,
        caller: Option<&VerifiedCaller>,
    ) -> Result<String> {
        let action = params
            .get("Action")
            .map(String::as_str)
            .ok_or_else(|| Error::InvalidArgument("missing STS Action".into()))?;
        match action {
            "AssumeRoleWithWebIdentity" => self.assume_role_with_web_identity(params).await,
            "AssumeRole" => {
                let verified = caller.ok_or(Error::Unauthorized)?;
                self.assume_role(params, verified).await
            }
            "GetCallerIdentity" => {
                let verified = caller.ok_or(Error::Unauthorized)?;
                self.get_caller_identity(verified)
            }
            _ => Err(Error::InvalidArgument(
                format!("unsupported STS Action: {action}").into(),
            )),
        }
    }

    async fn assume_role_with_web_identity(
        &self,
        params: &BTreeMap<String, String>,
    ) -> Result<String> {
        let role_arn = req_param(params, "RoleArn")?;
        let session_name = req_param(params, "RoleSessionName")?;
        let token = req_param(params, "WebIdentityToken")?;
        let duration_seconds = parse_optional_duration(params.get("DurationSeconds"))?;
        let session_policy_json = params
            .get("Policy")
            .map(String::as_str)
            .filter(|s| !s.is_empty());
        let (explicit_tags, explicit_trans) = parse_sts_tags(params);
        let source_identity = params
            .get("SourceIdentity")
            .map(String::as_str)
            .filter(|s| !s.is_empty());

        let token_info = self.verify_web_identity_token(token).await?;
        let iss = token_info.identity.issuer.clone();
        let sub = token_info.identity.subject.clone();
        let aud_str = token_info.identity.aud.first().cloned().unwrap_or_default();

        let role = self
            .iam
            .get_role_by_arn(role_arn)?
            .filter(|r| r.enabled)
            .ok_or(Error::Unauthorized)?;

        let assumed = self
            .iam
            .authority
            .issue_verified_workload(
                VerifiedWebIdentityInput {
                    identity: token_info.identity,
                    token_exp: token_info.token_exp,
                    email_verified: token_info.email_verified,
                    role_arn,
                    session_name,
                    duration_seconds,
                    session_policy_json,
                    tags: &explicit_tags,
                    transitive_tag_keys: &explicit_trans,
                    source_identity,
                },
                token_info.proof,
            )
            .await?;

        self.audit.record(AuditInput {
            tenant: &role.namespace,
            actor: &sub,
            action: sts_act::ASSUME_ROLE_WITH_WEB_IDENTITY,
            target: role_arn,
            outcome: "ok",
        })?;

        let req_id = new_request_id()?;
        Ok(format!(
            "<AssumeRoleWithWebIdentityResponse xmlns=\"https://sts.amazonaws.com/doc/2011-06-15/\">\
             <AssumeRoleWithWebIdentityResult>\
             <Credentials>\
             <AccessKeyId>{}</AccessKeyId>\
             <SecretAccessKey>{}</SecretAccessKey>\
             <SessionToken>{}</SessionToken>\
             <Expiration>{}</Expiration>\
             </Credentials>\
             <SubjectFromWebIdentityToken>{}</SubjectFromWebIdentityToken>\
             <AssumedRoleUser><AssumedRoleId>{}</AssumedRoleId><Arn>{}</Arn></AssumedRoleUser>\
             <Provider>{}</Provider>\
             <Audience>{}</Audience>\
             </AssumeRoleWithWebIdentityResult>\
             <ResponseMetadata><RequestId>{}</RequestId></ResponseMetadata>\
             </AssumeRoleWithWebIdentityResponse>",
            xml_escape(&assumed.credentials.access_key_id),
            xml_escape(assumed.credentials.secret_access_key.expose_secret()),
            xml_escape(&assumed.credentials.session_token),
            xml_escape(&format_rfc3339_utc(assumed.credentials.expiration)),
            xml_escape(&sub),
            xml_escape(&assumed.assumed_role_id),
            xml_escape(&assumed.assumed_role_arn),
            xml_escape(&iss),
            xml_escape(&aud_str),
            xml_escape(&req_id),
        ))
    }

    async fn assume_role(
        &self,
        params: &BTreeMap<String, String>,
        caller: &VerifiedCaller,
    ) -> Result<String> {
        let role_arn = req_param(params, "RoleArn")?;
        let session_name = req_param(params, "RoleSessionName")?;
        let duration_seconds = parse_optional_duration(params.get("DurationSeconds"))?;
        let policy_json = params
            .get("Policy")
            .map(String::as_str)
            .filter(|s| !s.is_empty());
        let external_id = params
            .get("ExternalId")
            .map(String::as_str)
            .filter(|s| !s.is_empty());
        let source_identity = params
            .get("SourceIdentity")
            .map(String::as_str)
            .filter(|s| !s.is_empty());
        let (explicit_tags, explicit_trans) = parse_sts_tags(params);

        let caller_ak = caller.access_key_id.as_deref().ok_or(Error::Unauthorized)?;
        let signing_session = caller
            .signing_session
            .as_deref()
            .ok_or(Error::Unauthorized)?;

        let role = self
            .iam
            .get_role_by_arn(role_arn)?
            .filter(|r| r.enabled)
            .ok_or(Error::Unauthorized)?;

        let assumed = self
            .iam
            .authority
            .assume_role_with_session(
                caller_ak,
                signing_session,
                AssumeRoleRequest {
                    role_arn,
                    role_session_name: session_name,
                    duration_seconds,
                    policy_json,
                    external_id,
                    tags: &explicit_tags,
                    transitive_tag_keys: &explicit_trans,
                    source_identity,
                },
            )
            .await?;

        self.audit.record(AuditInput {
            tenant: &role.namespace,
            actor: caller.principal.arn(),
            action: sts_act::ASSUME_ROLE,
            target: role_arn,
            outcome: "ok",
        })?;

        let req_id = new_request_id()?;
        Ok(format!(
            "<AssumeRoleResponse xmlns=\"https://sts.amazonaws.com/doc/2011-06-15/\">\
             <AssumeRoleResult>\
             <Credentials>\
             <AccessKeyId>{}</AccessKeyId>\
             <SecretAccessKey>{}</SecretAccessKey>\
             <SessionToken>{}</SessionToken>\
             <Expiration>{}</Expiration>\
             </Credentials>\
             <AssumedRoleUser><AssumedRoleId>{}</AssumedRoleId><Arn>{}</Arn></AssumedRoleUser>\
             </AssumeRoleResult>\
             <ResponseMetadata><RequestId>{}</RequestId></ResponseMetadata>\
             </AssumeRoleResponse>",
            xml_escape(&assumed.credentials.access_key_id),
            xml_escape(assumed.credentials.secret_access_key.expose_secret()),
            xml_escape(&assumed.credentials.session_token),
            xml_escape(&format_rfc3339_utc(assumed.credentials.expiration)),
            xml_escape(&assumed.assumed_role_id),
            xml_escape(&assumed.assumed_role_arn),
            xml_escape(&req_id),
        ))
    }

    fn get_caller_identity(&self, caller: &VerifiedCaller) -> Result<String> {
        let req_id = new_request_id()?;
        self.audit.record(AuditInput {
            tenant: caller.principal.namespace(),
            actor: caller.principal.arn(),
            action: sts_act::GET_CALLER_IDENTITY,
            target: caller.principal.arn(),
            outcome: "ok",
        })?;
        // Authorization uses a canonical role principal; the caller identity XML
        // retains the originally issued STS identity spelling.
        let wire_arn = caller
            .signing_session
            .as_ref()
            .filter(|_| caller.principal.kind() == contracts::authz::PrincipalKind::RoleSession)
            .map(|session| session.caller_identity_wire_arn())
            .transpose()?;
        let arn = wire_arn.as_deref().unwrap_or(caller.principal.arn());
        Ok(format!(
            "<GetCallerIdentityResponse xmlns=\"https://sts.amazonaws.com/doc/2011-06-15/\">\
             <GetCallerIdentityResult>\
             <UserId>{}</UserId>\
             <Account>{}</Account>\
             <Arn>{}</Arn>\
             </GetCallerIdentityResult>\
             <ResponseMetadata><RequestId>{}</RequestId></ResponseMetadata>\
             </GetCallerIdentityResponse>",
            xml_escape(caller.principal.userid()),
            xml_escape(&caller.account_id),
            xml_escape(arn),
            xml_escape(&req_id),
        ))
    }

    async fn verify_web_identity_token(&self, token: &str) -> Result<VerifiedTokenIdentity> {
        // 1. Local gamja-id OIDC 1.0 IdP token.
        if let Ok(claims) = self.idp.verify_access_token(token) {
            let is_client = claims.token_purpose.as_deref() == Some(TOKEN_PURPOSE_CLIENT);
            let verified_user_tenant = (!is_client).then_some(claims.tenant);
            return Ok(build_token_identity(TokenIdentityInput {
                iss: claims.iss,
                tenant: verified_user_tenant,
                kind: if is_client {
                    LocalIdpIdentityKind::Client
                } else {
                    LocalIdpIdentityKind::User
                },
                sub: claims.sub,
                email: claims.email,
                aud: vec![claims.aud],
                token_exp: claims.exp.max(now_secs() + 1),
                email_verified: claims.email_verified,
                groups: claims.groups,
                aws_tags: claims.aws_tags,
            }));
        }

        self.verify_external_web_identity(token).await
    }

    // Peer RPCs accept only external issuers, matching the gateways' verifier.
    pub(crate) async fn verify_external_web_identity(
        &self,
        token: &str,
    ) -> Result<VerifiedTokenIdentity> {
        let (identity, token_exp, proof) = self
            .iam
            .authority
            .verify_workload_for_issuance(token)
            .await?;
        let email_verified = identity
            .claims
            .get("email_verified")
            .and_then(|v| v.first())
            .and_then(|s| s.parse::<bool>().ok());
        Ok(VerifiedTokenIdentity {
            proof,
            identity,
            token_exp,
            email_verified,
        })
    }
}

pub(crate) struct VerifiedTokenIdentity {
    proof: Option<auth::sts::WorkloadProof>,
    pub(crate) identity: Identity,
    pub(crate) token_exp: u64,
    pub(crate) email_verified: Option<bool>,
}

struct TokenIdentityInput {
    iss: String,
    tenant: Option<String>,
    kind: LocalIdpIdentityKind,
    sub: String,
    email: Option<String>,
    aud: Vec<String>,
    token_exp: u64,
    email_verified: Option<bool>,
    groups: Vec<String>,
    aws_tags: Option<AwsTagsClaim>,
}

fn build_token_identity(input: TokenIdentityInput) -> VerifiedTokenIdentity {
    let mut tags = BTreeMap::new();
    let mut transitive_tag_keys = Vec::new();
    if let Some(aws) = input.aws_tags {
        for (k, vals) in aws.principal_tags {
            if let Some(first) = vals.into_iter().next() {
                tags.insert(k, first);
            }
        }
        transitive_tag_keys = aws.transitive_tag_keys;
    }
    let mut claims = BTreeMap::new();
    if !input.groups.is_empty() {
        claims.insert("groups".to_owned(), input.groups.clone());
    }
    if let Some(ev) = input.email_verified {
        claims.insert("email_verified".to_owned(), vec![ev.to_string()]);
    }
    let identity = Identity {
        provider: IdentityProvider::Oidc,
        issuer: input.iss,
        tenant: input.tenant,
        local_idp_kind: Some(input.kind),
        subject: input.sub,
        email: input.email,
        display_name: None,
        groups: input.groups,
        roles: Vec::new(),
        claims,
        aud: input.aud,
        tags,
        transitive_tag_keys,
        source_identity: None,
    };
    VerifiedTokenIdentity {
        proof: None,
        identity,
        token_exp: input.token_exp,
        email_verified: input.email_verified,
    }
}

fn parse_optional_duration(raw: Option<&String>) -> Result<Option<u64>> {
    let Some(s) = raw.map(String::as_str).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let secs: u64 = s
        .parse()
        .map_err(|_| Error::InvalidArgument("invalid DurationSeconds".into()))?;
    Ok(Some(secs))
}
