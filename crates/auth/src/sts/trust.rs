//! Role Trust evaluation, Principal construction, and STS session tag merging/validation.

use super::{
    Issued, SigningSession, ValidatedAssumeRoleInput, assume::parse_role_account_and_name,
};
use crate::authz::{Authorizer, RoleRecord};
use contracts::authz::{
    AuthMethod, AuthenticatedPrincipalSpec, MAX_PRINCIPAL_TAGS, NoTrace, PolicyKind, Principal,
    PrincipalKind, RequestContext, evaluate_trust_policy, format_assumed_role_user_arn,
};
use model::{Error, Result};
use std::collections::BTreeMap;

pub struct TrustEvalParams<'a> {
    pub action: &'a str,
    pub role_arn: &'a str,
    pub now_secs: u64,
    pub request_tags: &'a BTreeMap<String, String>,
    pub external_id: Option<&'a str>,
    pub email_verified: Option<bool>,
    pub require_tag_session: bool,
}

pub(crate) fn evaluate_role_trust(
    authorizer: &Authorizer,
    role: &RoleRecord,
    trust_principal: &Principal,
    params: &TrustEvalParams<'_>,
) -> Result<()> {
    let trust_doc = authorizer
        .cache()
        .compile_cached(&role.trust_policy_json, PolicyKind::RoleTrust)?;
    let doc_id = format!("role-trust:{}:{}", role.namespace, role.name);
    let eval = |action: &str| {
        let ctx = RequestContext::new(trust_principal, action, params.role_arn, params.now_secs)
            .with_request_tags(params.request_tags)
            .with_external_id(params.external_id)
            .with_target_role_name(Some(&role.name))
            .with_email_verified(params.email_verified);
        evaluate_trust_policy(&trust_doc, &doc_id, &ctx, &mut NoTrace).is_allow()
    };
    if !eval(params.action)
        || (params.require_tag_session && !eval(contracts::iam_actions::sts::TAG_SESSION))
    {
        return Err(Error::Unauthorized);
    }
    Ok(())
}

pub(super) fn build_sts_authz_principal(
    access: &str,
    issued: &Issued,
    role: &RoleRecord,
    scim_active: bool,
) -> Result<Principal> {
    let arn = format_assumed_role_user_arn(&issued.role_arn, &issued.session_name)?;
    let userid = format!("{access}:{}", issued.session_name);
    Principal::authenticated(AuthenticatedPrincipalSpec {
        kind: PrincipalKind::RoleSession,
        arn,
        namespace: role.namespace.clone(),
        userid,
        role_name: Some(role.name.clone()),
        role_session_name: Some(issued.session_name.clone()),
        source_identity: issued.identity.source_identity.clone(),
        issuer: (!issued.identity.issuer.is_empty()).then(|| issued.identity.issuer.clone()),
        sub: (!issued.identity.subject.is_empty()).then(|| issued.identity.subject.clone()),
        aud: issued.identity.aud.clone(),
        tags: issued.identity.tags.clone(),
        transitive_tag_keys: issued.identity.transitive_tag_keys.clone(),
        claims: issued.identity.claims.clone(),
        auth_method: AuthMethod::SigV4,
        expires_at: Some(issued.expires),
        revocation_epoch: issued.revocation_epoch,
        scim_active,
        access_key_id: Some(access.to_owned()),
        service_account_id: None,
        peer_node_id: None,
    })
}

pub(super) fn build_sigv4_trust_caller(
    access: &str,
    caller: &SigningSession,
    source_identity: Option<&str>,
    request_tags: &BTreeMap<String, String>,
) -> Result<Principal> {
    if let Some(p) = caller.authz_principal() {
        // Nothing is derived from a credential that authorization would deny outright.
        if !p.scim_active() {
            return Err(Error::Unauthorized);
        }
        let mut tags = p.tags().clone();
        for (k, v) in request_tags {
            if tags.len() < MAX_PRINCIPAL_TAGS || tags.contains_key(k) {
                tags.insert(k.clone(), v.clone());
            }
        }
        return Principal::authenticated(AuthenticatedPrincipalSpec {
            kind: p.kind(),
            arn: p.arn().to_owned(),
            namespace: p.namespace().to_owned(),
            userid: p.userid().to_owned(),
            role_name: p.role_name().map(str::to_owned),
            role_session_name: p.role_session_name().map(str::to_owned),
            source_identity: source_identity
                .map(str::to_owned)
                .or_else(|| p.source_identity().map(str::to_owned)),
            issuer: p.issuer().map(str::to_owned),
            sub: p.sub().map(str::to_owned),
            aud: p.aud().to_vec(),
            tags,
            transitive_tag_keys: p.transitive_tag_keys().to_vec(),
            claims: p.claims().clone(),
            auth_method: AuthMethod::SigV4,
            expires_at: caller.credential.expires_at,
            revocation_epoch: p.revocation_epoch(),
            scim_active: p.scim_active(),
            access_key_id: Some(access.to_owned()),
            service_account_id: None,
            peer_node_id: None,
        });
    }
    let ns = contracts::authz::normalize_account_to_namespace(caller.account_id()).to_owned();
    let arn = if caller.role_arn().is_empty() {
        format!("arn:gamja:iam::{ns}:static/{access}")
    } else {
        caller.caller_arn()?
    };
    Principal::authenticated(AuthenticatedPrincipalSpec {
        kind: if caller.role_arn().is_empty() {
            PrincipalKind::StaticKey
        } else {
            PrincipalKind::RoleSession
        },
        arn,
        namespace: ns,
        userid: caller.user_id().to_owned(),
        role_name: parse_role_account_and_name(caller.role_arn()).1,
        role_session_name: caller.payload.session_name.clone(),
        source_identity: source_identity.map(str::to_owned),
        issuer: None,
        sub: None,
        aud: Vec::new(),
        tags: request_tags.clone(),
        transitive_tag_keys: Vec::new(),
        claims: BTreeMap::new(),
        auth_method: AuthMethod::SigV4,
        expires_at: caller.credential.expires_at,
        revocation_epoch: None,
        scim_active: true,
        access_key_id: Some(access.to_owned()),
        service_account_id: None,
        peer_node_id: None,
    })
}

pub(super) fn build_service_trust_caller(
    service_principal: &str,
    source_identity: Option<&str>,
    request_tags: &BTreeMap<String, String>,
) -> Result<Principal> {
    if service_principal.is_empty()
        || service_principal.len() > 256
        || service_principal
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '/' || c == ':')
    {
        return Err(Error::InvalidArgument(
            "invalid STS service principal".into(),
        ));
    }
    Principal::authenticated(AuthenticatedPrincipalSpec {
        kind: PrincipalKind::Service,
        arn: format!("arn:gamja:service:::{service_principal}"),
        namespace: "root".to_owned(),
        userid: service_principal.to_owned(),
        role_name: None,
        role_session_name: None,
        source_identity: source_identity.map(str::to_owned),
        issuer: None,
        sub: None,
        aud: Vec::new(),
        tags: request_tags.clone(),
        transitive_tag_keys: Vec::new(),
        claims: BTreeMap::new(),
        auth_method: AuthMethod::Service,
        expires_at: None,
        revocation_epoch: None,
        scim_active: true,
        access_key_id: None,
        service_account_id: None,
        peer_node_id: None,
    })
}

pub(super) struct MergedTags {
    pub merged: BTreeMap<String, String>,
    pub transitive: Vec<String>,
    pub request: BTreeMap<String, String>,
}

pub(super) fn validate_and_merge_tags(
    base_tags: &BTreeMap<String, String>,
    base_transitive: &[String],
    explicit_tags: &[(String, String)],
    explicit_transitive: &[String],
) -> Result<MergedTags> {
    let mut request_tags = BTreeMap::new();
    for (k, v) in explicit_tags {
        if k.is_empty() || k.len() > 128 || k.chars().any(char::is_control) {
            return Err(Error::InvalidArgument("invalid STS session tag key".into()));
        }
        if v.len() > 256 || v.chars().any(char::is_control) {
            return Err(Error::InvalidArgument(
                "invalid STS session tag value".into(),
            ));
        }
        if request_tags.insert(k.clone(), v.clone()).is_some() {
            return Err(Error::InvalidArgument(
                "duplicate STS session tag key".into(),
            ));
        }
    }
    let mut merged_tags = base_tags.clone();
    for (k, v) in &request_tags {
        merged_tags.insert(k.clone(), v.clone());
    }
    if merged_tags.len() > MAX_PRINCIPAL_TAGS {
        return Err(Error::InvalidArgument(
            "STS session tags exceed maximum count".into(),
        ));
    }
    let mut merged_transitive = Vec::new();
    for k in base_transitive.iter().chain(explicit_transitive.iter()) {
        if k.is_empty() || k.len() > 128 || k.chars().any(char::is_control) {
            return Err(Error::InvalidArgument(
                "invalid STS transitive tag key".into(),
            ));
        }
        if !merged_tags.contains_key(k) {
            return Err(Error::InvalidArgument(
                "STS transitive tag key missing from session tags".into(),
            ));
        }
        if !merged_transitive.contains(k) {
            merged_transitive.push(k.clone());
        }
    }
    if merged_transitive.len() > MAX_PRINCIPAL_TAGS {
        return Err(Error::InvalidArgument(
            "STS transitive tag keys exceed maximum count".into(),
        ));
    }
    Ok(MergedTags {
        merged: merged_tags,
        transitive: merged_transitive,
        request: request_tags,
    })
}

/// Merge web-identity tags and source identity, construct the authenticated role-session
/// [`Principal`], and enforce the target role's `sts:AssumeRoleWithWebIdentity` trust policy.
pub(super) fn finalize_web_identity_principal(
    authorizer: &Authorizer,
    role: &RoleRecord,
    validated: &ValidatedAssumeRoleInput<'_>,
    identity: &mut crate::identity::Identity,
    now_secs: u64,
    expires: u64,
    email_verified: Option<bool>,
) -> Result<Principal> {
    let merged = validate_and_merge_tags(
        &identity.tags,
        &identity.transitive_tag_keys,
        validated.tags,
        validated.transitive_tag_keys,
    )?;
    let final_source_identity = match (identity.source_identity.clone(), validated.source_identity)
    {
        (Some(existing), Some(explicit)) if existing != explicit => {
            return Err(Error::Unauthorized);
        }
        (Some(existing), _) => Some(existing),
        (None, Some(explicit)) => Some(explicit.to_owned()),
        (None, None) => None,
    };
    identity.tags = merged.merged;
    identity.transitive_tag_keys = merged.transitive;
    identity.source_identity = final_source_identity;
    identity.validate()?;

    let trust_arn = format_assumed_role_user_arn(validated.role_arn, validated.role_session_name)?;
    let principal = Principal::authenticated(AuthenticatedPrincipalSpec {
        kind: PrincipalKind::RoleSession,
        arn: trust_arn,
        namespace: role.namespace.clone(),
        userid: identity.subject.clone(),
        role_name: Some(role.name.clone()),
        role_session_name: Some(validated.role_session_name.to_owned()),
        source_identity: identity.source_identity.clone(),
        issuer: (!identity.issuer.is_empty()).then(|| identity.issuer.clone()),
        sub: (!identity.subject.is_empty()).then(|| identity.subject.clone()),
        aud: identity.aud.clone(),
        tags: identity.tags.clone(),
        transitive_tag_keys: identity.transitive_tag_keys.clone(),
        claims: crate::authz::principal_claims(identity),
        auth_method: match identity.provider {
            crate::identity::IdentityProvider::Saml => AuthMethod::SamlCookie,
            _ => AuthMethod::OidcBearer,
        },
        expires_at: Some(expires),
        revocation_epoch: None,
        scim_active: true,
        access_key_id: None,
        service_account_id: None,
        peer_node_id: None,
    })?;
    let require_tag_session =
        !validated.tags.is_empty() || !validated.transitive_tag_keys.is_empty();
    evaluate_role_trust(
        authorizer,
        role,
        &principal,
        &TrustEvalParams {
            action: contracts::iam_actions::sts::ASSUME_ROLE_WITH_WEB_IDENTITY,
            role_arn: validated.role_arn,
            now_secs,
            request_tags: &merged.request,
            external_id: None,
            email_verified,
            require_tag_session,
        },
    )?;
    Ok(principal)
}
