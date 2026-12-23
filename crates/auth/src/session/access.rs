use super::{ConsoleSession, Principal, Session};
use crate::{
    Authority, VerificationFreshness,
    authz::RoleRecord,
    identity::{Identity, IdentityProvider, Registration, RegistrationDomain},
};
use model::{Error, Result};
use std::sync::Arc;

pub(crate) struct CheckedSessionContext {
    pub(crate) session_key: String,
    pub(crate) session: Session,
    pub(crate) access: crate::user::Access,
    pub(crate) identity: Option<Identity>,
}

impl Authority {
    pub(crate) async fn resolve_role_for_external_identity(
        &self,
        identity: &Identity,
        action: &str,
    ) -> Result<Option<RoleRecord>> {
        identity.validate()?;
        let mut identity = identity.clone();
        self.bind_directory_owner(&mut identity).await?;
        let authorizer = Arc::clone(&self.authorizer);
        let action = action.to_owned();
        self.run_state_blocking("role lookup worker failed", move || {
            authorizer
                .store()
                .select_external_role(&authorizer, &identity, &action)
        })
        .await
    }

    /// Whether the registration and the owner a credential was bound to still stand once the
    /// credential is stored.
    pub(crate) async fn owner_unchanged(
        &self,
        identity: &Identity,
        before: Option<&crate::scim::ScimEnrichment>,
    ) -> Result<()> {
        match (self.stored_directory_owner(identity).await?, before) {
            (None, None) => Ok(()),
            (Some(now), Some(before)) if now.revocation_gen == before.revocation_gen => Ok(()),
            _ => Err(Error::Unauthorized),
        }
    }

    pub(crate) async fn principal_access(
        &self,
        principal: &Principal,
    ) -> Result<crate::user::Access> {
        self.principal_access_with_identity(principal)
            .await
            .map(|(access, _)| access)
    }

    pub(crate) async fn principal_access_with_identity(
        &self,
        principal: &Principal,
    ) -> Result<(crate::user::Access, Option<Identity>)> {
        match principal {
            Principal::LocalAdmin => self.local_admin_access_context().await,
            Principal::External { identity, role_arn } => {
                self.external_access_context(identity, role_arn).await
            }
        }
    }

    async fn local_admin_access_context(&self) -> Result<(crate::user::Access, Option<Identity>)> {
        if self.admin_record().await?.is_none_or(|a| a.disabled) {
            return Err(Error::Unauthorized);
        }
        let revision = Some(self.authz_store.epoch()?.to_string());
        let access = crate::user::Access {
            is_admin: true,
            principal: "admin".into(),
            upload_owner: "local:admin".into(),
            role: Some("arn:gamja:iam::root:role/Administrator".into()),
            authz_principal: None,
            authorizer: Arc::clone(&self.authorizer),
            registry_only: false,
            revision,
        };
        Ok((access, None))
    }

    async fn external_access_context(
        &self,
        identity: &Identity,
        role_arn: &str,
    ) -> Result<(crate::user::Access, Option<Identity>)> {
        identity.validate()?;
        let cached = VerificationFreshness::CachedDataPlane;
        if !self.provider_served_here(identity) || !self.interactive_registered(identity, cached)? {
            return Err(Error::Unauthorized);
        }
        let scim = self.scim_enrichment(identity).await?;
        if scim.as_ref().is_some_and(|s| !s.active) {
            return Err(Error::Unauthorized);
        }
        let mut effective = enrich_identity_with_scim(identity, scim.as_ref());
        effective
            .registration
            .get_or_insert(Registration::new(RegistrationDomain::Interactive));
        self.role_access_context(role_arn, effective).await
    }

    /// Whether the registration an identity was verified under still stands.
    pub(crate) fn external_issuer_matches(&self, identity: &Identity) -> bool {
        self.issuer_registered(
            identity,
            Some(RegistrationDomain::Interactive),
            VerificationFreshness::CachedDataPlane,
        )
        .unwrap_or(false)
    }

    /// This node's own provider settings. They narrow what is registered and never widen it.
    fn provider_served_here(&self, identity: &Identity) -> bool {
        self.with_external_auth(|ext| match identity.provider {
            IdentityProvider::Oidc => ext
                .oidc
                .as_ref()
                .is_some_and(|o| o.issuer == identity.issuer),
            IdentityProvider::Saml => ext
                .saml
                .as_ref()
                .is_some_and(|s| s.core.entity_id == identity.issuer),
            IdentityProvider::Scim | IdentityProvider::Local => false,
        })
    }

    /// Issuance reads the registration as it stands now, never a cached view. A local identity
    /// needs none, a mark is judged in its domain, and one stored without a mark as a session is.
    pub(crate) fn require_live_registration(&self, identity: &Identity) -> Result<()> {
        let live = VerificationFreshness::LiveControlPlane;
        if self.issuer_registered(identity, None, live)?
            || self.interactive_registered(identity, live)?
        {
            Ok(())
        } else {
            Err(Error::Unauthorized)
        }
    }

    /// A console session that enters an administrative authority: an external identity, as stored,
    /// is served by this node and registered as the registration stands now.
    pub(crate) fn require_administrative_session(&self, principal: &Principal) -> Result<()> {
        let live = VerificationFreshness::LiveControlPlane;
        if let Principal::External { identity, .. } = principal
            && !(self.provider_served_here(identity)
                && self.interactive_registered(identity, live)?)
        {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }

    /// Sessions and stored passwords need an interactive registration. One stored without a mark
    /// has a proven origin only while no workload registration shares its issuer.
    fn interactive_registered(
        &self,
        identity: &Identity,
        freshness: VerificationFreshness,
    ) -> Result<bool> {
        let unmarked = match (identity.provider, identity.registration) {
            (IdentityProvider::Oidc, None) => (!self
                .workload_registered(&identity.issuer, freshness)?)
            .then_some(RegistrationDomain::Interactive),
            (IdentityProvider::Oidc, Some(mark))
                if mark.domain == RegistrationDomain::Interactive =>
            {
                Some(mark.domain)
            }
            (IdentityProvider::Saml, _) => Some(RegistrationDomain::Interactive),
            _ => return Ok(false),
        };
        Ok(unmarked.is_some() && self.issuer_registered(identity, unmarked, freshness)?)
    }

    async fn role_access_context(
        &self,
        role_arn: &str,
        effective: Identity,
    ) -> Result<(crate::user::Access, Option<Identity>)> {
        let role = self
            .authz_store
            .resolve_role_by_arn(role_arn)?
            .filter(|r| r.enabled)
            .ok_or(Error::Unauthorized)?;
        let authz_principal = crate::authz::build_session_principal(
            &effective,
            &role.arn(),
            &role.namespace,
            &role.name,
        )?;
        let revision = Some(self.authz_store.epoch()?.to_string());
        let access = crate::user::Access {
            is_admin: role.allow_console_admin,
            principal: effective.subject.clone(),
            upload_owner: effective.principal("web-upload"),
            role: Some(role.arn()),
            authz_principal: Some(authz_principal),
            authorizer: Arc::clone(&self.authorizer),
            registry_only: false,
            revision,
        };
        Ok((access, Some(effective)))
    }

    pub(crate) fn verify_session_csrf(
        &self,
        expected_csrf: &str,
        csrf: Option<&str>,
    ) -> Result<()> {
        if let Some(csrf) = csrf
            && !self.verify_signature(
                "csrf",
                expected_csrf.as_bytes(),
                &self.signature("csrf", csrf.as_bytes()),
            )
        {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }

    pub(crate) async fn checked_session(
        &self,
        cookie: &str,
        csrf: Option<&str>,
    ) -> Result<(String, Session, Vec<u8>)> {
        let (session_key, session, raw) = self.session(cookie).await?;
        self.verify_session_csrf(&session.csrf, csrf)?;
        Ok((session_key, session, raw))
    }

    pub(crate) async fn resolve_checked_session_context(
        &self,
        cookie: &str,
        csrf: Option<&str>,
    ) -> Result<CheckedSessionContext> {
        let (session_key, session, _) = self.checked_session(cookie, csrf).await?;
        let (access, identity) = self
            .principal_access_with_identity(&session.principal)
            .await?;
        Ok(CheckedSessionContext {
            session_key,
            session,
            access,
            identity,
        })
    }

    pub(crate) async fn session_access_with_context(
        &self,
        cookie: &str,
        csrf: Option<&str>,
    ) -> Result<(crate::user::Access, Option<Identity>)> {
        let ctx = self.resolve_checked_session_context(cookie, csrf).await?;
        Ok((ctx.access, ctx.identity))
    }

    pub(crate) async fn session_identity(&self, cookie: &str) -> Result<Option<Identity>> {
        let (_, session, _) = self.session(cookie).await?;
        Ok(match session.principal {
            Principal::LocalAdmin => None,
            Principal::External { identity, .. } => Some(*identity),
        })
    }

    pub(crate) async fn session_access(
        &self,
        cookie: &str,
        csrf: Option<&str>,
    ) -> Result<crate::user::Access> {
        self.resolve_checked_session_context(cookie, csrf)
            .await
            .map(|ctx| ctx.access)
    }

    /// Derive current ownership only from the same checked session as the
    /// administrator decision. A session is never historical ownership proof.
    pub async fn checked_branch_owner(
        &self,
        cookie: &str,
    ) -> Result<(contracts::branch::BranchOwner, bool)> {
        use contracts::branch::BranchOwner;
        let _permit = self.enter()?;
        let ctx = self.resolve_checked_session_context(cookie, None).await?;
        let owner = match ctx.session.principal {
            Principal::LocalAdmin => BranchOwner::local_admin(),
            Principal::External { .. } => BranchOwner::try_from(
                ctx.access
                    .authz_principal
                    .as_ref()
                    .ok_or(Error::Unauthorized)?,
            )?,
        };
        Ok((owner, ctx.access.is_admin))
    }

    pub async fn user_session(&self, cookie: &str) -> Result<ConsoleSession> {
        let _permit = self.enter()?;
        let ctx = self.resolve_checked_session_context(cookie, None).await?;
        Ok(console_session_from_context(ctx))
    }

    /// Verify a cookie-authenticated session + CSRF token and confirm writes are currently allowed.
    pub async fn verify_session_write(&self, cookie: &str, csrf: &str) -> Result<()> {
        let _permit = self.enter()?;
        let access = self.session_access(cookie, Some(csrf)).await?;
        self.check_write_allowed(&access.principal, Some(&access.upload_owner))
    }

    pub async fn console_session(&self, cookie: &str) -> Result<ConsoleSession> {
        let _permit = self.enter()?;
        let ctx = self.resolve_checked_session_context(cookie, None).await?;
        require_privileged_access(&ctx.access, "cluster:Snapshot", "*")?;
        Ok(console_session_from_context(ctx))
    }

    pub async fn authorize_session(
        &self,
        cookie: &str,
        action: &str,
        resource: &str,
    ) -> Result<bool> {
        let _permit = self.enter()?;
        if action.len() > 128 || resource.len() > 8192 {
            return Err(Error::InvalidArgument("policy input exceeds bounds".into()));
        }
        Ok(self
            .session_access(cookie, None)
            .await?
            .allows(action, resource))
    }

    pub(crate) async fn authorize_privileged_action(
        &self,
        cookie: &str,
        csrf: Option<&str>,
        action: &str,
        resource: &str,
    ) -> Result<(String, crate::user::Access)> {
        let ctx = self.resolve_checked_session_context(cookie, csrf).await?;
        self.require_administrative_session(&ctx.session.principal)?;
        require_privileged_access(&ctx.access, action, resource)?;
        Ok((ctx.session_key, ctx.access))
    }
}

fn require_privileged_access(
    access: &crate::user::Access,
    action: &str,
    resource: &str,
) -> Result<()> {
    if !access.is_admin || !access.allows(action, resource) {
        return Err(Error::Unauthorized);
    }
    Ok(())
}

fn console_session_from_context(ctx: CheckedSessionContext) -> ConsoleSession {
    let provider = ctx
        .identity
        .as_ref()
        .map_or_else(|| "local".to_owned(), |id| id.provider.as_str().to_owned());
    ConsoleSession {
        permissions_revision: ctx.access.revision.clone(),
        cookie: String::new(),
        csrf_token: ctx.session.csrf,
        expires_at: ctx.session.expires,
        is_admin: ctx.access.is_admin,
        principal: ctx.access.principal,
        provider,
        role: ctx.access.role,
        viewer_range: None,
    }
}

fn enrich_identity_with_scim(
    identity: &Identity,
    scim: Option<&crate::scim::ScimEnrichment>,
) -> Identity {
    let mut effective = identity.clone();
    if let Some(s) = scim {
        if effective.display_name.is_none() {
            effective.display_name = s.display_name.clone();
        }
        if effective.email.is_none() {
            effective.email = s.email.clone();
        }
    }
    effective
}
