#![forbid(unsafe_code)]
//! Persistent CRUD and secret derivation for AWS-standard `AKIA...` static IAM access keys.

use super::{
    CreateStaticKeyRequest, StaticKeyCreated, StaticKeyRecord, StaticKeySummary,
    UpdateStaticKeyRequest, compile_policy_json, generate_access_key, generate_secret_salt,
    normalize_namespace, static_storage_key, validate_description, validate_name,
};
use crate::{
    Authority,
    identity::{Identity, IdentityProvider},
    records,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use model::{Error, Result};
use std::borrow::Cow;
use zeroize::{Zeroize, Zeroizing};

struct PersistStaticKeyInput {
    name: String,
    description: String,
    namespace: String,
    owner_identity: Identity,
    role_arn: Option<String>,
    policy_json: Option<String>,
    expires_at: Option<u64>,
    created_at: u64,
}

struct ValidatedStaticKeyCreation {
    name: String,
    description: String,
    namespace: String,
    role_arn: Option<String>,
    resolved_role_arn: Option<String>,
    policy_json: Option<String>,
    expires_at: Option<u64>,
    created_at: u64,
}

impl ValidatedStaticKeyCreation {
    fn into_persist_input(self, owner_identity: Identity) -> PersistStaticKeyInput {
        PersistStaticKeyInput {
            name: self.name,
            description: self.description,
            namespace: self.namespace,
            owner_identity,
            role_arn: self.role_arn,
            policy_json: self.policy_json,
            expires_at: self.expires_at,
            created_at: self.created_at,
        }
    }
}

fn validate_expires_at(expires_at: Option<u64>, now: u64) -> Result<()> {
    if let Some(exp) = expires_at
        && exp <= now
    {
        return Err(Error::InvalidArgument(
            "static access key expires_at must be in the future".into(),
        ));
    }
    Ok(())
}

impl Authority {
    pub(crate) fn derive_static_key_secret(
        &self,
        access_key: &str,
        secret_salt: &[u8; 16],
    ) -> Zeroizing<String> {
        let mut msg = Vec::with_capacity(access_key.len() + 1 + secret_salt.len());
        msg.extend_from_slice(access_key.as_bytes());
        msg.push(0);
        msg.extend_from_slice(secret_salt);
        let mac = Zeroizing::new(self.signature("static-key-secret", &msg));
        msg.zeroize();
        Zeroizing::new(STANDARD.encode(*mac))
    }

    fn static_key_owner_identity(
        access: &crate::user::Access,
        identity: Option<Identity>,
    ) -> Identity {
        identity.unwrap_or_else(|| Identity {
            provider: IdentityProvider::Local,
            issuer: "local".to_owned(),
            subject: access.principal.clone(),
            ..Identity::default()
        })
    }

    fn validate_static_key_creation(
        &self,
        req: CreateStaticKeyRequest,
        authorize_target: impl FnOnce(&str) -> Result<()>,
    ) -> Result<ValidatedStaticKeyCreation> {
        let name = validate_name(&req.name)?;
        let description = validate_description(&req.description)?;
        let namespace = normalize_namespace(req.namespace.as_deref())?;
        let created_at = crate::now()?;
        validate_expires_at(req.expires_at, created_at)?;
        if let Some(policy) = &req.policy_json {
            compile_policy_json(policy)?;
        }

        let target_arn = match req.role_arn.as_deref() {
            Some(role_arn) => Cow::Borrowed(role_arn),
            None => Cow::Owned(format!("arn:gamja:iam::{namespace}:static/{name}")),
        };
        authorize_target(&target_arn)?;

        let resolved_role_arn = if let Some(role_arn) = &req.role_arn {
            if contracts::authz::canonical_role_key(role_arn).is_err() {
                return Err(Error::InvalidArgument("invalid static key role_arn".into()));
            }
            let role = self
                .authz_store
                .resolve_role_by_arn(role_arn)?
                .filter(|r| r.enabled)
                .ok_or(Error::Unauthorized)?;
            Some(role.arn())
        } else {
            let parsed = contracts::authz::parse_arn(&format!(
                "arn:gamja:iam::{namespace}:static/AKIA0000000000000000"
            ))
            .map_err(|_| {
                Error::InvalidArgument("non-root static access keys require role_arn".into())
            })?;
            if parsed.namespace != namespace {
                return Err(Error::InvalidArgument(
                    "non-root static access keys require role_arn".into(),
                ));
            }
            None
        };

        Ok(ValidatedStaticKeyCreation {
            name,
            description,
            namespace,
            role_arn: req.role_arn,
            resolved_role_arn,
            policy_json: req.policy_json,
            expires_at: req.expires_at,
            created_at,
        })
    }

    /// Create an AWS-standard `AKIA...` static IAM access key (`POST /auth/v1/static-keys`).
    ///
    /// Returns the plaintext `secret_access_key` exactly once in [`StaticKeyCreated`].
    pub async fn create_static_key(
        &self,
        cookie: &str,
        csrf: &str,
        req: CreateStaticKeyRequest,
    ) -> Result<StaticKeyCreated> {
        let _permit = self.enter()?;
        let (access, identity_opt) = self.session_access_with_context(cookie, Some(csrf)).await?;
        self.check_write_allowed(&access.principal, Some(&access.upload_owner))?;

        let validated = self.validate_static_key_creation(req, |target_arn| {
            if !access.allows("iam:CreateAccessKey", target_arn) {
                return Err(Error::Unauthorized);
            }
            Ok(())
        })?;
        if let Some(role_arn) = &validated.resolved_role_arn
            && !access.is_admin
            && !access.allows(contracts::iam_actions::iam::PASS_ROLE, role_arn)
        {
            return Err(Error::Unauthorized);
        }

        let owner_identity = Self::static_key_owner_identity(&access, identity_opt);
        self.persist_static_key(validated.into_persist_input(owner_identity))
            .await
    }

    /// Create an AWS-standard `AKIA...` static IAM access key as root/system authority
    /// (used by `gamja-id` admin provisioning and bootstrap fixtures).
    pub async fn create_static_key_as_root(
        &self,
        req: CreateStaticKeyRequest,
    ) -> Result<StaticKeyCreated> {
        let _permit = self.enter()?;
        let validated = self.validate_static_key_creation(req, |_| Ok(()))?;
        let owner_identity = Identity {
            provider: IdentityProvider::Local,
            issuer: "local".to_owned(),
            subject: format!("root:{}", validated.name),
            ..Identity::default()
        };
        self.persist_static_key(validated.into_persist_input(owner_identity))
            .await
    }

    async fn persist_static_key(&self, input: PersistStaticKeyInput) -> Result<StaticKeyCreated> {
        let access_key = generate_access_key()?;
        let secret_salt = generate_secret_salt()?;
        let owner_identity = input.owner_identity;
        let owner = self.stored_directory_owner(&owner_identity).await?;
        let record = StaticKeyRecord {
            access_key: access_key.clone(),
            name: input.name,
            description: input.description,
            namespace: input.namespace,
            owner_subject: owner_identity.subject.clone(),
            owner_identity,
            role_arn: input.role_arn,
            policy_json: input.policy_json,
            secret_salt,
            created_at: input.created_at,
            expires_at: input.expires_at,
            disabled: false,
            revoked: false,
        };
        let key = static_storage_key(&record.access_key)?;
        self.create_counted(
            records::Kind::StaticKey,
            key.clone(),
            &record,
            self.config.limits.max_static_keys,
        )
        .await?;
        if let Err(refused) = self
            .owner_unchanged(&record.owner_identity, owner.as_ref())
            .await
        {
            self.commit_static_key_revocation(&key, &access_key, |_| Ok(()))
                .await?;
            return Err(refused);
        }

        let secret = self.derive_static_key_secret(&record.access_key, &record.secret_salt);
        Ok(StaticKeyCreated {
            access_key: record.access_key.clone(),
            secret_access_key: contracts::SecretString::new(secret.as_str()),
            name: record.name.clone(),
            description: record.description.clone(),
            namespace: record.namespace.clone(),
            owner_subject: record.owner_subject.clone(),
            owner_provider: record.owner_identity.provider,
            owner_issuer: record.owner_identity.issuer.clone(),
            role_arn: record.role_arn.clone(),
            policy_json: record.policy_json.clone(),
            created_at: record.created_at,
            expires_at: record.expires_at,
            disabled: record.disabled,
            revoked: record.revoked,
        })
    }

    /// List static IAM access keys visible to the caller (owner-only or all for admins).
    pub async fn list_static_keys(&self, cookie: &str) -> Result<Vec<StaticKeySummary>> {
        let _permit = self.enter()?;
        let (access, identity_opt) = self.session_access_with_context(cookie, None).await?;
        self.check_read_allowed(&access.principal, Some(&access.upload_owner))?;
        let caller = Self::static_key_owner_identity(&access, identity_opt);

        let max_items = self.config.limits.max_static_keys as usize;
        let mut out = Vec::new();
        let mut cursor = None;
        let mut scanned = 0usize;
        let mut unread = records::Unresolved::default();
        while scanned < max_items {
            let page_limit = (max_items - scanned).min(128);
            let before = unread.count;
            let (found, next) = self
                .read_values::<StaticKeyRecord>(
                    records::Kind::StaticKey,
                    cursor,
                    page_limit,
                    &mut unread,
                )
                .await?;
            scanned += found.len() + (unread.count - before);
            out.extend(
                found
                    .into_iter()
                    .filter(|record| access.is_admin || record.is_owned_by(&caller))
                    .map(|record| record.to_summary()),
            );
            cursor = next;
            if cursor.is_none() {
                break;
            }
        }
        // Coverage is reported to the operator log only.
        if unread.count > 0 || cursor.is_some() {
            unread.report(records::Kind::StaticKey, cursor.is_some());
        }
        out.sort_by(|a, b| {
            a.created_at
                .cmp(&b.created_at)
                .then_with(|| a.access_key.cmp(&b.access_key))
        });
        Ok(out)
    }

    /// Inspect one static IAM access key (owner or admin only; never returns secrets).
    pub async fn get_static_key(&self, cookie: &str, access_key: &str) -> Result<StaticKeySummary> {
        let _permit = self.enter()?;
        let (access, identity_opt) = self.session_access_with_context(cookie, None).await?;
        self.check_read_allowed(&access.principal, Some(&access.upload_owner))?;
        let caller = Self::static_key_owner_identity(&access, identity_opt);

        let key = static_storage_key(access_key)?;
        let (record, _) = self
            .json::<StaticKeyRecord>(key)
            .await?
            .ok_or(Error::NotFound)?;
        if !access.is_admin && !record.is_owned_by(&caller) {
            return Err(Error::Unauthorized);
        }
        Ok(record.to_summary())
    }

    /// Mutate metadata, inline policy, expiry, or disabled state on a static IAM access key.
    pub async fn update_static_key(
        &self,
        cookie: &str,
        csrf: &str,
        access_key: &str,
        req: UpdateStaticKeyRequest,
    ) -> Result<StaticKeySummary> {
        let _permit = self.enter()?;
        let ctx = self
            .resolve_checked_session_context(cookie, Some(csrf))
            .await?;
        self.require_administrative_session(&ctx.session.principal)?;
        let (access, identity_opt) = (ctx.access, ctx.identity);
        self.check_write_allowed(&access.principal, Some(&access.upload_owner))?;
        let caller = Self::static_key_owner_identity(&access, identity_opt);

        let new_name = req.name.as_deref().map(validate_name).transpose()?;
        let new_description = req
            .description
            .as_deref()
            .map(validate_description)
            .transpose()?;
        if let Some(Some(policy)) = &req.policy_json {
            compile_policy_json(policy)?;
        }
        let now = crate::now()?;
        validate_expires_at(req.expires_at.flatten(), now)?;

        let key = static_storage_key(access_key)?;
        self.commit_static_key_update(&key, access_key, req.disabled, |record| {
            if !access.is_admin && !record.is_owned_by(&caller) {
                return Err(Error::Unauthorized);
            }
            if record.revoked {
                return Err(Error::Conflict(
                    "cannot modify revoked static access key".into(),
                ));
            }
            if let Some(ref name) = new_name {
                record.name = name.clone();
            }
            if let Some(ref desc) = new_description {
                record.description = desc.clone();
            }
            if let Some(ref policy_opt) = req.policy_json {
                record.policy_json = policy_opt.clone();
            }
            if let Some(exp_opt) = req.expires_at {
                record.expires_at = exp_opt;
            }
            Ok(())
        })
        .await
    }

    /// Permanently revoke a static IAM access key (`DELETE /auth/v1/static-keys/{access_key}`).
    pub async fn revoke_static_key(
        &self,
        cookie: &str,
        csrf: &str,
        access_key: &str,
    ) -> Result<()> {
        let _permit = self.enter()?;
        let ctx = self
            .resolve_checked_session_context(cookie, Some(csrf))
            .await?;
        self.require_administrative_session(&ctx.session.principal)?;
        let (access, identity_opt) = (ctx.access, ctx.identity);
        self.check_write_allowed(&access.principal, Some(&access.upload_owner))?;
        let caller = Self::static_key_owner_identity(&access, identity_opt);

        let key = static_storage_key(access_key)?;
        // Ownership of an undecodable row cannot be checked, so only an administrator with the
        // explicit right may remove it; an owner's request fails as before.
        if access.is_admin
            && access.allows("iam:DeleteAccessKey", access_key)
            && self
                .remove_undecodable::<StaticKeyRecord>(records::Kind::StaticKey, &key)
                .await?
        {
            return Ok(());
        }
        self.commit_static_key_revocation(&key, access_key, |record| {
            if !access.is_admin && !record.is_owned_by(&caller) {
                return Err(Error::Unauthorized);
            }
            Ok(())
        })
        .await
    }
}
