//! Directory CRUD over `_gamja.idp.directory` (Tenants, Users, Groups, JIT memberships, M2M Clients).

mod clients;
mod groups;

use crate::{
    crypto::{KeyHierarchy, open_aead, seal_aead},
    idp::{
        crypto_auth::{hash_password, verify_totp_code},
        domain::{canonicalize_email, is_email_allowed},
        types::{
            EmailDomainPolicy, OAuthClientRecord, PasskeyCredential, TenantRecord, UserRecord,
            UserStatus, validate_principal_tags,
        },
    },
    tables::{VaultStore, decode_payload, encode_json_item, set_ttl},
};
use auth::Authority;
use base64::{Engine, engine::general_purpose::STANDARD};
use contracts::table::{
    AttributeValue, ConditionExpr, Item, MAX_PLATFORM_ITEM_BYTES, PutItemReq, ReturnValues,
    TableId, TransactWriteAction, TransactWriteReq,
};
use model::{
    Error, Result,
    time::{now_ms, now_secs},
};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

const PK_TENANT_PREFIX: &str = "TENANT#";
const PK_CLIENT_PREFIX: &str = "CLIENT#";
const SK_META: &str = "META";
use crate::tables::SYSTEM_TENANT;

#[derive(Clone, Debug, Deserialize)]
pub struct CreateUserReq {
    pub tenant: String,
    pub user_id: String,
    pub email: String,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub principal_tags: BTreeMap<String, String>,
    #[serde(default)]
    pub transitive_tag_keys: Vec<String>,
    #[serde(default)]
    pub email_verified: bool,
}

#[derive(Clone)]
pub struct DirectoryService {
    pub store: VaultStore,
    pub keys: Arc<KeyHierarchy>,
    pub authority: Arc<Authority>,
    pub issuer: String,
    lookup_index_ready: Arc<AtomicBool>,
}

impl DirectoryService {
    pub fn new(
        store: VaultStore,
        keys: Arc<KeyHierarchy>,
        authority: Arc<Authority>,
        issuer: String,
    ) -> Self {
        Self {
            store,
            keys,
            authority,
            issuer: issuer.trim_end_matches('/').to_owned(),
            lookup_index_ready: Arc::new(AtomicBool::new(false)),
        }
    }

    fn ensure_lookup_index_ready(&self) -> Result<()> {
        if !self.lookup_index_ready.load(Ordering::Acquire) {
            auth::scim::ensure_scim_lookup_index_ready(
                self.store.table.as_ref(),
                self.store.ids.idp_directory,
            )?;
            self.lookup_index_ready.store(true, Ordering::Release);
        }
        Ok(())
    }

    pub fn upsert_tenant(
        &self,
        tenant: &str,
        mut policy: EmailDomainPolicy,
    ) -> Result<TenantRecord> {
        policy.canonicalize_and_validate()?;
        let rec = TenantRecord {
            tenant: tenant.to_owned(),
            display_name: None,
            email_policy: policy,
            created_at_ms: now_ms(),
        };
        let pk = format!("{PK_TENANT_PREFIX}{tenant}");
        self.ensure_lookup_index_ready()?;
        self.store
            .put_json(self.store.ids.idp_directory, &pk, SK_META, &rec, |_| {})?;
        Ok(rec)
    }

    pub fn get_or_default_tenant(&self, tenant: &str) -> Result<TenantRecord> {
        let pk = format!("{PK_TENANT_PREFIX}{tenant}");
        if let Some(rec) =
            self.store
                .get_json::<TenantRecord>(self.store.ids.idp_directory, &pk, SK_META)?
        {
            return Ok(rec);
        }
        Ok(TenantRecord {
            tenant: tenant.to_owned(),
            display_name: None,
            email_policy: EmailDomainPolicy::default(),
            created_at_ms: 0,
        })
    }

    pub fn create_user(&self, req: &CreateUserReq) -> Result<UserRecord> {
        let password_hash = req.password.as_deref().map(hash_password).transpose()?;
        self.create_user_with_hash(req, password_hash)
    }

    pub fn create_user_with_hash(
        &self,
        req: &CreateUserReq,
        password_hash: Option<String>,
    ) -> Result<UserRecord> {
        let (email, _) = canonicalize_email(&req.email)?;
        validate_principal_tags(&req.principal_tags)?;
        let tenant = self.get_or_default_tenant(&req.tenant)?;
        if !is_email_allowed(&email, &tenant.email_policy.allowed_email_domains)? {
            return Err(Error::Unauthorized);
        }
        let now = now_ms();
        let user = UserRecord {
            membership_id: Some(groups::new_membership_id()?),
            tenant: req.tenant.clone(),
            user_id: req.user_id.clone(),
            email,
            email_verified: req.email_verified,
            email_verified_at_ms: req.email_verified.then_some(now),
            pending_email: None,
            email_challenge: None,
            password_hash,
            totp_sealed_b64: None,
            passkeys: Vec::new(),
            principal_tags: req.principal_tags.clone(),
            transitive_tag_keys: req.transitive_tag_keys.clone(),
            status: UserStatus::Active,
            created_at_ms: now,
            updated_at_ms: now,
            external_id: None,
            user_name: None,
            display_name: None,
            scim_groups: Vec::new(),
            scim_roles: Vec::new(),
            revocation_gen: 0,
            extra: BTreeMap::new(),
        };
        self.put_user_if_absent(&user)?;
        Ok(user)
    }

    fn put_user_transact(
        &self,
        user: &UserRecord,
        prev: Option<(&UserRecord, &str)>,
        verification: Vec<TransactWriteAction>,
    ) -> Result<()> {
        let condition = auth::scim::user_row_condition(prev.map(|(_, raw)| raw));
        validate_principal_tags(&user.principal_tags)?;
        self.ensure_lookup_index_ready()?;
        let tid = self.store.ids.idp_directory;
        let pk = contracts::directory::primary_key("USER", &user.tenant, &user.user_id);
        let entity_sk = contracts::directory::index_key(&user.tenant, &user.user_id);
        let gsi_email = (!user.email.is_empty())
            .then(|| contracts::directory::index_key(&user.tenant, &user.email));
        let item = encode_json_item(&pk, SK_META, user, |item| {
            item.insert("entity_kind".to_owned(), AttributeValue::S("USER".into()));
            item.insert("entity_sk".to_owned(), AttributeValue::S(entity_sk));
            if let Some(email_pk) = gsi_email {
                item.insert("gsi_email_pk".to_owned(), AttributeValue::S(email_pk));
            }
        })?;
        let user_put = validated_user_put(tid, item, condition)?;

        let old_pks = prev
            .map(|(p, _)| {
                auth::scim::scim_lookup_pks_for(
                    &p.tenant,
                    &p.user_id,
                    p.external_id.as_deref(),
                    p.user_name.as_deref(),
                    &p.email,
                )
            })
            .unwrap_or_default();
        let new_pks = auth::scim::scim_lookup_pks_for(
            &user.tenant,
            &user.user_id,
            user.external_id.as_deref(),
            user.user_name.as_deref(),
            &user.email,
        );
        let mut actions = Vec::with_capacity(2 + new_pks.len() + old_pks.len());
        actions.push(user_put.into());
        auth::scim::append_scim_lookup_actions(
            tid,
            &user.user_id,
            &new_pks,
            &old_pks,
            &mut actions,
        )?;
        for action in verification {
            action.validate_with_limit(MAX_PLATFORM_ITEM_BYTES)?;
            actions.push(action.into());
        }
        self.store.table.transact_write(&TransactWriteReq {
            client_request_token: None,
            items: actions,
        })?;
        Ok(())
    }

    fn put_user_if_absent(&self, user: &UserRecord) -> Result<()> {
        if user
            .user_id
            .starts_with(auth::identity::LOCAL_IDP_CLIENT_SUBJECT_PREFIX)
        {
            return Err(Error::InvalidArgument(
                "reserved local IdP client subject namespace".into(),
            ));
        }
        self.put_user_transact(user, None, vec![])
    }

    pub(super) fn user_snapshot(
        &self,
        tenant: &str,
        user_id: &str,
    ) -> Result<(UserRecord, String)> {
        let pk = contracts::directory::primary_key("USER", tenant, user_id);
        self.store
            .get_json_with_raw::<UserRecord>(self.store.ids.idp_directory, &pk, SK_META)?
            .filter(|(u, _)| u.tenant == tenant && u.user_id == user_id)
            .ok_or(Error::NotFound)
    }

    pub fn get_user(&self, tenant: &str, user_id: &str) -> Result<Option<UserRecord>> {
        let pk = contracts::directory::primary_key("USER", tenant, user_id);
        self.store
            .get_json(self.store.ids.idp_directory, &pk, SK_META)
    }

    pub fn find_user_by_email(&self, tenant: &str, email: &str) -> Result<Option<UserRecord>> {
        let (canon, _) = canonicalize_email(email)?;
        let items = self.store.query_gsi(
            self.store.ids.idp_directory,
            "gsi_email",
            "gsi_email_pk",
            &contracts::directory::index_key(tenant, &canon),
            1,
        )?;
        items.first().map(decode_payload).transpose()
    }

    fn totp_context(
        &self,
        tenant: &str,
        user_id: &str,
    ) -> Result<(zeroize::Zeroizing<[u8; 32]>, String)> {
        // The persisted AAD uses NUL separators. Never allow ambiguous identities.
        if tenant.contains('\0') || user_id.contains('\0') {
            return Err(Error::Unauthorized);
        }
        Ok((
            self.keys.tenant_dek(SYSTEM_TENANT)?,
            format!("user-totp\0{tenant}\0{user_id}"),
        ))
    }

    pub fn set_user_totp_secret(&self, tenant: &str, user_id: &str, secret: &[u8]) -> Result<()> {
        if secret.is_empty() {
            return Err(Error::InvalidArgument("empty TOTP secret".into()));
        }
        let (dek, aad) = self.totp_context(tenant, user_id)?;
        let sealed = STANDARD.encode(seal_aead(&dek, aad.as_bytes(), secret, 1)?);
        self.update_user_cas(tenant, user_id, |user| {
            user.totp_sealed_b64 = Some(sealed.clone());
            Ok(())
        })?;
        Ok(())
    }

    pub(crate) fn verify_user_totp(
        &self,
        tenant: &str,
        user_id: &str,
        sealed: &str,
        code: &str,
    ) -> Result<()> {
        let (dek, aad) = self.totp_context(tenant, user_id)?;
        let envelope = STANDARD
            .decode(sealed)
            .map_err(|_| Error::corruption("corrupt TOTP base64"))?;
        let secret = open_aead(&dek, aad.as_bytes(), &envelope)?;
        if !verify_totp_code(&secret, code) {
            return Err(Error::Unauthorized);
        }

        // Consume atomically across replicas. Keep the normalized code private and
        // cover the entire three-step acceptance window, including early use.
        let mut marker = blake3::Hasher::new_derive_key("gamja-id-totp-replay-v1");
        marker.update(&(secret.len() as u64).to_be_bytes());
        marker.update(&secret);
        marker.update(aad.as_bytes());
        marker.update(code.trim().as_bytes());
        let pk = format!("TOTP#{}", model::hex::encode(marker.finalize().as_bytes()));
        self.claim_totp(&pk, now_secs())
    }

    fn claim_totp(&self, pk: &str, now: u64) -> Result<()> {
        const REPLAY_TTL_SECS: u64 = 90;
        let expires = now.saturating_add(REPLAY_TTL_SECS);
        // TTL cleanup can lag. A later occurrence of the same digits must still work.
        let available = ConditionExpr {
            expression: "attribute_not_exists(pk) OR #ttl <= :now".into(),
            expr_attr_names: BTreeMap::from([("#ttl".into(), crate::tables::TTL_ATTR.into())]),
            expr_attr_values: BTreeMap::from([(":now".into(), AttributeValue::N(now.to_string()))]),
        };
        self.store
            .put_json_if(
                self.store.ids.idp_tokens,
                pk,
                SK_META,
                &expires,
                available,
                |item| {
                    set_ttl(item, Some(expires));
                },
            )
            .map_err(|e| match e {
                Error::Conflict(_) => Error::Unauthorized,
                other => other,
            })
    }

    pub fn add_user_passkey(
        &self,
        tenant: &str,
        user_id: &str,
        cred: PasskeyCredential,
    ) -> Result<()> {
        self.update_user_cas(tenant, user_id, |user| {
            user.passkeys
                .retain(|p| p.credential_id_b64 != cred.credential_id_b64);
            user.passkeys.push(cred.clone());
            Ok(())
        })?;
        Ok(())
    }

    /// Atomically read-modify-write a user against the exact previous payload shared with SCIM.
    pub fn update_user_cas<F>(&self, tenant: &str, user_id: &str, mut f: F) -> Result<UserRecord>
    where
        F: FnMut(&mut UserRecord) -> Result<()>,
    {
        self.mutate_user(tenant, user_id, |user, prev, _| {
            f(user)?;
            if user.membership_id != prev.membership_id
                || user.email_verified != prev.email_verified
                || user.email_verified_at_ms != prev.email_verified_at_ms
                || user.pending_email != prev.pending_email
                || user.email_challenge != prev.email_challenge
            {
                return Err(Error::Unauthorized);
            }
            if user.email != prev.email {
                let next = std::mem::replace(&mut user.email, prev.email.clone());
                user.directory_email().replace(&next)?;
            }
            Ok(vec![])
        })
    }

    pub(super) fn update_email<F>(
        &self,
        tenant: &str,
        user_id: &str,
        mut f: F,
    ) -> Result<UserRecord>
    where
        F: FnMut(
            contracts::directory::DirectoryEmail<'_>,
            &str,
        ) -> Result<Vec<TransactWriteAction>>,
    {
        self.mutate_user(tenant, user_id, |user, _, raw| {
            f(user.directory_email(), raw)
        })
    }

    fn mutate_user<F>(&self, tenant: &str, user_id: &str, mut f: F) -> Result<UserRecord>
    where
        F: FnMut(&mut UserRecord, &UserRecord, &str) -> Result<Vec<TransactWriteAction>>,
    {
        for _ in 0..8 {
            let (mut user, raw_prev) = self.user_snapshot(tenant, user_id)?;
            let prev_snapshot = user.clone();
            let verification = f(&mut user, &prev_snapshot, &raw_prev)?;
            if user.tenant != prev_snapshot.tenant || user.user_id != prev_snapshot.user_id {
                return Err(Error::InvalidArgument("user identity is immutable".into()));
            }
            user.revocation_gen = auth::scim::next_user_revocation_gen(
                prev_snapshot.revocation_gen,
                prev_snapshot.status == UserStatus::Active,
                user.status == UserStatus::Active,
            )?;
            user.updated_at_ms = now_ms().max(
                prev_snapshot
                    .updated_at_ms
                    .checked_add(1)
                    .ok_or_else(|| Error::Corruption("user row version exhausted".into()))?,
            );
            match self.put_user_transact(&user, Some((&prev_snapshot, &raw_prev)), verification) {
                Ok(()) => return Ok(user),
                Err(Error::Conflict(_)) => continue,
                Err(e) => return Err(e),
            }
        }
        Err(Error::Conflict("concurrent user update conflict".into()))
    }

    /// Conditionally advance a passkey's signature counter using the shared user row CAS.
    pub fn advance_passkey_sign_count(
        &self,
        tenant: &str,
        user_id: &str,
        cred_id: &str,
        expected_prev: u32,
        new_sign_count: u32,
    ) -> Result<()> {
        self.update_user_cas(tenant, user_id, |user| {
            let pk_cred = user
                .passkeys
                .iter_mut()
                .find(|p| p.credential_id_b64 == cred_id)
                .ok_or(Error::Unauthorized)?;
            if pk_cred.sign_count != expected_prev || new_sign_count <= pk_cred.sign_count {
                return Err(Error::Unauthorized);
            }
            pk_cred.sign_count = new_sign_count;
            Ok(())
        })
        .map(|_| ())
        .map_err(|e| match e {
            Error::Conflict(_) => Error::Unauthorized,
            other => other,
        })
    }

    pub fn set_user_status(
        &self,
        tenant: &str,
        user_id: &str,
        status: UserStatus,
    ) -> Result<UserRecord> {
        let updated = self.update_user_cas(tenant, user_id, |user| {
            user.status = status;
            Ok(())
        })?;
        if status == UserStatus::Suspended || updated.revocation_gen > 0 {
            self.authority.revoke_stale_sts_sessions_for_user(
                &self.issuer,
                tenant,
                user_id,
                updated.revocation_gen,
            )?;
        }
        Ok(updated)
    }
}

pub(super) fn meta_key(pk: String) -> contracts::table::TableKey {
    use contracts::table::{KeyScalar, TableKey};
    TableKey {
        pk: KeyScalar::String(pk),
        sk: Some(KeyScalar::String(SK_META.into())),
    }
}

pub(super) fn check_row(table_id: TableId, pk: String, raw: &str) -> TransactWriteAction {
    TransactWriteAction::ConditionCheck {
        table_id,
        key: meta_key(pk),
        condition: auth::scim::user_row_condition(Some(raw)),
    }
}

fn validated_user_put(
    table_id: TableId,
    item: Item,
    condition: ConditionExpr,
) -> Result<TransactWriteAction> {
    let req = PutItemReq {
        table_id,
        item,
        condition: Some(condition),
        return_values: ReturnValues::None,
    };
    req.validate_with_limit(MAX_PLATFORM_ITEM_BYTES)?;
    Ok(TransactWriteAction::Put {
        table_id: req.table_id,
        item: req.item,
        condition: req.condition,
    })
}

#[cfg(test)]
mod membership_tests;
#[cfg(test)]
mod tests;

#[cfg(test)]
mod replay_tests {
    use super::*;
    use crate::{crypto::StaticAutoUnseal, tests::open_test_vault};

    #[tokio::test]
    async fn directory_generation_tracks_only_committed_user_changes() -> Result<()> {
        use contracts::table::{GetItemReq, KeyScalar, TableKey};
        let h = open_test_vault(Arc::new(StaticAutoUnseal::from_bytes([18; 32]))).await?;
        h.svc.bootstrap_auto_unseal()?;
        let dir = &h.svc.dir;
        dir.ensure_lookup_index_ready()?;
        let revision = || {
            dir.store
                .table
                .get_item(&GetItemReq {
                    table_id: dir.store.ids.idp_directory,
                    key: TableKey {
                        pk: KeyScalar::String("SCIM_LOOKUP#META".into()),
                        sk: Some(KeyScalar::String("DIRECTORY_REVISION".into())),
                    },
                    consistent_read: true,
                    projection_expr: None,
                    expr_attr_names: Default::default(),
                })?
                .item
                .ok_or(Error::NotFound)
        };
        let before = revision()?;
        let input = serde_json::from_value(
            serde_json::json!({"tenant":"root","user_id":"service","email":"service@example.org"}),
        )
        .map_err(Error::backend)?;
        let user = dir.create_user(&input)?;
        let created = revision()?;
        assert_ne!(created, before);
        assert!(dir.put_user_if_absent(&user).is_err());
        assert_eq!(revision()?, created);
        dir.set_user_status("root", "service", UserStatus::Suspended)?;
        assert_ne!(revision()?, created);
        Ok(())
    }

    #[tokio::test]
    async fn claim_replaces_present_marker_at_exact_expiry() -> Result<()> {
        let h = open_test_vault(Arc::new(StaticAutoUnseal::from_bytes([17; 32]))).await?;
        h.svc.bootstrap_auto_unseal()?;
        let dir = &h.svc.dir;
        let pk = "TOTP#expiry";
        // Advance claim time only, keeping the row ahead of physical TTL cleanup.
        let start = now_secs() + 3600;
        let marker = || {
            dir.store
                .get_json::<u64>(dir.store.ids.idp_tokens, pk, SK_META)
        };
        dir.claim_totp(pk, start)?;
        assert!(matches!(
            dir.claim_totp(pk, start + 89),
            Err(Error::Unauthorized)
        ));
        assert_eq!(marker()?, Some(start + 90));
        dir.claim_totp(pk, start + 90)?;
        assert_eq!(marker()?, Some(start + 180));
        Ok(())
    }
}
