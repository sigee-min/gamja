//! Directory groups, expiring memberships, and effective principal tags.

use super::{DirectoryService, SK_META, UserRecord, UserStatus, check_row};
use crate::{
    idp::types::{GroupMembership, GroupRecord, validate_principal_tags},
    tables::{decode_payload, encode_json_item, set_ttl},
};
use contracts::table::{AttributeValue, TransactWriteAction, TransactWriteReq};
use model::{
    Error, Result,
    time::{now_ms, now_secs},
};
use std::collections::BTreeMap;

const PK_MEMBER_PREFIX: &str = "MEMBER#";

pub(super) fn new_membership_id() -> Result<[u8; 16]> {
    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(|_| Error::backend_message("CSPRNG failure"))?;
    Ok(id)
}

fn matches_incarnation(value: Option<&AttributeValue>, expected: Option<[u8; 16]>) -> bool {
    matches!((value,expected),(Some(AttributeValue::B(id)),Some(expected)) if id.as_slice()==expected)
}

impl DirectoryService {
    // Bind an entity to a stable random incarnation on first use. SCIM
    // preserves extra payload fields. Keep its other fields and indexes intact.
    fn bind_entity<T: serde::de::DeserializeOwned + serde::Serialize>(
        &self,
        pk: String,
        validate: impl FnOnce(&mut T) -> Result<&mut Option<[u8; 16]>>,
    ) -> Result<([u8; 16], TransactWriteAction)> {
        let table_id = self.store.ids.idp_directory;
        let mut item = self
            .store
            .get_item(table_id, &pk, SK_META)?
            .ok_or(Error::NotFound)?;
        let mut payload = decode_payload(&item)?;
        let slot = validate(&mut payload)?;
        let Some(AttributeValue::S(raw)) = item.get("payload") else {
            return Err(Error::corruption("missing directory payload"));
        };
        if let Some(id) = *slot {
            return Ok((id, check_row(table_id, pk, raw)));
        }
        let condition = Some(auth::scim::user_row_condition(Some(raw)));
        let id = new_membership_id()?;
        *slot = Some(id);
        let raw = serde_json::to_string(&payload).map_err(Error::backend)?;
        // A SCIM group edit based on the old revision must not erase the binding.
        if item.contains_key("rev") {
            item.insert(
                "rev".into(),
                AttributeValue::B(model::ChunkId::from_bytes(raw.as_bytes()).0.to_vec()),
            );
        }
        item.insert("payload".into(), AttributeValue::S(raw));
        Ok((
            id,
            TransactWriteAction::Put {
                table_id,
                item,
                condition,
            },
        ))
    }

    pub fn create_group(
        &self,
        tenant: &str,
        group_name: &str,
        principal_tags: BTreeMap<String, String>,
    ) -> Result<GroupRecord> {
        validate_principal_tags(&principal_tags)?;
        let now = now_ms();
        let rec = GroupRecord {
            membership_id: Some(new_membership_id()?),
            tenant: tenant.to_owned(),
            group_name: group_name.to_owned(),
            principal_tags,
            created_at_ms: now,
            group_id: None,
            scim_members: Vec::new(),
            extra: BTreeMap::new(),
            external_id: None,
            updated_at_ms: now,
        };
        let pk = contracts::directory::primary_key("GROUP", tenant, group_name);
        let entity_sk = contracts::directory::index_key(tenant, group_name);
        self.ensure_lookup_index_ready()?;
        self.store.put_json_if_absent(
            self.store.ids.idp_directory,
            &pk,
            SK_META,
            &rec,
            |item| {
                if let Some(AttributeValue::S(raw)) = item.get("payload") {
                    let rev = model::ChunkId::from_bytes(raw.as_bytes());
                    item.insert("rev".into(), AttributeValue::B(rev.0.to_vec()));
                }
                item.insert("entity_kind".to_owned(), AttributeValue::S("GROUP".into()));
                item.insert("entity_sk".to_owned(), AttributeValue::S(entity_sk));
                item.insert(
                    "gsi_tenant_group_pk".to_owned(),
                    AttributeValue::S(contracts::directory::index_key(tenant, group_name)),
                );
            },
        )?;
        Ok(rec)
    }

    pub fn add_group_membership(
        &self,
        tenant: &str,
        user_id: &str,
        group_name: &str,
        ttl_secs: Option<u64>,
    ) -> Result<GroupMembership> {
        let expires_at_sec = ttl_secs
            .map(|ttl| {
                now_secs()
                    .checked_add(ttl)
                    .filter(|_| ttl > 0)
                    .ok_or_else(|| {
                        Error::InvalidArgument(
                            "ttl_secs must be positive and fit the expiration timestamp".into(),
                        )
                    })
            })
            .transpose()?;
        let mem = GroupMembership {
            tenant: tenant.to_owned(),
            user_id: user_id.to_owned(),
            group_name: group_name.to_owned(),
            expires_at_sec,
            granted_at_ms: now_ms(),
        };
        let pk = format!("{PK_MEMBER_PREFIX}{tenant}#{user_id}");
        let (uid, user) = self.bind_entity(
            contracts::directory::primary_key("USER", tenant, user_id),
            |u: &mut UserRecord| {
                if u.tenant != tenant || u.user_id != user_id || u.status != UserStatus::Active {
                    return Err(Error::Unauthorized);
                }
                Ok(&mut u.membership_id)
            },
        )?;
        let (gid, group) = self.bind_entity(
            contracts::directory::primary_key("GROUP", tenant, group_name),
            |g: &mut GroupRecord| {
                if g.tenant != tenant || g.group_name != group_name {
                    return Err(Error::Unauthorized);
                }
                Ok(&mut g.membership_id)
            },
        )?;
        let item = encode_json_item(&pk, group_name, &mem, |item| {
            set_ttl(item, expires_at_sec);
            item.insert("user_incarnation".into(), AttributeValue::B(uid.to_vec()));
            item.insert("group_incarnation".into(), AttributeValue::B(gid.to_vec()));
            item.insert(
                "gsi_tenant_group_pk".into(),
                AttributeValue::S(contracts::directory::index_key(tenant, group_name)),
            );
        })?;
        self.store.table.transact_write(&TransactWriteReq {
            client_request_token: None,
            items: vec![
                user.into(),
                group.into(),
                TransactWriteAction::Put {
                    table_id: self.store.ids.idp_directory,
                    item,
                    condition: None,
                }
                .into(),
            ],
        })?;
        Ok(mem)
    }

    /// Resolve active (non-expired JIT) group memberships and merged group PrincipalTags for a user.
    pub fn effective_groups_and_tags(
        &self,
        tenant: &str,
        user_id: &str,
    ) -> Result<(Vec<String>, BTreeMap<String, String>)> {
        let user = self.get_user(tenant, user_id)?.ok_or(Error::NotFound)?;
        self.resolve_groups(tenant, user_id, &user)
    }

    fn resolve_groups(
        &self,
        tenant: &str,
        user_id: &str,
        user: &UserRecord,
    ) -> Result<(Vec<String>, BTreeMap<String, String>)> {
        if user.tenant != tenant || user.user_id != user_id {
            return Err(Error::Unauthorized);
        }
        let pk = format!("{PK_MEMBER_PREFIX}{tenant}#{user_id}");
        let table = self.store.ids.idp_directory;
        let now = now_secs();
        let mut groups = Vec::new();
        let mut tags = BTreeMap::new();
        self.store.visit_pk_after(table, &pk, None, None, |item| {
            let mem: GroupMembership = decode_payload(item)?;
            if mem.expires_at_sec.is_some_and(|exp| exp <= now) {
                return Ok(());
            }
            if groups.len() == contracts::authz::MAX_CLAIM_VALUES_PER_KEY {
                return Err(Error::InvalidArgument(
                    "too many active group claims".into(),
                ));
            }
            // Match the per-value byte and character bounds of auth::Identity::validate.
            if mem.group_name.is_empty()
                || mem.group_name.len() > 1024
                || mem.group_name.chars().any(char::is_control)
            {
                return Err(Error::InvalidArgument("invalid group claim value".into()));
            }
            let gpk = contracts::directory::primary_key("GROUP", tenant, &mem.group_name);
            if user.status != UserStatus::Active
                || mem.tenant != tenant
                || mem.user_id != user_id
                || !matches!(item.get("sk"), Some(AttributeValue::S(sk)) if sk == &mem.group_name)
                || !matches_incarnation(item.get("user_incarnation"), user.membership_id)
            {
                return Err(Error::Unauthorized);
            }
            let grp = self
                .store
                .get_json::<GroupRecord>(table, &gpk, SK_META)?
                .ok_or(Error::Unauthorized)?;
            if grp.tenant != tenant
                || grp.group_name != mem.group_name
                || !matches_incarnation(item.get("group_incarnation"), grp.membership_id)
            {
                return Err(Error::Unauthorized);
            }
            tags.extend(grp.principal_tags);
            validate_principal_tags(&tags)?;
            groups.push(mem.group_name);
            Ok(())
        })?;
        Ok((groups, tags))
    }

    /// User tags override group tags. Enforce the limit on distinct keys after merging.
    pub(in crate::idp) fn user_groups_and_tags(
        &self,
        tenant: &str,
        user_id: &str,
        user: &mut UserRecord,
    ) -> Result<(Vec<String>, BTreeMap<String, String>)> {
        let (groups, mut tags) = self.resolve_groups(tenant, user_id, user)?;
        tags.append(&mut user.principal_tags);
        validate_principal_tags(&tags)?;
        Ok((groups, tags))
    }
}

#[cfg(test)]
mod tests;
