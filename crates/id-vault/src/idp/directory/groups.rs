//! Directory groups, expiring memberships, and effective principal tags.

use super::{DirectoryService, SK_META};
use crate::{
    idp::types::{GroupMembership, GroupRecord, validate_principal_tags},
    tables::{decode_payload, set_ttl},
};
use contracts::table::AttributeValue;
use model::{
    Error, Result,
    time::{now_ms, now_secs},
};
use std::collections::BTreeMap;

const PK_GROUP_PREFIX: &str = "GROUP#";
const PK_MEMBER_PREFIX: &str = "MEMBER#";

impl DirectoryService {
    pub fn create_group(
        &self,
        tenant: &str,
        group_name: &str,
        principal_tags: BTreeMap<String, String>,
    ) -> Result<GroupRecord> {
        validate_principal_tags(&principal_tags)?;
        let now = now_ms();
        let rec = GroupRecord {
            tenant: tenant.to_owned(),
            group_name: group_name.to_owned(),
            principal_tags,
            created_at_ms: now,
            group_id: None,
            external_id: None,
            updated_at_ms: now,
        };
        let pk = format!("{PK_GROUP_PREFIX}{tenant}#{group_name}");
        let entity_sk = format!("{tenant}#{group_name}");
        self.store.put_json_if_absent(
            self.store.ids.idp_directory,
            &pk,
            SK_META,
            &rec,
            |item| {
                item.insert("entity_kind".to_owned(), AttributeValue::S("GROUP".into()));
                item.insert("entity_sk".to_owned(), AttributeValue::S(entity_sk));
                item.insert(
                    "gsi_tenant_group_pk".to_owned(),
                    AttributeValue::S(format!("{tenant}#{group_name}")),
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
        self.store.put_json(
            self.store.ids.idp_directory,
            &pk,
            group_name,
            &mem,
            |item| {
                set_ttl(item, expires_at_sec);
                item.insert(
                    "gsi_tenant_group_pk".to_owned(),
                    AttributeValue::S(format!("{tenant}#{group_name}")),
                );
            },
        )?;
        Ok(mem)
    }

    /// Resolve active (non-expired JIT) group memberships and merged group PrincipalTags for a user.
    pub fn effective_groups_and_tags(
        &self,
        tenant: &str,
        user_id: &str,
    ) -> Result<(Vec<String>, BTreeMap<String, String>)> {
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
            let gpk = format!("{PK_GROUP_PREFIX}{tenant}#{}", mem.group_name);
            if let Some(grp) = self.store.get_json::<GroupRecord>(table, &gpk, SK_META)? {
                // Forward membership order makes later groups win on duplicate keys.
                tags.extend(grp.principal_tags);
                validate_principal_tags(&tags)?;
            }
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
        user_tags: BTreeMap<String, String>,
    ) -> Result<(Vec<String>, BTreeMap<String, String>)> {
        let (groups, mut tags) = self.effective_groups_and_tags(tenant, user_id)?;
        tags.extend(user_tags);
        validate_principal_tags(&tags)?;
        Ok((groups, tags))
    }
}

#[cfg(test)]
mod tests;
