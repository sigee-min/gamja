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
        self.store
            .put_json(self.store.ids.idp_directory, &pk, SK_META, &rec, |item| {
                item.insert("entity_kind".to_owned(), AttributeValue::S("GROUP".into()));
                item.insert("entity_sk".to_owned(), AttributeValue::S(entity_sk));
                item.insert(
                    "gsi_tenant_group_pk".to_owned(),
                    AttributeValue::S(format!("{tenant}#{group_name}")),
                );
            })?;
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
        let items = self
            .store
            .query_pk(self.store.ids.idp_directory, &pk, None, true, 256)?;
        let now = now_secs();
        let mut groups = Vec::new();
        let mut tags = BTreeMap::new();
        for item in items {
            let mem: GroupMembership = decode_payload(&item)?;
            if mem.expires_at_sec.is_some_and(|exp| exp <= now) {
                continue;
            }
            let gpk = format!("{PK_GROUP_PREFIX}{tenant}#{}", mem.group_name);
            if let Some(grp) =
                self.store
                    .get_json::<GroupRecord>(self.store.ids.idp_directory, &gpk, SK_META)?
            {
                for (k, v) in grp.principal_tags {
                    tags.insert(k, v);
                }
            }
            groups.push(mem.group_name);
        }
        Ok((groups, tags))
    }
}
