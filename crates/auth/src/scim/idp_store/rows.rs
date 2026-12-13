//! Wire-compatible `_gamja.idp.directory` row projections and key/condition helpers.

use super::{
    GSI_KIND, KIND_USER, PK_SCIM_LOOKUP_EMAIL, PK_SCIM_LOOKUP_EXT, PK_SCIM_LOOKUP_UNAME,
    SCIM_TENANT, SK_META,
};
use crate::scim::types::{ScimEnrichment, ScimUserRecord};
#[cfg(any(feature = "scim-admin", test))]
use crate::scim::types::{ScimGroupMember, ScimGroupRecord};
use contracts::table::{
    AttributeValue, ConditionExpr, GetItemReq, Item, KeyCondition, KeyScalar, PutItemReq, QueryReq,
    ReturnValues, TableId, TableKey, TablePort, TransactWriteAction, TransactWriteReq,
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// Canonical base-table completeness marker for `_gamja.idp.directory` `SCIM_LOOKUP#*` index rows.
pub(super) const SCIM_LOOKUP_META_PK: &str = "SCIM_LOOKUP#META";
pub(super) const SCIM_LOOKUP_META_SK: &str = "INDEX_V1";
const MAX_BACKFILL_CAS_RETRIES: usize = 4;

fn default_tenant() -> String {
    SCIM_TENANT.to_owned()
}

fn default_status() -> String {
    "active".to_owned()
}

/// Wire-compatible projection of `id_vault::idp::types::UserRecord` that preserves IdP-only
/// fields (password hash, TOTP, passkeys, principal tags) across SCIM mutations.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct IdpUserRow {
    #[serde(default = "default_tenant")]
    pub(super) tenant: String,
    pub(super) user_id: String,
    #[serde(default)]
    pub(super) email: String,
    #[serde(default)]
    pub(super) email_verified: bool,
    #[serde(default)]
    pub(super) email_verified_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    email_challenge: Option<[u8; 16]>,
    #[serde(default = "default_status")]
    pub(super) status: String,
    #[serde(default)]
    pub(super) created_at_ms: u64,
    #[serde(default)]
    pub(super) updated_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) external_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) user_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) scim_groups: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) scim_roles: Vec<String>,
    #[serde(default)]
    pub(super) revocation_gen: u64,
    #[serde(flatten)]
    pub(super) extra: BTreeMap<String, serde_json::Value>,
}

impl IdpUserRow {
    pub(super) fn from_scim(user: &ScimUserRecord, existing: Option<Self>) -> Result<Self> {
        let updated_at_ms = user.updated_at.saturating_mul(1_000);
        let status = if user.active { "active" } else { "suspended" }.to_owned();
        let mut row = match existing {
            Some(mut prev) => {
                prev.revocation_gen = next_user_revocation_gen(
                    prev.revocation_gen,
                    prev.status == "active",
                    user.active,
                )?;
                prev.user_id = user.id.clone();
                prev.status = status;
                prev.updated_at_ms = updated_at_ms.max(
                    prev.updated_at_ms
                        .checked_add(1)
                        .ok_or_else(|| Error::Corruption("user row version exhausted".into()))?,
                );
                prev.external_id = user.external_id.clone();
                prev.user_name = Some(user.user_name.clone());
                prev.display_name = user.display_name.clone();
                prev.scim_groups = user.groups.clone();
                prev.scim_roles = user.roles.clone();
                prev
            }
            None => Self {
                tenant: SCIM_TENANT.to_owned(),
                user_id: user.id.clone(),
                email: String::new(),
                pending_email: None,
                email_challenge: None,
                email_verified: false,
                email_verified_at_ms: None,
                status,
                created_at_ms: updated_at_ms,
                updated_at_ms,
                external_id: user.external_id.clone(),
                user_name: Some(user.user_name.clone()),
                display_name: user.display_name.clone(),
                scim_groups: user.groups.clone(),
                scim_roles: user.roles.clone(),
                revocation_gen: u64::from(!user.active),
                extra: BTreeMap::new(),
            },
        };
        contracts::directory::DirectoryEmail {
            address: &mut row.email,
            verified: &mut row.email_verified,
            verified_at_ms: &mut row.email_verified_at_ms,
            pending: &mut row.pending_email,
            challenge: &mut row.email_challenge,
        }
        .replace(user.email.as_deref().unwrap_or_default())?;
        Ok(row)
    }

    pub(super) fn into_scim(self) -> ScimUserRecord {
        let email = (!self.email.is_empty()).then_some(self.email);
        let user_name = self
            .user_name
            .filter(|s| !s.is_empty())
            .or_else(|| email.clone())
            .unwrap_or_else(|| self.user_id.clone());
        ScimUserRecord {
            id: self.user_id,
            external_id: self.external_id,
            user_name,
            display_name: self.display_name,
            email,
            active: self.status == "active",
            groups: self.scim_groups,
            roles: self.scim_roles,
            revocation_gen: self.revocation_gen,
            updated_at: self.updated_at_ms / 1_000,
        }
    }
}

/// Wire-compatible projection of `id_vault::idp::types::GroupRecord` preserving IdP `principal_tags`.
#[cfg(any(feature = "scim-admin", test))]
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct IdpGroupRow {
    #[serde(default = "default_tenant")]
    pub(super) tenant: String,
    pub(super) group_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) group_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) external_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) scim_members: Vec<ScimGroupMember>,
    #[serde(default)]
    pub(super) created_at_ms: u64,
    #[serde(default)]
    pub(super) updated_at_ms: u64,
    #[serde(flatten)]
    pub(super) extra: BTreeMap<String, serde_json::Value>,
}

#[cfg(any(feature = "scim-admin", test))]
impl IdpGroupRow {
    pub(super) fn from_scim(group: &ScimGroupRecord, existing: Option<Self>) -> Self {
        let updated_at_ms = group.updated_at.saturating_mul(1_000);
        match existing {
            Some(mut prev) => {
                prev.group_name = group.display_name.clone();
                prev.group_id = Some(group.id.clone());
                prev.external_id = group.external_id.clone();
                prev.scim_members = group.members.clone();
                prev.updated_at_ms = updated_at_ms;
                prev
            }
            None => Self {
                tenant: SCIM_TENANT.to_owned(),
                group_name: group.display_name.clone(),
                group_id: Some(group.id.clone()),
                external_id: group.external_id.clone(),
                scim_members: group.members.clone(),
                created_at_ms: updated_at_ms,
                updated_at_ms,
                extra: BTreeMap::new(),
            },
        }
    }

    pub(super) fn into_scim(self) -> ScimGroupRecord {
        let id = self.group_id.unwrap_or_else(|| self.group_name.clone());
        ScimGroupRecord {
            id,
            external_id: self.external_id,
            display_name: self.group_name,
            members: self.scim_members,
            updated_at: self.updated_at_ms.max(self.created_at_ms) / 1_000,
        }
    }
}

pub(super) fn scim_enrichment_from_user(user: &ScimUserRecord) -> ScimEnrichment {
    ScimEnrichment {
        user_id: user.id.clone(),
        active: user.active,
        revocation_gen: user.revocation_gen,
        display_name: user.display_name.clone(),
        email: user.email.clone(),
        groups: Vec::new(),
        roles: Vec::new(),
    }
}

/// Canonical `SCIM_LOOKUP#*` partition keys for a `_gamja.idp.directory` user row.
///
/// Shared by both `crates/auth` (`IdpDirectoryStore`) and `crates/id-vault` (`DirectoryService`)
/// so every writer maintains the exact same strongly consistent base-table lookup index.
pub fn scim_lookup_pks_for(
    tenant: &str,
    user_id: &str,
    external_id: Option<&str>,
    user_name: Option<&str>,
    email: &str,
) -> BTreeSet<String> {
    let mut keys = BTreeSet::new();
    if tenant != SCIM_TENANT {
        return keys;
    }
    if let Some(ext) = external_id.filter(|s| !s.is_empty()) {
        keys.insert(format!("{PK_SCIM_LOOKUP_EXT}{ext}"));
    }
    let effective_user_name = user_name
        .filter(|s| !s.is_empty())
        .or_else(|| (!email.is_empty()).then_some(email))
        .unwrap_or(user_id);
    if !effective_user_name.is_empty() {
        keys.insert(format!("{PK_SCIM_LOOKUP_UNAME}{effective_user_name}"));
    }
    if !email.is_empty() {
        keys.insert(format!("{PK_SCIM_LOOKUP_EMAIL}{email}"));
    }
    keys
}

pub(super) fn scim_lookup_pks(row: &IdpUserRow) -> BTreeSet<String> {
    scim_lookup_pks_for(
        &row.tenant,
        &row.user_id,
        row.external_id.as_deref(),
        row.user_name.as_deref(),
        &row.email,
    )
}

/// Append transactional `Put` actions for EVERY key in `new_pks` (unconditionally repairing any
/// missing index entry even when lookup attributes are unchanged) and `Delete` actions for any
/// stale keys in `old_pks \ new_pks`.
pub fn append_scim_lookup_actions(
    table_id: TableId,
    user_id: &str,
    new_pks: &BTreeSet<String>,
    old_pks: &BTreeSet<String>,
    actions: &mut Vec<Arc<TransactWriteAction>>,
) {
    for lookup_pk in new_pks {
        actions.push(Arc::new(TransactWriteAction::Put {
            table_id,
            item: BTreeMap::from([
                ("pk".to_owned(), AttributeValue::S(lookup_pk.clone())),
                ("sk".to_owned(), AttributeValue::S(user_id.to_owned())),
            ]),
            condition: None,
        }));
    }
    for stale_pk in old_pks.difference(new_pks) {
        actions.push(Arc::new(TransactWriteAction::Delete {
            table_id,
            key: TableKey {
                pk: KeyScalar::String(stale_pk.clone()),
                sk: Some(KeyScalar::String(user_id.to_owned())),
            },
            condition: None,
        }));
    }
}

/// Idempotently backfill `SCIM_LOOKUP#*` rows for all existing `root`-tenant directory users in
/// `_gamja.idp.directory` and commit the durable `(SCIM_LOOKUP#META, INDEX_V1)` completeness marker.
pub fn ensure_scim_lookup_index_ready(table: &dyn TablePort, table_id: TableId) -> Result<()> {
    let marker = table
        .get_item(&GetItemReq {
            table_id,
            key: TableKey {
                pk: KeyScalar::String(SCIM_LOOKUP_META_PK.to_owned()),
                sk: Some(KeyScalar::String(SCIM_LOOKUP_META_SK.to_owned())),
            },
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })?
        .item;
    if marker.is_some() {
        return Ok(());
    }

    let mut cursor = None;
    let mut root_user_ids = BTreeSet::new();
    loop {
        let resp = table.query(&QueryReq {
            table_id,
            index_name: Some(GSI_KIND.to_owned()),
            key_condition: KeyCondition {
                expression: "#gpk = :v".to_owned(),
                expr_attr_names: BTreeMap::from([("#gpk".to_owned(), "entity_kind".to_owned())]),
                expr_attr_values: BTreeMap::from([(
                    ":v".to_owned(),
                    AttributeValue::S(KIND_USER.to_owned()),
                )]),
            },
            filter: None,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: false,
            scan_index_forward: true,
            limit: 256,
            exclusive_start_key: cursor,
        })?;
        for item in resp.items {
            let row: IdpUserRow = decode_payload(&item)?;
            if row.tenant == SCIM_TENANT && !row.user_id.is_empty() {
                root_user_ids.insert(row.user_id);
            }
        }
        if resp.last_evaluated_key.is_none() {
            break;
        }
        cursor = resp.last_evaluated_key;
    }

    for user_id in root_user_ids {
        backfill_single_root_user(table, table_id, &user_id)?;
    }

    table.put_item(&PutItemReq {
        table_id,
        item: BTreeMap::from([
            (
                "pk".to_owned(),
                AttributeValue::S(SCIM_LOOKUP_META_PK.to_owned()),
            ),
            (
                "sk".to_owned(),
                AttributeValue::S(SCIM_LOOKUP_META_SK.to_owned()),
            ),
            ("v".to_owned(), AttributeValue::S("1".to_owned())),
        ]),
        condition: None,
        return_values: ReturnValues::None,
    })?;
    Ok(())
}

fn backfill_single_root_user(
    table: &dyn TablePort,
    table_id: TableId,
    user_id: &str,
) -> Result<()> {
    let pk = format!("USER#{SCIM_TENANT}#{user_id}");
    for _ in 0..MAX_BACKFILL_CAS_RETRIES {
        let Some(item) = table
            .get_item(&GetItemReq {
                table_id,
                key: TableKey {
                    pk: KeyScalar::String(pk.clone()),
                    sk: Some(KeyScalar::String(SK_META.to_owned())),
                },
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            })?
            .item
        else {
            return Ok(());
        };
        let Some(AttributeValue::S(raw_payload)) = item.get("payload") else {
            return Err(Error::Corruption(
                "missing string payload in _gamja.idp.directory".into(),
            ));
        };
        let row: IdpUserRow = serde_json::from_str(raw_payload).map_err(|_| {
            Error::Corruption("corrupt JSON payload in _gamja.idp.directory".into())
        })?;
        let pks = scim_lookup_pks(&row);
        if pks.is_empty() {
            return Ok(());
        }
        let mut actions = Vec::with_capacity(1 + pks.len());
        actions.push(Arc::new(TransactWriteAction::ConditionCheck {
            table_id,
            key: TableKey {
                pk: KeyScalar::String(pk.clone()),
                sk: Some(KeyScalar::String(SK_META.to_owned())),
            },
            condition: user_row_condition(Some(raw_payload)),
        }));
        let empty = BTreeSet::new();
        append_scim_lookup_actions(table_id, &row.user_id, &pks, &empty, &mut actions);
        match table.transact_write(&TransactWriteReq {
            client_request_token: None,
            items: actions,
        }) {
            Ok(_) => return Ok(()),
            Err(Error::Conflict(_)) => continue,
            Err(err) => return Err(err),
        }
    }
    Err(Error::Conflict(
        "SCIM lookup index backfill contention".into(),
    ))
}

/// Both directory writers and the lookup backfill compare the exact stored user
/// payload, including its monotonic updated_at_ms version, in the same transaction.
pub fn user_row_condition(previous_payload: Option<&str>) -> ConditionExpr {
    match previous_payload {
        None => absent_condition(),
        Some(payload) => ConditionExpr {
            expression: "payload = :expected_payload".to_owned(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::from([(
                ":expected_payload".to_owned(),
                AttributeValue::S(payload.to_owned()),
            )]),
        },
    }
}

/// Durably cross a new user revocation generation on transition into suspension.
/// An existing suspended row without a generation must also acquire a boundary
/// before any update (including reactivation) can be committed.
pub fn next_user_revocation_gen(previous: u64, was_active: bool, active: bool) -> Result<u64> {
    if (was_active && !active) || (!was_active && previous == 0) {
        previous
            .checked_add(1)
            .ok_or_else(|| Error::Corruption("user revocation generation exhausted".into()))
    } else {
        Ok(previous)
    }
}

pub(super) fn decode_payload<T: serde::de::DeserializeOwned>(item: &Item) -> Result<T> {
    let Some(AttributeValue::S(raw)) = item.get("payload") else {
        return Err(Error::Corruption(
            "missing string payload in _gamja.idp.directory".into(),
        ));
    };
    serde_json::from_str(raw)
        .map_err(|_| Error::Corruption("corrupt JSON payload in _gamja.idp.directory".into()))
}

pub(super) fn extract_rev(item: &Item) -> Option<Vec<u8>> {
    match item.get("rev") {
        Some(AttributeValue::B(b)) => Some(b.clone()),
        _ => None,
    }
}

pub(super) fn absent_condition() -> ConditionExpr {
    ConditionExpr {
        expression: "attribute_not_exists(pk)".to_owned(),
        expr_attr_names: BTreeMap::new(),
        expr_attr_values: BTreeMap::new(),
    }
}

pub(super) fn rev_condition(rev: &[u8]) -> ConditionExpr {
    ConditionExpr {
        expression: "rev = :expected_rev".to_owned(),
        expr_attr_names: BTreeMap::new(),
        expr_attr_values: BTreeMap::from([(
            ":expected_rev".to_owned(),
            AttributeValue::B(rev.to_vec()),
        )]),
    }
}
