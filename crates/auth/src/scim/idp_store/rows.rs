//! Wire-compatible `_gamja.idp.directory` row projections and key/condition helpers.

use super::{GSI_KIND, KIND_USER, SCIM_TENANT, SK_META};
use crate::scim::types::{ScimEnrichment, ScimUserRecord};
#[cfg(any(feature = "scim-admin", test))]
use crate::scim::types::{ScimGroupMember, ScimGroupRecord};
use contracts::table::{
    AttributeValue, ConditionExpr, GetItemReq, Item, KeyCondition, KeyScalar, QueryReq, TableId,
    TableKey, TablePort, TransactWriteAction, TransactWriteReq,
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// Canonical base-table completeness marker for `_gamja.idp.directory` `SCIM_LOOKUP#*` index rows.
pub(super) use contracts::stack_rpc::mutation::{
    DIRECTORY_CONTROL as SCIM_LOOKUP_META_PK, DIRECTORY_READY as SCIM_LOOKUP_META_SK,
    DIRECTORY_REVISION,
};
const MAX_BACKFILL_CAS_RETRIES: usize = 4;

use contracts::directory::UserRow;
#[cfg(any(feature = "scim-admin", test))]
use contracts::directory::{GroupMember, GroupRow};

// Only SCIM historically defaulted absent tenant and status fields. Preserve
// duplicate keys for the canonical decoder to reject, and never default nulls.
fn scim_row<'de, D, T, const USER: bool>(deserializer: D) -> std::result::Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::de::DeserializeOwned,
{
    struct Fields<const USER: bool>;
    impl<'de, const USER: bool> serde::de::Visitor<'de> for Fields<USER> {
        type Value = Vec<(String, serde_json::Value)>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a directory row")
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(
            self,
            mut map: A,
        ) -> std::result::Result<Self::Value, A::Error> {
            let mut fields = Vec::new();
            while let Some(field) = map.next_entry()? {
                fields.push(field);
            }
            if !fields.iter().any(|(k, _)| k == "tenant") {
                fields.push(("tenant".into(), SCIM_TENANT.into()));
            }
            if USER && !fields.iter().any(|(k, _)| k == "status") {
                fields.push(("status".into(), "active".into()));
            }
            Ok(fields)
        }
    }
    let fields = deserializer.deserialize_map(Fields::<USER>)?;
    T::deserialize(
        serde::de::value::MapDeserializer::<_, serde_json::Error>::new(fields.into_iter()),
    )
    .map_err(serde::de::Error::custom)
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(transparent)]
pub(super) struct IdpUserRow(#[serde(deserialize_with = "scim_row::<_, _, true>")] UserRow<String>);

impl std::ops::Deref for IdpUserRow {
    type Target = UserRow<String>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
#[cfg(test)]
impl std::ops::DerefMut for IdpUserRow {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl IdpUserRow {
    pub(super) fn from_scim(user: &ScimUserRecord, existing: Option<Self>) -> Result<Self> {
        let updated_at_ms = user.updated_at.saturating_mul(1_000);
        let status = if user.active { "active" } else { "suspended" }.to_owned();
        let mut row = match existing {
            Some(Self(mut prev)) => {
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
            None => UserRow {
                tenant: SCIM_TENANT.to_owned(),
                user_id: user.id.clone(),
                email: String::new(),
                membership_id: None,
                passkeys: Vec::new(),
                password_hash: None,
                totp_sealed_b64: None,
                principal_tags: BTreeMap::new(),
                transitive_tag_keys: Vec::new(),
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
        row.directory_email()
            .replace(user.email.as_deref().unwrap_or_default())?;
        Ok(Self(row))
    }

    pub(super) fn into_scim(self) -> ScimUserRecord {
        let row = self.0;
        let email = (!row.email.is_empty()).then_some(row.email);
        let user_name = row
            .user_name
            .filter(|s| !s.is_empty())
            .or_else(|| email.clone())
            .unwrap_or_else(|| row.user_id.clone());
        ScimUserRecord {
            id: row.user_id,
            external_id: row.external_id,
            user_name,
            display_name: row.display_name,
            email,
            active: row.status == "active",
            groups: row.scim_groups,
            roles: row.scim_roles,
            revocation_gen: row.revocation_gen,
            updated_at: row.updated_at_ms / 1_000,
        }
    }
}

#[cfg(any(feature = "scim-admin", test))]
#[derive(Serialize, Deserialize)]
#[serde(transparent)]
pub(super) struct IdpGroupRow(#[serde(deserialize_with = "scim_row::<_, _, false>")] GroupRow);

#[cfg(any(feature = "scim-admin", test))]
impl std::ops::Deref for IdpGroupRow {
    type Target = GroupRow;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

#[cfg(any(feature = "scim-admin", test))]
impl IdpGroupRow {
    pub(super) fn from_scim(group: &ScimGroupRecord, existing: Option<Self>) -> Self {
        let updated_at_ms = group.updated_at.saturating_mul(1_000);
        let members = group
            .members
            .iter()
            .map(|m| GroupMember {
                value: m.value.clone(),
                display: m.display.clone(),
            })
            .collect();
        Self(match existing {
            Some(Self(mut prev)) => {
                prev.group_name = group.display_name.clone();
                prev.group_id = Some(group.id.clone());
                prev.external_id = group.external_id.clone();
                prev.scim_members = members;
                prev.updated_at_ms = updated_at_ms;
                prev
            }
            None => GroupRow {
                membership_id: None,
                principal_tags: BTreeMap::new(),
                tenant: SCIM_TENANT.to_owned(),
                group_name: group.display_name.clone(),
                group_id: Some(group.id.clone()),
                external_id: group.external_id.clone(),
                scim_members: members,
                created_at_ms: updated_at_ms,
                updated_at_ms,
                extra: BTreeMap::new(),
            },
        })
    }

    pub(super) fn into_scim(self) -> ScimGroupRecord {
        let row = self.0;
        let id = row.group_id.unwrap_or_else(|| row.group_name.clone());
        ScimGroupRecord {
            id,
            external_id: row.external_id,
            display_name: row.group_name,
            members: row
                .scim_members
                .into_iter()
                .map(|m| ScimGroupMember {
                    value: m.value,
                    display: m.display,
                })
                .collect(),
            updated_at: row.updated_at_ms.max(row.created_at_ms) / 1_000,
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

pub use contracts::directory::scim_lookup_pks_for;

pub(super) fn scim_lookup_pks(row: &IdpUserRow) -> BTreeSet<String> {
    scim_lookup_pks_for(
        &row.tenant,
        &row.user_id,
        row.external_id.as_deref(),
        row.user_name.as_deref(),
        &row.email,
    )
}

/// Separate from INDEX_V1 so a backfill batch cannot advertise readiness.
/// A random generation avoids reusing a counter after deletion or restore.
fn directory_revision(table_id: TableId) -> Result<Arc<TransactWriteAction>> {
    Ok(Arc::new(TransactWriteAction::Put {
        table_id,
        item: BTreeMap::from([
            ("pk".into(), AttributeValue::S(SCIM_LOOKUP_META_PK.into())),
            ("sk".into(), AttributeValue::S(DIRECTORY_REVISION.into())),
            ("payload".into(), AttributeValue::S(crate::random(24)?)),
        ]),
        condition: None,
    }))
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
) -> Result<()> {
    actions.push(directory_revision(table_id)?);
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
    Ok(())
}

/// Idempotently backfill `SCIM_LOOKUP#*` rows for all existing `root`-tenant directory users in
/// `_gamja.idp.directory` and commit the durable `(SCIM_LOOKUP#META, INDEX_V1)` completeness marker.
pub fn ensure_scim_lookup_index_ready(table: &dyn TablePort, table_id: TableId) -> Result<()> {
    let present = |sort: &str| -> Result<bool> {
        Ok(table
            .get_item(&GetItemReq {
                table_id,
                key: TableKey {
                    pk: KeyScalar::String(SCIM_LOOKUP_META_PK.into()),
                    sk: Some(KeyScalar::String(sort.into())),
                },
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            })?
            .item
            .is_some())
    };
    if present(SCIM_LOOKUP_META_SK)? && present(DIRECTORY_REVISION)? {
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
                root_user_ids.insert(row.0.user_id);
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

    table.transact_write(&TransactWriteReq {
        client_request_token: None,
        items: vec![
            directory_revision(table_id)?,
            Arc::new(TransactWriteAction::Put {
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
            }),
        ],
    })?;
    Ok(())
}

fn backfill_single_root_user(
    table: &dyn TablePort,
    table_id: TableId,
    user_id: &str,
) -> Result<()> {
    let pk = contracts::directory::primary_key("USER", SCIM_TENANT, user_id);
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
        append_scim_lookup_actions(table_id, &row.user_id, &pks, &empty, &mut actions)?;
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

#[test]
fn directory_generation_covers_backfill_failed_writes_and_recreation() -> Result<()> {
    use super::IdpDirectoryStore;
    use crate::test_support::CountingMemTable;
    use std::sync::atomic::Ordering;
    let table = Arc::new(CountingMemTable::default());
    let client = table.into_client();
    let tid = client.ensure_table(&contracts::table::platform_specs::idp_directory_spec())?;
    let store = IdpDirectoryStore::new(client);
    let revision = || store.get_item(tid, SCIM_LOOKUP_META_PK, DIRECTORY_REVISION);
    table.fail_next_transact.store(true, Ordering::Release);
    assert!(ensure_scim_lookup_index_ready(table.as_ref(), tid).is_err());
    assert!(revision()?.is_none());
    assert!(
        store
            .get_item(tid, SCIM_LOOKUP_META_PK, SCIM_LOOKUP_META_SK)?
            .is_none()
    );
    ensure_scim_lookup_index_ready(table.as_ref(), tid)?;
    let ready = revision()?.ok_or(Error::NotFound)?;
    let user: ScimUserRecord =
        serde_json::from_str(r#"{"id":"one","user_name":"operator","active":true,"updated_at":1}"#)
            .map_err(Error::backend)?;
    let row = IdpUserRow::from_scim(&user, None)?;
    table.fail_next_transact.store(true, Ordering::Release);
    assert!(store.put_user_row(&row, None).is_err());
    assert!(store.get_user("one")?.is_none());
    assert_eq!(revision()?.as_ref(), Some(&ready));
    store.put_user_row(&row, None)?;
    let created = revision()?.ok_or(Error::NotFound)?;
    assert_ne!(created, ready);
    backfill_single_root_user(table.as_ref(), tid, "one")?;
    let repaired = revision()?.ok_or(Error::NotFound)?;
    assert_ne!(repaired, created);
    let (_, raw) = store.get_user("one")?.ok_or(Error::NotFound)?;
    store.delete_user("one", &raw)?;
    let deleted = revision()?.ok_or(Error::NotFound)?;
    assert_ne!(deleted, repaired);
    store.put_user_row(&row, None)?;
    let recreated = revision()?.ok_or(Error::NotFound)?;
    assert_ne!(recreated, deleted);
    assert_ne!(recreated, created);
    Ok(())
}
