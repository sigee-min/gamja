//! Wire-compatible `_gamja.idp.directory` row projections and key/condition helpers.

use super::SCIM_TENANT;
use crate::scim::types::{ScimEnrichment, ScimUserRecord};
#[cfg(any(feature = "scim-admin", test))]
use crate::scim::types::{ScimGroupMember, ScimGroupRecord};
use contracts::table::{
    AttributeValue, ConditionExpr, GetItemReq, Item, KeyScalar, TableId, TableKey, TablePort,
    TransactWriteAction, TransactWriteReq,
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

use contracts::directory::UserRow;
#[cfg(any(feature = "scim-admin", test))]
use contracts::directory::{GroupMember, GroupRow};

#[derive(Clone, Serialize, Deserialize)]
#[serde(transparent)]
pub(super) struct IdpUserRow(UserRow<String>);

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
pub(super) struct IdpGroupRow(GroupRow);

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

/// A random generation avoids reusing a counter after deletion or restore.
fn directory_revision(
    table_id: TableId,
    condition: Option<ConditionExpr>,
) -> Result<Arc<TransactWriteAction>> {
    Ok(Arc::new(TransactWriteAction::Put {
        table_id,
        item: BTreeMap::from([
            ("pk".into(), AttributeValue::S(SCIM_LOOKUP_META_PK.into())),
            ("sk".into(), AttributeValue::S(DIRECTORY_REVISION.into())),
            ("payload".into(), AttributeValue::S(crate::random(24)?)),
        ]),
        condition,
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
    actions.push(directory_revision(table_id, None)?);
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

#[derive(PartialEq, Eq)]
pub(super) enum DirectoryState {
    Empty,
    Indexed,
}

pub(super) fn directory_state(table: &dyn TablePort, table_id: TableId) -> Result<DirectoryState> {
    let read = |sort: &str| -> Result<Option<Item>> {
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
            .item)
    };
    let marker = match read(SCIM_LOOKUP_META_SK)? {
        Some(marker) => marker,
        None => {
            // The base-table inventory comes from one snapshot. A live miss
            // linearizes here and is never cached.
            let inventory = table.table_metrics(table_id)?;
            if inventory.table_id != table_id {
                return Err(Error::corruption("SCIM directory inventory mismatch"));
            }
            if inventory.item_count == 0 && inventory.total_bytes == 0 {
                return Ok(DirectoryState::Empty);
            }
            // A concurrent first writer may have committed since the first read.
            read(SCIM_LOOKUP_META_SK)?
                .ok_or_else(|| Error::corruption("nonempty SCIM directory without lookup index"))?
        }
    };
    let revision = read(DIRECTORY_REVISION)?;
    if !matches!(marker.get("v"), Some(AttributeValue::S(v)) if v == "1")
        || !matches!(revision.as_ref().and_then(|row| row.get("payload")), Some(AttributeValue::S(v)) if !v.is_empty())
    {
        return Err(Error::corruption(
            "invalid SCIM directory readiness records",
        ));
    }
    Ok(DirectoryState::Indexed)
}

/// All directory writers initialize before writing. Guard both control rows so
/// a racing initializer can never replace a committed directory generation.
pub fn ensure_scim_lookup_index_ready(table: &dyn TablePort, table_id: TableId) -> Result<()> {
    if directory_state(table, table_id)? == DirectoryState::Indexed {
        return Ok(());
    }
    let result = table.transact_write(&TransactWriteReq {
        client_request_token: None,
        items: vec![
            directory_revision(table_id, Some(absent_condition()))?,
            Arc::new(TransactWriteAction::Put {
                table_id,
                item: BTreeMap::from([
                    ("pk".into(), AttributeValue::S(SCIM_LOOKUP_META_PK.into())),
                    ("sk".into(), AttributeValue::S(SCIM_LOOKUP_META_SK.into())),
                    ("v".into(), AttributeValue::S("1".into())),
                ]),
                condition: Some(absent_condition()),
            }),
        ],
    });
    if let Err(err) = result
        && directory_state(table, table_id)? != DirectoryState::Indexed
    {
        return Err(err);
    }
    Ok(())
}

/// Directory writers compare the exact stored user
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
fn directory_generation_covers_initialization_failed_writes_and_recreation() -> Result<()> {
    use super::IdpDirectoryStore;
    use crate::test_support::CountingMemTable;
    use std::sync::atomic::Ordering;
    let table = Arc::new(CountingMemTable::default());
    let client = table.into_client();
    let tid = client.ensure_table(&contracts::table::platform_specs::idp_directory_spec())?;
    let port = client.tables().clone();
    let store = IdpDirectoryStore::new(client);
    let revision = || store.get_item(tid, SCIM_LOOKUP_META_PK, DIRECTORY_REVISION);
    table.fail_next_transact.store(true, Ordering::Release);
    assert!(ensure_scim_lookup_index_ready(port.as_ref(), tid).is_err());
    assert!(revision()?.is_none());
    assert!(
        store
            .get_item(tid, SCIM_LOOKUP_META_PK, SCIM_LOOKUP_META_SK)?
            .is_none()
    );
    ensure_scim_lookup_index_ready(port.as_ref(), tid)?;
    let ready = revision()?.ok_or(Error::NotFound)?;
    let row = user_fixture("one", "operator");
    table.fail_next_transact.store(true, Ordering::Release);
    assert!(store.put_user_row(&row, None).is_err());
    assert!(store.get_user("one")?.is_none());
    assert_eq!(revision()?.as_ref(), Some(&ready));
    store.put_user_row(&row, None)?;
    let created = revision()?.ok_or(Error::NotFound)?;
    assert_ne!(created, ready);
    ensure_scim_lookup_index_ready(port.as_ref(), tid)?;
    let reopened = revision()?.ok_or(Error::NotFound)?;
    assert_eq!(reopened, created);
    let (_, raw) = store.get_user("one")?.ok_or(Error::NotFound)?;
    store.delete_user("one", &raw)?;
    let deleted = revision()?.ok_or(Error::NotFound)?;
    assert_ne!(deleted, reopened);
    store.put_user_row(&row, None)?;
    let recreated = revision()?.ok_or(Error::NotFound)?;
    assert_ne!(recreated, deleted);
    assert_ne!(recreated, created);
    Ok(())
}

#[test]
fn concurrent_first_writers_publish_one_index_and_both_users() -> Result<()> {
    use super::IdpDirectoryStore;
    use crate::test_support::CountingMemTable;
    let table = Arc::new(CountingMemTable::default());
    let client = table.into_client();
    let tid = client.ensure_table(&contracts::table::platform_specs::idp_directory_spec())?;
    let start = std::sync::Barrier::new(2);
    std::thread::scope(|scope| -> Result<()> {
        let write = |id: &str| -> Result<()> {
            let store = IdpDirectoryStore::new(client.clone());
            let row = user_fixture(id, id);
            start.wait();
            store.put_user_row(&row, None)
        };
        let first = scope.spawn(move || write("first"));
        write("second")?;
        first.join().unwrap()
    })?;
    let port = client.tables().clone();
    let store = IdpDirectoryStore::new(client);
    assert!(directory_state(port.as_ref(), tid)? == DirectoryState::Indexed);
    for id in ["first", "second"] {
        let identity = crate::identity::Identity {
            subject: id.into(),
            ..Default::default()
        };
        assert_eq!(store.lookup_user_live(&identity)?.unwrap().user_id, id);
        assert!(
            store
                .get_item(tid, &contracts::directory::lookup_name(id), id)?
                .is_some()
        );
    }
    Ok(())
}

#[test]
fn incomplete_readiness_never_authorizes_lookup_or_initialization() -> Result<()> {
    use super::IdpDirectoryStore;
    use crate::test_support::CountingMemTable;
    use contracts::table::{PutItemReq, ReturnValues};
    use std::sync::atomic::Ordering;
    let table = Arc::new(CountingMemTable::default());
    let client = table.into_client();
    let tid = client.ensure_table(&contracts::table::platform_specs::idp_directory_spec())?;
    let store = IdpDirectoryStore::new(client);
    let identity = crate::identity::Identity {
        subject: "alice".into(),
        ..Default::default()
    };
    assert!(store.lookup_user_live(&identity)?.is_none());
    for (sort, field, value) in [
        (SCIM_LOOKUP_META_SK, "v", "1"),
        (DIRECTORY_REVISION, "payload", ""),
        (SCIM_LOOKUP_META_SK, "v", "2"),
        (DIRECTORY_REVISION, "payload", "generation"),
    ] {
        table.inner.put_item(&PutItemReq {
            table_id: tid,
            item: BTreeMap::from([
                ("pk".into(), AttributeValue::S(SCIM_LOOKUP_META_PK.into())),
                ("sk".into(), AttributeValue::S(sort.into())),
                (field.into(), AttributeValue::S(value.into())),
            ]),
            condition: None,
            return_values: ReturnValues::None,
        })?;
        assert!(store.lookup_user_live(&identity).is_err());
        assert!(ensure_scim_lookup_index_ready(&table.table_port(), tid).is_err());
    }
    assert_eq!(table.transact_calls.load(Ordering::Acquire), 0);
    assert_eq!(table.query_calls.load(Ordering::Acquire), 0);
    Ok(())
}

#[test]
fn live_lookup_observes_first_commit_between_marker_and_inventory() -> Result<()> {
    use super::IdpDirectoryStore;
    use crate::test_support::CountingMemTable;
    let table = Arc::new(CountingMemTable::default());
    let client = table.into_client();
    client.ensure_table(&contracts::table::platform_specs::idp_directory_spec())?;
    let reader = IdpDirectoryStore::new(client.clone());
    let writer = IdpDirectoryStore::new(client);
    let user = ScimUserRecord {
        id: "one".into(),
        external_id: None,
        user_name: "alice".into(),
        display_name: None,
        email: None,
        active: false,
        groups: vec![],
        roles: vec![],
        revocation_gen: 0,
        updated_at: 1,
    };
    let row = IdpUserRow::from_scim(&user, None)?;
    *table.after_get.lock() = Some(Box::new(move || {
        writer.put_user_row(&row, None).unwrap();
    }));
    let identity = crate::identity::Identity {
        subject: "alice".into(),
        ..Default::default()
    };
    let matched = reader.lookup_user_live(&identity)?.ok_or(Error::NotFound)?;
    assert_eq!(matched.user_id, "one");
    assert!(!matched.active);
    Ok(())
}

#[cfg(test)]
pub(super) fn user_fixture(id: &str, name: &str) -> IdpUserRow {
    IdpUserRow::from_scim(
        &ScimUserRecord {
            id: id.into(),
            user_name: name.into(),
            active: true,
            email: None,
            external_id: None,
            display_name: None,
            groups: vec![],
            roles: vec![],
            revocation_gen: 0,
            updated_at: 1,
        },
        None,
    )
    .unwrap()
}

#[cfg(test)]
pub(super) fn group_fixture(id: &str, name: &str) -> IdpGroupRow {
    IdpGroupRow::from_scim(
        &ScimGroupRecord {
            id: id.into(),
            display_name: name.into(),
            external_id: None,
            members: vec![],
            updated_at: 1,
        },
        None,
    )
}

#[test]
fn directory_rows_require_explicit_unique_identity_fields() {
    use contracts::test_support::assert_required_keys;
    fn check_duplicates<T: serde::de::DeserializeOwned + Serialize>(row: &T, fields: &[&str]) {
        let json = serde_json::to_string(row).unwrap();
        serde_json::from_str::<T>(&json).unwrap();
        for field in fields {
            let duplicate = format!(r#"{{"{field}":"duplicate",{}"#, &json[1..]);
            assert!(serde_json::from_str::<T>(&duplicate).is_err());
        }
    }
    let user = user_fixture("u", "alice");
    assert_required_keys(
        &user,
        &[
            "tenant",
            "status",
            "email",
            "email_verified",
            "passkeys",
            "principal_tags",
            "transitive_tag_keys",
            "created_at_ms",
            "updated_at_ms",
            "revocation_gen",
        ],
        &["email_verified_at_ms"],
    );
    check_duplicates(&user, &["tenant", "status"]);
    let mut unknown_user = serde_json::to_value(&user).unwrap();
    unknown_user["future_private"] = serde_json::json!("opaque");
    assert!(serde_json::from_value::<IdpUserRow>(unknown_user).is_err());
    let group = group_fixture("g", "readers");
    assert_required_keys(
        &group,
        &["tenant", "principal_tags", "created_at_ms", "updated_at_ms"],
        &[],
    );
    check_duplicates(&group, &["tenant"]);
    let mut unknown_group = serde_json::to_value(&group).unwrap();
    unknown_group["future_private"] = serde_json::json!("opaque");
    assert!(serde_json::from_value::<IdpGroupRow>(unknown_group).is_err());
}
