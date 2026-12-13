//! Unified `_gamja.idp.directory` platform-table backend for SCIM 2.0 Users, Groups, and Tokens.
//!
//! Shares the exact `_gamja.idp.directory` table and row format with `gamja-id`'s
//! `DirectoryService`:
//! - Users: `pk = "USER#root#{id}"`, `sk = "META"`, `entity_kind = "USER"`, `entity_sk = "root#{id}"`,
//!   optional `gsi_email_pk = "root#{email_lower}"`, JSON `payload` compatible with `UserRecord`.
//! - Groups: `pk = "GROUP#root#{id}"`, `sk = "META"`, `entity_kind = "GROUP"`, `entity_sk = "root#{id}"`,
//!   `gsi_tenant_group_pk = "root#{display_name}"`, JSON `payload` compatible with `GroupRecord`.
//! - SCIM Tokens: `pk = "SCIM_TOKEN"`, `sk = stable slot key`, JSON `payload` (`ScimTokenRecord`).
//!
//! Zero `ScanReq` operations and zero `"__*"` magic keys: all list operations run indexed
//! `QueryReq`s (`gsi_kind` for users/groups and base PK `SCIM_TOKEN` for tokens).

#[cfg(any(feature = "scim-admin", test))]
mod creation;
mod rows;
mod users;

#[cfg(any(feature = "scim-admin", test))]
use self::rows::{IdpGroupRow, IdpUserRow};
use self::rows::{absent_condition, decode_payload, extract_rev, rev_condition};
pub use self::rows::{
    append_scim_lookup_actions, ensure_scim_lookup_index_ready, next_user_revocation_gen,
    scim_lookup_pks_for, user_row_condition,
};
#[cfg(any(feature = "scim-admin", test))]
use super::types::ScimGroupRecord;
use super::types::ScimTokenRecord;
#[cfg(test)]
use super::types::ScimUserRecord;
#[cfg(any(feature = "scim-admin", test))]
use contracts::table::DeleteItemReq;
use contracts::table::{
    AttributeValue, ConditionExpr, GetItemReq, Item, KeyCondition, KeyScalar,
    MAX_PLATFORM_ITEM_BYTES, PlatformTableClient, PutItemReq, QueryReq, ReturnValues, TableId,
    TableKey, TransactWriteAction, TransactWriteReq, platform_specs::idp_directory_spec,
};
use model::{ChunkId, Error, Result};
use std::{
    collections::BTreeMap,
    sync::{
        OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};

const SCIM_TENANT: &str = "root";
const SK_META: &str = "META";
const PK_SCIM_TOKEN: &str = "SCIM_TOKEN";
const PK_SCIM_LOOKUP_EXT: &str = "SCIM_LOOKUP#EXT#";
const PK_SCIM_LOOKUP_UNAME: &str = "SCIM_LOOKUP#UNAME#";
const PK_SCIM_LOOKUP_EMAIL: &str = "SCIM_LOOKUP#EMAIL#";
const GSI_KIND: &str = "gsi_kind";
const KIND_USER: &str = "USER";
#[cfg(any(feature = "scim-admin", test))]
const KIND_GROUP: &str = "GROUP";

/// The key is stable across rotation. The payload's public id changes on every issue.
pub(super) struct TokenSlot {
    pub(super) key: String,
    pub(super) record: ScimTokenRecord,
    pub(super) rev: Vec<u8>,
}

pub(crate) struct IdpDirectoryStore {
    tables: PlatformTableClient,
    table_id: OnceLock<TableId>,
    lookup_index_ready: AtomicBool,
}

impl IdpDirectoryStore {
    pub(crate) fn new(tables: PlatformTableClient) -> Self {
        Self {
            tables,
            table_id: OnceLock::new(),
            lookup_index_ready: AtomicBool::new(false),
        }
    }

    fn table_id(&self) -> Result<TableId> {
        let tid = if let Some(&tid) = self.table_id.get() {
            tid
        } else {
            let tid = self.tables.ensure_table(&idp_directory_spec())?;
            let _ = self.table_id.set(tid);
            tid
        };
        if !self.lookup_index_ready.load(Ordering::Acquire) {
            ensure_scim_lookup_index_ready(self.tables.tables().as_ref(), tid)?;
            self.lookup_index_ready.store(true, Ordering::Release);
        }
        Ok(tid)
    }

    /// Backfill `SCIM_LOOKUP#*` index rows and commit the completeness marker if
    /// `_gamja.idp.directory` already exists (called on writable `Authority::new` boot).
    pub(crate) fn ensure_scim_lookup_index_ready_if_present(&self) -> Result<()> {
        let Some(tid) = self.resolve_table_id_for_read()? else {
            return Ok(());
        };
        ensure_scim_lookup_index_ready(self.tables.tables().as_ref(), tid)?;
        self.lookup_index_ready.store(true, Ordering::Release);
        Ok(())
    }

    fn resolve_table_id_for_read(&self) -> Result<Option<TableId>> {
        if let Some(&tid) = self.table_id.get() {
            return Ok(Some(tid));
        }
        let spec = idp_directory_spec();
        let resolved = match self.tables.resolve_readonly(&spec.name) {
            Ok(opt) => opt,
            Err(Error::InvalidArgument(_)) => self.tables.ensure_or_resolve(&spec)?,
            Err(err) => return Err(err),
        };
        let Some(tid) = resolved else {
            return Ok(None);
        };
        let _ = self.table_id.set(tid);
        Ok(Some(tid))
    }

    #[cfg(any(feature = "scim-admin", test))]
    pub(crate) fn get_group(&self, id: &str) -> Result<Option<(ScimGroupRecord, Option<Vec<u8>>)>> {
        let Some((row, rev)) = self.get_row::<IdpGroupRow>(KIND_GROUP, id)? else {
            return Ok(None);
        };
        Ok(Some((row.into_scim(), rev)))
    }

    #[cfg(any(feature = "scim-admin", test))]
    pub(crate) fn list_groups(&self, max_items: usize) -> Result<Vec<ScimGroupRecord>> {
        let mut groups = Vec::new();
        self.visit_groups(max_items, |page| groups.extend(page))?;
        Ok(groups)
    }

    #[cfg(any(feature = "scim-admin", test))]
    pub(in crate::scim) fn visit_groups(
        &self,
        limit: usize,
        visit: impl FnMut(Vec<ScimGroupRecord>),
    ) -> Result<()> {
        self.visit_kind(
            KIND_GROUP,
            limit,
            |r: IdpGroupRow| (r.tenant == SCIM_TENANT).then(|| r.into_scim()),
            visit,
        )
    }

    #[cfg(any(feature = "scim-admin", test))]
    pub(crate) fn update_group(
        &self,
        group: &ScimGroupRecord,
        expected_rev: Option<&[u8]>,
    ) -> Result<()> {
        let existing = self.get_row(KIND_GROUP, &group.id)?.map(|(r, _)| r);
        let row = IdpGroupRow::from_scim(group, existing);
        self.put_group_row(&group.id, &row, expected_rev.map(rev_condition))
    }

    #[cfg(any(feature = "scim-admin", test))]
    pub(crate) fn delete_group(&self, id: &str, expected_rev: Option<&[u8]>) -> Result<()> {
        let tid = self.table_id()?;
        let pk = format!("GROUP#{SCIM_TENANT}#{id}");
        self.delete_item(tid, &pk, SK_META, expected_rev.map(rev_condition))
    }

    #[cfg(any(feature = "scim-admin", test))]
    fn put_group_row(
        &self,
        key_id: &str,
        row: &IdpGroupRow,
        condition: Option<ConditionExpr>,
    ) -> Result<()> {
        let tid = self.table_id()?;
        let payload = serde_json::to_string(row).map_err(Error::backend)?;
        let rev = ChunkId::from_bytes(payload.as_bytes()).0.to_vec();
        let pk = format!("GROUP#{}#{key_id}", row.tenant);
        let item = BTreeMap::from([
            ("pk".to_owned(), AttributeValue::S(pk)),
            ("sk".to_owned(), AttributeValue::S(SK_META.to_owned())),
            (
                "entity_kind".to_owned(),
                AttributeValue::S(KIND_GROUP.to_owned()),
            ),
            (
                "entity_sk".to_owned(),
                AttributeValue::S(format!("{}#{key_id}", row.tenant)),
            ),
            (
                "gsi_tenant_group_pk".to_owned(),
                AttributeValue::S(format!("{}#{}", row.tenant, row.group_name)),
            ),
            ("payload".to_owned(), AttributeValue::S(payload)),
            ("rev".to_owned(), AttributeValue::B(rev)),
        ]);
        self.put_item(tid, item, condition)
    }

    pub(super) fn list_tokens(&self, max_items: usize) -> Result<Vec<TokenSlot>> {
        let Some(tid) = self.resolve_table_id_for_read()? else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        let mut cursor = None;
        loop {
            let resp = self.tables.tables().query(&QueryReq {
                table_id: tid,
                index_name: None,
                key_condition: KeyCondition {
                    expression: "pk = :pk".to_owned(),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::from([(
                        ":pk".to_owned(),
                        AttributeValue::S(PK_SCIM_TOKEN.to_owned()),
                    )]),
                },
                filter: None,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
                consistent_read: true,
                scan_index_forward: true,
                limit: max_items.saturating_sub(out.len()).clamp(1, 128),
                exclusive_start_key: cursor,
            })?;
            for item in resp.items {
                let Some(AttributeValue::S(key)) = item.get("sk") else {
                    return Err(Error::Corruption("missing SCIM token key".into()));
                };
                out.push(TokenSlot {
                    key: key.clone(),
                    record: decode_payload(&item)?,
                    rev: extract_rev(&item)
                        .ok_or_else(|| Error::Corruption("missing SCIM token revision".into()))?,
                });
            }
            if resp.last_evaluated_key.is_none() || out.len() >= max_items {
                break;
            }
            cursor = resp.last_evaluated_key;
        }
        Ok(out)
    }

    #[cfg(any(feature = "scim-admin", test))]
    pub(super) fn get_token(&self, key: &str) -> Result<Option<ScimTokenRecord>> {
        let Some(tid) = self.resolve_table_id_for_read()? else {
            return Ok(None);
        };
        self.get_item(tid, PK_SCIM_TOKEN, key)?
            .as_ref()
            .map(decode_payload)
            .transpose()
    }

    pub(super) fn retire_tokens(&self, slots: &[TokenSlot]) -> Result<()> {
        let table_id = self.table_id()?;
        let items = slots
            .iter()
            .filter(|s| s.record.revoked)
            .map(|slot| {
                TransactWriteAction::Delete {
                    table_id,
                    key: TableKey {
                        pk: KeyScalar::String(PK_SCIM_TOKEN.to_owned()),
                        sk: Some(KeyScalar::String(slot.key.clone())),
                    },
                    condition: Some(rev_condition(&slot.rev)),
                }
                .into()
            })
            .collect();
        self.tables.tables().transact_write(&TransactWriteReq {
            client_request_token: None,
            items,
        })?;
        Ok(())
    }

    pub(super) fn put_token(
        &self,
        key: &str,
        rec: &ScimTokenRecord,
        expected: Option<&[u8]>,
    ) -> Result<()> {
        let condition = Some(expected.map_or_else(absent_condition, rev_condition));
        let tid = self.table_id()?;
        let payload = serde_json::to_string(rec).map_err(Error::backend)?;
        let rev = ChunkId::from_bytes(payload.as_bytes()).0.to_vec();
        let item = BTreeMap::from([
            ("pk".to_owned(), AttributeValue::S(PK_SCIM_TOKEN.to_owned())),
            ("sk".to_owned(), AttributeValue::S(key.to_owned())),
            ("payload".to_owned(), AttributeValue::S(payload)),
            ("rev".to_owned(), AttributeValue::B(rev)),
        ]);
        self.put_item(tid, item, condition)
    }

    #[cfg(any(feature = "scim-admin", test))]
    fn get_row<R: serde::de::DeserializeOwned>(
        &self,
        kind: &str,
        id: &str,
    ) -> Result<Option<(R, Option<Vec<u8>>)>> {
        let Some(tid) = self.resolve_table_id_for_read()? else {
            return Ok(None);
        };
        let pk = format!("{kind}#{SCIM_TENANT}#{id}");
        let Some(item) = self.get_item(tid, &pk, SK_META)? else {
            return Ok(None);
        };
        Ok(Some((decode_payload(&item)?, extract_rev(&item))))
    }

    fn get_item(&self, table_id: TableId, pk: &str, sk: &str) -> Result<Option<Item>> {
        Ok(self
            .tables
            .tables()
            .get_item(&GetItemReq {
                table_id,
                key: TableKey {
                    pk: KeyScalar::String(pk.to_owned()),
                    sk: Some(KeyScalar::String(sk.to_owned())),
                },
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            })?
            .item)
    }

    fn put_item(
        &self,
        table_id: TableId,
        item: Item,
        condition: Option<ConditionExpr>,
    ) -> Result<()> {
        let req = PutItemReq {
            table_id,
            item,
            condition,
            return_values: ReturnValues::None,
        };
        req.validate_with_limit(MAX_PLATFORM_ITEM_BYTES)?;
        self.tables.tables().put_item(&req)?;
        Ok(())
    }

    #[cfg(any(feature = "scim-admin", test))]
    fn delete_item(
        &self,
        table_id: TableId,
        pk: &str,
        sk: &str,
        condition: Option<ConditionExpr>,
    ) -> Result<()> {
        self.tables.tables().delete_item(&DeleteItemReq {
            table_id,
            key: TableKey {
                pk: KeyScalar::String(pk.to_owned()),
                sk: Some(KeyScalar::String(sk.to_owned())),
            },
            condition,
            return_values: ReturnValues::None,
        })?;
        Ok(())
    }

    // gsi_kind orders each tenant by entity_sk = tenant#resource-id.
    // Advance by the storage cursor even when a page has no visible records.
    fn visit_kind<R: serde::de::DeserializeOwned, T>(
        &self,
        kind: &str,
        max_items: usize,
        into_record: impl Fn(R) -> Option<T>,
        mut visit: impl FnMut(Vec<T>),
    ) -> Result<()> {
        let Some(tid) = self.resolve_table_id_for_read()? else {
            return Ok(());
        };
        let mut remaining = max_items;
        let mut cursor = None;
        while remaining > 0 {
            let resp = self.tables.tables().query(&QueryReq {
                table_id: tid,
                index_name: Some(GSI_KIND.to_owned()),
                key_condition: KeyCondition {
                    expression: "#gpk = :v".to_owned(),
                    expr_attr_names: BTreeMap::from([(
                        "#gpk".to_owned(),
                        "entity_kind".to_owned(),
                    )]),
                    expr_attr_values: BTreeMap::from([(
                        ":v".to_owned(),
                        AttributeValue::S(kind.to_owned()),
                    )]),
                },
                filter: None,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
                consistent_read: false,
                scan_index_forward: true,
                limit: remaining.min(256),
                exclusive_start_key: cursor,
            })?;
            remaining = remaining.saturating_sub(resp.items.len());
            let mut page = Vec::with_capacity(resp.items.len());
            for item in resp.items {
                if let Some(record) = into_record(decode_payload(&item)?) {
                    page.push(record);
                }
            }
            visit(page);
            if resp.last_evaluated_key.is_none() {
                break;
            }
            cursor = resp.last_evaluated_key;
        }
        Ok(())
    }
}

#[cfg(test)]
mod pagination;
#[cfg(test)]
mod tests;
