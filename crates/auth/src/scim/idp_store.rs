//! Unified `_gamja.idp.directory` platform-table backend for SCIM 2.0 Users, Groups, and Tokens.
//!
//! Shares the exact `_gamja.idp.directory` table and row format with `gamja-id`'s
//! `DirectoryService`:
//! - Users: `pk = "USER#root#{id}"`, `sk = "META"`, `entity_kind = "USER"`, `entity_sk = "root#{id}"`,
//!   optional `gsi_email_pk = "root#{email_lower}"`, JSON `payload` compatible with `UserRecord`.
//! - Groups: `pk = "GROUP#root#{id}"`, `sk = "META"`, `entity_kind = "GROUP"`, `entity_sk = "root#{id}"`,
//!   `gsi_tenant_group_pk = "root#{display_name}"`, JSON `payload` compatible with `GroupRecord`.
//! - SCIM Tokens: `pk = "SCIM_TOKEN"`, `sk = stable slot key`, JSON `payload` (`ScimTokenRecord`).

mod rows;

#[cfg(any(feature = "scim-admin", test))]
use self::rows::IdpGroupRow;
use self::rows::{
    DirectoryState, IdpUserRow, absent_condition, decode_payload, directory_state, extract_rev,
    rev_condition, scim_enrichment_from_user, scim_lookup_pks,
};
pub use self::rows::{
    append_scim_lookup_actions, ensure_scim_lookup_index_ready, next_user_revocation_gen,
    scim_lookup_pks_for, user_row_condition,
};
#[cfg(any(feature = "scim-admin", test))]
use super::types::ScimGroupRecord;
use super::{
    directory::matches_scim_user,
    types::{ScimEnrichment, ScimTokenRecord, ScimUserRecord},
};
use crate::identity::Identity;
#[cfg(any(feature = "scim-admin", test))]
use contracts::table::DeleteItemReq;
use contracts::table::{
    AttributeValue, ConditionExpr, GetItemReq, Item, KeyCondition, KeyScalar,
    MAX_PLATFORM_ITEM_BYTES, PlatformTableClient, PutItemReq, QueryReq, ReturnValues, TableId,
    TableKey, TransactWriteAction, TransactWriteReq, platform_specs::idp_directory_spec,
};
use model::{ChunkId, Error, Result};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};

const SCIM_TENANT: &str = "root";
const SK_META: &str = "META";
const PK_SCIM_TOKEN: &str = "SCIM_TOKEN";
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

    fn get_user_row(&self, id: &str) -> Result<Option<(IdpUserRow, String)>> {
        let Some(tid) = self.resolve_table_id_for_read()? else {
            return Ok(None);
        };
        let pk = contracts::directory::primary_key("USER", SCIM_TENANT, id);
        let Some(item) = self.get_item(tid, &pk, SK_META)? else {
            return Ok(None);
        };
        let Some(AttributeValue::S(payload)) = item.get("payload") else {
            return Err(Error::Corruption("missing user payload".into()));
        };
        Ok(Some((decode_payload(&item)?, payload.clone())))
    }

    pub(crate) fn get_user(&self, id: &str) -> Result<Option<(ScimUserRecord, String)>> {
        Ok(self
            .get_user_row(id)?
            .map(|(row, raw)| (row.into_scim(), raw)))
    }

    pub(crate) fn list_users(&self, max_items: usize) -> Result<Vec<ScimUserRecord>> {
        let mut users = Vec::new();
        self.visit_users(max_items, |page| users.extend(page))?;
        Ok(users)
    }

    pub(in crate::scim) fn visit_users(
        &self,
        limit: usize,
        visit: impl FnMut(Vec<ScimUserRecord>),
    ) -> Result<()> {
        self.visit_kind(
            KIND_USER,
            limit,
            |r: IdpUserRow| (r.tenant == SCIM_TENANT).then(|| r.into_scim()),
            visit,
        )
    }

    #[cfg(any(feature = "scim-admin", test))]
    pub(in crate::scim) fn create_user(
        &self,
        user_name: &str,
        quota: u64,
        build: impl FnOnce() -> Result<ScimUserRecord>,
    ) -> Result<Option<ScimUserRecord>> {
        create_record(
            self.list_users(4096)?,
            |u| u.user_name == user_name,
            quota,
            build,
            |user| self.put_user_row(&IdpUserRow::from_scim(user, None)?, None),
        )
    }

    pub(crate) fn update_user(&self, user: &ScimUserRecord, expected_payload: &str) -> Result<()> {
        let (existing, raw) = self.get_user_row(&user.id)?.ok_or(Error::NotFound)?;
        if raw != expected_payload {
            return Err(Error::Conflict("concurrent user update conflict".into()));
        }
        let row = IdpUserRow::from_scim(user, Some(existing.clone()))?;
        self.put_user_row(&row, Some((&existing, &raw)))
    }

    #[cfg(any(feature = "scim-admin", test))]
    pub(crate) fn delete_user(&self, id: &str, expected_payload: &str) -> Result<()> {
        let tid = self.table_id()?;
        let (existing, raw) = self.get_user_row(id)?.ok_or(Error::NotFound)?;
        if raw != expected_payload {
            return Err(Error::Conflict("concurrent user delete conflict".into()));
        }
        let pk = contracts::directory::primary_key("USER", SCIM_TENANT, id);
        let mut actions = vec![Arc::new(TransactWriteAction::Delete {
            table_id: tid,
            key: TableKey {
                pk: KeyScalar::String(pk),
                sk: Some(KeyScalar::String(SK_META.to_owned())),
            },
            condition: Some(user_row_condition(Some(&raw))),
        })];
        append_scim_lookup_actions(
            tid,
            &existing.user_id,
            &BTreeSet::new(),
            &scim_lookup_pks(&existing),
            &mut actions,
        )?;
        self.tables.tables().transact_write(&TransactWriteReq {
            client_request_token: None,
            items: actions,
        })?;
        Ok(())
    }

    fn put_user_row(&self, row: &IdpUserRow, prev: Option<(&IdpUserRow, &str)>) -> Result<()> {
        let tid = self.table_id()?;
        let condition = Some(user_row_condition(prev.map(|(_, raw)| raw)));
        let payload = serde_json::to_string(row).map_err(Error::backend)?;
        let pk = contracts::directory::primary_key("USER", &row.tenant, &row.user_id);
        let mut item = BTreeMap::from([
            ("pk".to_owned(), AttributeValue::S(pk)),
            ("sk".to_owned(), AttributeValue::S(SK_META.to_owned())),
            (
                "entity_kind".to_owned(),
                AttributeValue::S(KIND_USER.to_owned()),
            ),
            (
                "entity_sk".to_owned(),
                AttributeValue::S(contracts::directory::index_key(&row.tenant, &row.user_id)),
            ),
            ("payload".to_owned(), AttributeValue::S(payload)),
        ]);
        if !row.email.is_empty() {
            item.insert(
                "gsi_email_pk".to_owned(),
                AttributeValue::S(contracts::directory::index_key(&row.tenant, &row.email)),
            );
        }
        PutItemReq {
            table_id: tid,
            item: item.clone(),
            condition: condition.clone(),
            return_values: ReturnValues::None,
        }
        .validate_with_limit(MAX_PLATFORM_ITEM_BYTES)?;

        let old_pks = prev
            .map(|(row, _)| scim_lookup_pks(row))
            .unwrap_or_default();
        let new_pks = scim_lookup_pks(row);
        let mut actions = Vec::with_capacity(1 + new_pks.len() + old_pks.len());
        actions.push(Arc::new(TransactWriteAction::Put {
            table_id: tid,
            item,
            condition,
        }));
        append_scim_lookup_actions(tid, &row.user_id, &new_pks, &old_pks, &mut actions)?;
        self.tables.tables().transact_write(&TransactWriteReq {
            client_request_token: None,
            items: actions,
        })?;
        Ok(())
    }

    /// Strongly consistent (`consistent_read: true`) authoritative user status lookup.
    pub(crate) fn lookup_user_live(&self, identity: &Identity) -> Result<Option<ScimEnrichment>> {
        let inactive_stub = || ScimEnrichment {
            user_id: identity.subject.clone(),
            active: false,
            revocation_gen: 0,
            display_name: None,
            email: None,
            groups: Vec::new(),
            roles: Vec::new(),
        };
        let Some(tid) = self.resolve_table_id_for_read()? else {
            return Ok(identity.tenant.is_some().then(inactive_stub));
        };

        if let Some(tenant) = identity.tenant.as_deref() {
            let pk = contracts::directory::primary_key("USER", tenant, &identity.subject);
            let Some(item) = self.get_item(tid, &pk, SK_META)? else {
                return Ok(Some(inactive_stub()));
            };
            let row: IdpUserRow = decode_payload(&item)?;
            return Ok(Some(scim_enrichment_from_user(&row.into_scim())));
        }

        if directory_state(self.tables.tables().as_ref(), tid)? == DirectoryState::Empty {
            return Ok(None);
        }

        let mut candidate_ids = BTreeSet::new();
        let mut lookup_pks = vec![
            contracts::directory::lookup_external(&identity.subject),
            contracts::directory::lookup_name(&identity.subject),
        ];
        if let Some(email) = identity.email.as_deref().filter(|e| !e.is_empty()) {
            lookup_pks.push(contracts::directory::lookup_email(email));
        }
        for pk in &lookup_pks {
            self.query_pk(tid, pk, usize::MAX, 64, |item| {
                if let Some(AttributeValue::S(uid)) = item.get("sk")
                    && !uid.is_empty()
                {
                    candidate_ids.insert(uid.clone());
                }
                Ok(())
            })?;
        }
        candidate_ids.insert(identity.subject.clone());

        let mut active_match: Option<ScimEnrichment> = None;
        for user_id in candidate_ids {
            let pk = contracts::directory::primary_key("USER", SCIM_TENANT, &user_id);
            let Some(item) = self.get_item(tid, &pk, SK_META)? else {
                continue;
            };
            let row: IdpUserRow = decode_payload(&item)?;
            if row.tenant != SCIM_TENANT {
                continue;
            }
            let rec = row.into_scim();
            if !matches_scim_user(&rec, identity) && rec.id != identity.subject {
                continue;
            }
            let enrichment = scim_enrichment_from_user(&rec);
            if !enrichment.active {
                return Ok(Some(enrichment));
            }
            match &mut active_match {
                Some(best) => {
                    best.revocation_gen = best.revocation_gen.max(enrichment.revocation_gen)
                }
                None => active_match = Some(enrichment),
            }
        }
        Ok(active_match)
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
    pub(in crate::scim) fn create_group(
        &self,
        group: &ScimGroupRecord,
        quota: u64,
    ) -> Result<bool> {
        create_record(
            self.list_groups(512)?,
            |g| g.display_name == group.display_name,
            quota,
            || Ok(()),
            |()| {
                let row = IdpGroupRow::from_scim(group, None);
                self.put_group_row(&group.id, &row, Some(absent_condition()))
            },
        )
        .map(|created| created.is_some())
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
        let pk = contracts::directory::primary_key("GROUP", SCIM_TENANT, id);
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
        let pk = contracts::directory::primary_key("GROUP", &row.tenant, key_id);
        let item = BTreeMap::from([
            ("pk".to_owned(), AttributeValue::S(pk)),
            ("sk".to_owned(), AttributeValue::S(SK_META.to_owned())),
            (
                "entity_kind".to_owned(),
                AttributeValue::S(KIND_GROUP.to_owned()),
            ),
            (
                "entity_sk".to_owned(),
                AttributeValue::S(contracts::directory::index_key(&row.tenant, key_id)),
            ),
            (
                "gsi_tenant_group_pk".to_owned(),
                AttributeValue::S(contracts::directory::index_key(
                    &row.tenant,
                    &row.group_name,
                )),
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
        self.query_pk(tid, PK_SCIM_TOKEN, max_items, 128, |item| {
            let Some(AttributeValue::S(key)) = item.get("sk") else {
                return Err(Error::Corruption("missing SCIM token key".into()));
            };
            out.push(TokenSlot {
                key: key.clone(),
                record: decode_payload(&item)?,
                rev: extract_rev(&item)
                    .ok_or_else(|| Error::Corruption("missing SCIM token revision".into()))?,
            });
            Ok(())
        })?;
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

    fn query_pk(
        &self,
        table_id: TableId,
        pk: &str,
        max_items: usize,
        page_size: usize,
        mut on_item: impl FnMut(Item) -> Result<()>,
    ) -> Result<()> {
        let mut cursor = None;
        let mut seen = 0usize;
        while seen < max_items {
            let resp = self.tables.tables().query(&QueryReq {
                table_id,
                index_name: None,
                key_condition: KeyCondition {
                    expression: "pk = :pk".to_owned(),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::from([(
                        ":pk".to_owned(),
                        AttributeValue::S(pk.to_owned()),
                    )]),
                },
                filter: None,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
                consistent_read: true,
                scan_index_forward: true,
                limit: max_items.saturating_sub(seen).clamp(1, page_size),
                exclusive_start_key: cursor,
            })?;
            for item in resp.items {
                seen += 1;
                on_item(item)?;
            }
            if resp.last_evaluated_key.is_none() {
                break;
            }
            cursor = resp.last_evaluated_key;
        }
        Ok(())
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
        let pk = contracts::directory::primary_key(kind, SCIM_TENANT, id);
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

/// A single listing supplies duplicate and quota checks in order:
/// duplicate (`Ok(None)`) -> build/validate record -> quota -> write (`Ok(Some(record))`).
#[cfg(any(feature = "scim-admin", test))]
fn create_record<T, R>(
    current: Vec<T>,
    duplicate: impl FnMut(&T) -> bool,
    quota: u64,
    build: impl FnOnce() -> Result<R>,
    write: impl FnOnce(&R) -> Result<()>,
) -> Result<Option<R>> {
    if current.iter().any(duplicate) {
        return Ok(None);
    }
    let record = build()?;
    if current.len() as u64 >= quota {
        return Err(Error::resource_exhausted("authority record quota reached"));
    }
    write(&record)?;
    Ok(Some(record))
}

#[cfg(test)]
mod tests;
