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
//! Ownership of an external identity, one rule for live use, cache and removal:
//! - A credential carries the server's mark: one directory id, or independent. A managed one needs
//!   exactly that live row. Only the mark, or tenant `root` with the id as subject, proves ownership.
//! - Without a tenant, rows match by id, external id, user name or e-mail. Rows carry no issuer, so
//!   the same name or e-mail from another provider counts as the same person. Such a match can only
//!   block: it deletes nothing, and two different rows refuse.
//! - Removed and released identifiers stay in the history. They refuse every stored credential
//!   without a managed mark, whatever rows exist; only a new sign-in is bound to the present row.
//!   A managed mark is refused when its id was removed above the generation it was bound at.
//! - A matching row can only block a stored independent credential, never lend to it: a suspended
//!   row, a moved generation or an origin that is not live refuses. A live origin is a configured
//!   primary OIDC or SAML issuer; workload issuers have no registration for this yet.
//! - Independent means a local identity kind, or a sign-in found in neither directory nor history.
//! - A derived credential keeps the mark of the one it comes from, or its lack of one.

mod rows;

pub(super) use self::rows::HistoryKey;
use self::rows::{
    DirectoryState, HISTORY_PK, absent_condition, decode_payload, directory_state, extract_rev,
    number_condition, rev_condition, scim_enrichment_from_user, scim_lookup_pks,
    user_row_from_scim, user_row_into_scim,
};
pub use self::rows::{
    append_scim_lookup_actions, append_user_history, ensure_scim_lookup_index_ready,
    next_user_revocation_gen, scim_lookup_pks_for, user_row_condition,
};
#[cfg(feature = "scim-admin")]
use self::rows::{group_row_from_scim, group_row_into_scim};
use self::rows::{history_floor, record_user_history, scoped_identifiers};
#[cfg(feature = "scim-admin")]
use super::types::ScimGroupRecord;
use super::{
    directory::matches_scim_user,
    types::{ScimEnrichment, ScimTokenRecord, ScimUserRecord},
};
#[cfg(feature = "scim-admin")]
use crate::identity::IdentityProvider;
use crate::identity::{DirectoryMark, Identity};
#[cfg(feature = "scim-admin")]
use contracts::directory::GroupRow;
use contracts::directory::UserRow;
#[cfg(feature = "scim-admin")]
use contracts::table::DeleteItemReq;
use contracts::table::{
    AttributeValue, ConditionExpr, GetItemReq, Item, KeyCondition, MAX_PLATFORM_ITEM_BYTES,
    PlatformTableClient, PutItemReq, QueryReq, ReturnValues, TableId, TransactWriteAction,
    TransactWriteReq, platform_specs::idp_directory_spec,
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
#[cfg(feature = "scim-admin")]
const KIND_GROUP: &str = "GROUP";
/// History identifiers per allowed user. Admission reserves them, so a removal never needs room.
const HISTORY_PER_USER: u64 = 32;
const HISTORY_USED: &str = "used";

#[cfg(feature = "scim-admin")]
impl Identity {
    /// Proof that a credential belongs to the directory id: the server's mark, or the exact
    /// directory tenant and subject. A name or e-mail match is never proof.
    pub(crate) fn proven_owned_by(&self, id: &str) -> bool {
        !self.is_local_idp_client()
            && self.provider != IdentityProvider::Local
            && (matches!(&self.directory, Some(DirectoryMark::Managed { id: own, .. }) if own == id)
                || (self.tenant.as_deref() == Some(SCIM_TENANT) && self.subject == id))
    }
}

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

    fn get_user_row(&self, id: &str) -> Result<Option<(UserRow<String>, String)>> {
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
            .map(|(row, raw)| (user_row_into_scim(row), raw)))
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
            |r: UserRow<String>| (r.tenant == SCIM_TENANT).then(|| user_row_into_scim(r)),
            visit,
        )
    }

    #[cfg(feature = "scim-admin")]
    pub(in crate::scim) fn create_user(
        &self,
        history: &HistoryKey,
        user_name: &str,
        quota: u64,
        build: impl FnOnce() -> Result<ScimUserRecord>,
    ) -> Result<Option<ScimUserRecord>> {
        create_record(
            self.list_users(4096)?,
            |u| u.user_name == user_name,
            quota,
            build,
            |user| {
                let row = user_row_from_scim(user, None)?;
                self.put_user_row(history, row, None, Some(quota))
                    .map(|_| ())
            },
        )
    }

    /// Reserve history room for identifiers a row newly takes, atomically with the row write.
    /// The counter only grows: each identifier is either reserved for a live row or recorded.
    fn reserve(
        &self,
        history: &HistoryKey,
        taken: &BTreeSet<String>,
        max_users: u64,
        actions: &mut Vec<Arc<TransactWriteAction>>,
    ) -> Result<()> {
        let tid = self.table_id()?;
        let tables = self.tables.tables();
        let mut need = 0u64;
        for id in taken {
            let one = BTreeSet::from([id.clone()]);
            need += u64::from(history_floor(tables.as_ref(), tid, history, &one)?.is_none());
        }
        if need == 0 {
            return Ok(());
        }
        let previous = match self.get_item(tid, HISTORY_PK, HISTORY_USED)? {
            None => None,
            Some(item) => match item.get("used") {
                Some(AttributeValue::S(v)) => Some(
                    v.parse::<u64>()
                        .map_err(|_| Error::corruption("invalid directory history counter"))?,
                ),
                _ => return Err(Error::corruption("invalid directory history counter")),
            },
        };
        // The first reservation counts the users and records that already exist.
        let held = match previous {
            Some(used) => used,
            None => {
                let mut used = 0u64;
                self.query_pk(tid, HISTORY_PK, usize::MAX, 256, |_| {
                    used += 1;
                    Ok(())
                })?;
                for user in self.list_users(4096)? {
                    used += scoped_identifiers(
                        SCIM_TENANT,
                        &user.id,
                        user.external_id.as_deref(),
                        Some(&user.user_name),
                        user.email.as_deref().unwrap_or_default(),
                    )
                    .len() as u64;
                }
                used
            }
        };
        let (used, cap) = (
            held.saturating_add(need),
            max_users.saturating_mul(HISTORY_PER_USER),
        );
        if used > cap {
            return Err(Error::ResourceExhausted(
                "SCIM identity history capacity reached".into(),
            ));
        }
        if used > cap - cap / 10 {
            let message = format!(
                "scim identity history is above 90 percent of capacity: used={used} cap={cap}"
            );
            model::log::warn("auth", &message, &[]);
        }
        actions.push(Arc::new(TransactWriteAction::Put {
            table_id: tid,
            item: BTreeMap::from([
                ("pk".to_owned(), AttributeValue::S(HISTORY_PK.to_owned())),
                ("sk".to_owned(), AttributeValue::S(HISTORY_USED.to_owned())),
                ("used".to_owned(), AttributeValue::S(used.to_string())),
            ]),
            condition: Some(match previous {
                None => absent_condition(),
                Some(old) => number_condition("used", old),
            }),
        }));
        Ok(())
    }

    pub(crate) fn update_user(
        &self,
        history: &HistoryKey,
        user: &ScimUserRecord,
        expected_payload: &str,
        max_users: u64,
    ) -> Result<()> {
        let (existing, raw) = self.get_user_row(&user.id)?.ok_or(Error::NotFound)?;
        if raw != expected_payload {
            return Err(Error::Conflict("concurrent user update conflict".into()));
        }
        let row = user_row_from_scim(user, Some(existing.clone()))?;
        self.put_user_row(history, row, Some((&existing, &raw)), Some(max_users))
            .map(|_| ())
    }

    /// First step of a removal: block the row and record its identifiers in one transaction.
    /// Returns the blocked user and payload, or `None` when no row is left.
    #[cfg(feature = "scim-admin")]
    pub(crate) fn block_for_removal(
        &self,
        history: &HistoryKey,
        id: &str,
        now: u64,
    ) -> Result<Option<(ScimUserRecord, String)>> {
        let Some((existing, raw)) = self.get_user_row(id)? else {
            return Ok(None);
        };
        let mut user = user_row_into_scim(existing.clone());
        user.active = false;
        user.updated_at = now;
        let row = user_row_from_scim(&user, Some(existing.clone()))?;
        let payload = self.put_user_row(history, row, Some((&existing, &raw)), None)?;
        Ok(Some((user, payload)))
    }

    #[cfg(feature = "scim-admin")]
    pub(crate) fn delete_user(&self, id: &str, expected_payload: &str) -> Result<()> {
        let tid = self.table_id()?;
        let (existing, raw) = self.get_user_row(id)?.ok_or(Error::NotFound)?;
        if raw != expected_payload {
            return Err(Error::Conflict("concurrent user delete conflict".into()));
        }
        let pk = contracts::directory::primary_key("USER", SCIM_TENANT, id);
        let mut actions = vec![Arc::new(TransactWriteAction::Delete {
            table_id: tid,
            key: crate::table_store::kv_key(pk, SK_META),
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

    /// Writes a row and its history. `quota` charges newly taken identifiers against the history
    /// capacity; `None` is the first step of a removal, which never needs room. Writes that only
    /// lost a race for the shared counter or a history record are tried again; a changed row and a
    /// pending removal answer at once.
    fn put_user_row(
        &self,
        history: &HistoryKey,
        row: UserRow<String>,
        prev: Option<(&UserRow<String>, &str)>,
        quota: Option<u64>,
    ) -> Result<String> {
        for _ in 0..16 {
            if let Some(payload) = self.write_user_row(history, row.clone(), prev, quota)? {
                return Ok(payload);
            }
        }
        Err(Error::Conflict("concurrent directory write".into()))
    }

    /// `None` when the transaction was refused although the row is still the one that was read.
    fn write_user_row(
        &self,
        history: &HistoryKey,
        mut row: UserRow<String>,
        prev: Option<(&UserRow<String>, &str)>,
        quota: Option<u64>,
    ) -> Result<Option<String>> {
        let tid = self.table_id()?;
        let tables = self.tables.tables();
        let mut records = Vec::new();
        let taken = record_user_history(
            tables.as_ref(),
            tid,
            history,
            prev.map(|(row, _)| row),
            &mut row,
            quota.is_none(),
            &mut records,
        )?;
        let row = &row;
        let condition = Some(user_row_condition(prev.map(|(_, raw)| raw)));
        let payload = serde_json::to_string(row).map_err(Error::backend)?;
        let pk = contracts::directory::primary_key("USER", &row.tenant, &row.user_id);
        let mut item = BTreeMap::from([
            ("pk".to_owned(), AttributeValue::S(pk.clone())),
            ("sk".to_owned(), AttributeValue::S(SK_META.to_owned())),
            (
                "entity_kind".to_owned(),
                AttributeValue::S(KIND_USER.to_owned()),
            ),
            (
                "entity_sk".to_owned(),
                AttributeValue::S(contracts::directory::index_key(&row.tenant, &row.user_id)),
            ),
            ("payload".to_owned(), AttributeValue::S(payload.clone())),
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
        actions.append(&mut records);
        // A removal records what was reserved at admission, so capacity never stops it.
        if let Some(max_users) = quota {
            self.reserve(history, &taken, max_users, &mut actions)?;
        }
        match tables.transact_write(&TransactWriteReq {
            client_request_token: None,
            items: actions,
        }) {
            Ok(_) => Ok(Some(payload)),
            Err(Error::Conflict(message)) => {
                let stored = self.get_item(tid, &pk, SK_META)?;
                let stored = stored.as_ref().and_then(|item| item.get("payload"));
                let read = prev.map(|(_, raw)| AttributeValue::S(raw.to_owned()));
                if stored == read.as_ref() {
                    Ok(None)
                } else {
                    Err(Error::Conflict(message))
                }
            }
            Err(error) => Err(error),
        }
    }

    /// Strongly consistent (`consistent_read: true`) authoritative user status lookup.
    /// `origin_live`: the identity's issuer is a configured primary provider.
    pub(crate) fn lookup_user_live(
        &self,
        history: &HistoryKey,
        identity: &Identity,
        sign_in: bool,
        origin_live: bool,
    ) -> Result<Option<ScimEnrichment>> {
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

        // A mark names one directory id; nothing else can stand in for it.
        let marked = match &identity.directory {
            Some(DirectoryMark::Managed { id, .. }) => Some(id.as_str()),
            _ => None,
        };
        let mut lookup_pks = vec![
            contracts::directory::lookup_external(&identity.subject),
            contracts::directory::lookup_name(&identity.subject),
        ];
        if let Some(email) = identity.email.as_deref().filter(|e| !e.is_empty()) {
            lookup_pks.push(contracts::directory::lookup_email(email));
        }
        let own = |id: &str| contracts::directory::primary_key("USER", SCIM_TENANT, id);
        let ids = lookup_pks
            .iter()
            .cloned()
            .chain([own(&identity.subject)])
            .collect();
        let floor = |ids: &BTreeSet<String>| {
            history_floor(self.tables.tables().as_ref(), tid, history, ids)
        };
        let recorded = || floor(&ids).map(|floor| floor.is_some());
        // The one history rule: a stored credential never passes to whoever holds an identifier or
        // an id now. A managed one is from before a removal of its id when the floor of that id is
        // above its generation; any other one as soon as one of its identifiers is recorded. Other
        // tenants have no history.
        let new_sign_in = sign_in && identity.directory.is_none();
        let root = identity.tenant.as_deref().is_none_or(|t| t == SCIM_TENANT);
        let outlived = root
            && match &identity.directory {
                Some(DirectoryMark::Managed { id, generation }) => {
                    floor(&BTreeSet::from([own(id)]))? > Some(*generation)
                }
                _ => !new_sign_in && recorded()?,
            };
        if outlived {
            return Ok(Some(inactive_stub()));
        }
        if let Some(tenant) = identity.tenant.as_deref() {
            if marked.is_some_and(|id| id != identity.subject) {
                return Ok(Some(inactive_stub()));
            }
            let pk = contracts::directory::primary_key("USER", tenant, &identity.subject);
            let Some(item) = self.get_item(tid, &pk, SK_META)? else {
                return Ok(Some(inactive_stub()));
            };
            let row: UserRow<String> = decode_payload(&item)?;
            return Ok(Some(scim_enrichment_from_user(&user_row_into_scim(row))));
        }

        if let Some(id) = marked {
            let pk = contracts::directory::primary_key("USER", SCIM_TENANT, id);
            let Some(item) = self.get_item(tid, &pk, SK_META)? else {
                return Ok(Some(inactive_stub()));
            };
            let row: UserRow<String> = decode_payload(&item)?;
            let owner = scim_enrichment_from_user(&user_row_into_scim(row));
            return Ok(Some(owner));
        }
        if directory_state(self.tables.tables().as_ref(), tid)? == DirectoryState::Empty {
            return Ok(None);
        }

        let mut candidate_ids = BTreeSet::new();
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

        let mut owners = Vec::new();
        for user_id in candidate_ids {
            let pk = contracts::directory::primary_key("USER", SCIM_TENANT, &user_id);
            let Some(item) = self.get_item(tid, &pk, SK_META)? else {
                continue;
            };
            let row: UserRow<String> = decode_payload(&item)?;
            if row.tenant != SCIM_TENANT {
                continue;
            }
            let rec = user_row_into_scim(row);
            if matches_scim_user(&rec, identity) || rec.id == identity.subject {
                owners.push(scim_enrichment_from_user(&rec));
            }
        }
        // Two rows are no owner. No row is independent only without history.
        if owners.len() > 1 {
            return Ok(Some(inactive_stub()));
        }
        match owners.pop() {
            None if new_sign_in => Ok(recorded()?.then(inactive_stub)),
            None => Ok(None),
            Some(owner) if identity.directory.is_none() => Ok(Some(owner)),
            // Independent stays independent. A generation above zero means the row moved
            // since any sign-in that could have found no row.
            Some(owner) if owner.active && owner.revocation_gen == 0 && origin_live => Ok(None),
            Some(_) => Ok(Some(inactive_stub())),
        }
    }

    #[cfg(feature = "scim-admin")]
    pub(crate) fn get_group(&self, id: &str) -> Result<Option<(ScimGroupRecord, Option<Vec<u8>>)>> {
        let Some((row, rev)) = self.get_row::<GroupRow>(KIND_GROUP, id)? else {
            return Ok(None);
        };
        Ok(Some((group_row_into_scim(row), rev)))
    }

    #[cfg(feature = "scim-admin")]
    pub(crate) fn list_groups(&self, max_items: usize) -> Result<Vec<ScimGroupRecord>> {
        let mut groups = Vec::new();
        self.visit_groups(max_items, |page| groups.extend(page))?;
        Ok(groups)
    }

    #[cfg(feature = "scim-admin")]
    pub(in crate::scim) fn visit_groups(
        &self,
        limit: usize,
        visit: impl FnMut(Vec<ScimGroupRecord>),
    ) -> Result<()> {
        self.visit_kind(
            KIND_GROUP,
            limit,
            |r: GroupRow| (r.tenant == SCIM_TENANT).then(|| group_row_into_scim(r)),
            visit,
        )
    }

    #[cfg(feature = "scim-admin")]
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
                let row = group_row_from_scim(group, None);
                self.put_group_row(&group.id, &row, Some(absent_condition()))
            },
        )
        .map(|created| created.is_some())
    }

    #[cfg(feature = "scim-admin")]
    pub(crate) fn update_group(
        &self,
        group: &ScimGroupRecord,
        expected_rev: Option<&[u8]>,
    ) -> Result<()> {
        let existing = self.get_row(KIND_GROUP, &group.id)?.map(|(r, _)| r);
        let row = group_row_from_scim(group, existing);
        self.put_group_row(&group.id, &row, expected_rev.map(rev_condition))
    }

    #[cfg(feature = "scim-admin")]
    pub(crate) fn delete_group(&self, id: &str, expected_rev: Option<&[u8]>) -> Result<()> {
        let tid = self.table_id()?;
        let pk = contracts::directory::primary_key("GROUP", SCIM_TENANT, id);
        self.delete_item(tid, &pk, SK_META, expected_rev.map(rev_condition))
    }

    #[cfg(feature = "scim-admin")]
    fn put_group_row(
        &self,
        key_id: &str,
        row: &GroupRow,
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

    #[cfg(feature = "scim-admin")]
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
                    key: crate::table_store::kv_key(PK_SCIM_TOKEN, &slot.key),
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
                selection: Default::default(),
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

    #[cfg(feature = "scim-admin")]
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
                key: crate::table_store::kv_key(pk, sk),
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

    #[cfg(feature = "scim-admin")]
    fn delete_item(
        &self,
        table_id: TableId,
        pk: &str,
        sk: &str,
        condition: Option<ConditionExpr>,
    ) -> Result<()> {
        self.tables.tables().delete_item(&DeleteItemReq {
            table_id,
            key: crate::table_store::kv_key(pk, sk),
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
                selection: Default::default(),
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
#[cfg(feature = "scim-admin")]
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
