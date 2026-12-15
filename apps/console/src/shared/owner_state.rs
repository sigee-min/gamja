//! Canonical owner-persistence port (`_gamja.console.owners`) shared by the User Portal
//! (`UserOpsService` ACLs) and the Admin Console (resource registration).

#[cfg(test)]
use crate::shared::controller_unavailable;
#[cfg(feature = "user")]
use crate::user_volumes_hooks::VolumeOwnerMeta;
use contracts::table::{
    AttributeValue, Item, KeyScalar, PlatformTableClient, TableKey,
    platform_specs::console_owners_spec,
};
use contracts::table::{KeyCondition, MAX_QUERY_LIMIT, QueryReq};
#[cfg(feature = "user")]
use contracts::{
    branch::OrphanHold,
    table::{DeleteItemReq, PutItemReq, ReturnValues},
};
use contracts::{
    branch::{BranchId, LegacyObservation},
    table::{ConditionExpr, GetItemReq, TransactWriteAction, TransactWriteReq},
};
use model::Error;
use model::Result;
use std::collections::BTreeMap;
pub(crate) struct OwnerPage {
    pub rows: Vec<Result<(String, Vec<u8>)>>,
    pub next: Option<TableKey>,
}

#[cfg(feature = "user")]
const KIND_TABLE_OWNER: &str = "table";

#[cfg(feature = "user")]
const KIND_VOLUME_OWNER: &str = "volume";
const DELETE_INTENTS: &str = "branch_delete_intent_v1";
const KIND_LEGACY_BRANCH_OWNER: &str = "branch";
#[cfg(feature = "user")]
const KIND_BRANCH_OWNER_MIGRATION: &str = "branch_owner_migration";
#[cfg(feature = "user")]
const QUALIFIED_INVENTORY: &[u8] = b"v1:rows,frames,stacks";
#[cfg(feature = "user")]
const BRANCH_OWNER_MIGRATION_MARKER_ID: &str = "qualified_owner_v1_done";
#[cfg(feature = "user")]
const MAX_OWNER_SCAN_PAGES: usize = 32;

#[cfg(feature = "user")]
const RETIREMENTS: &str = "branch_retirement_v1";

#[cfg(feature = "user")]
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RetirementState {
    Pending,
    Consumed,
    Released,
}

#[cfg(feature = "user")]
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq)]
pub(crate) struct Retirement {
    pub hold: OrphanHold,
    pub state: RetirementState,
}

#[cfg(feature = "user")]
impl Retirement {
    pub fn decode(id: &str, raw: &[u8]) -> Result<Self> {
        let receipt: Self = serde_json::from_slice(raw).map_err(Error::backend)?;
        receipt.hold.validate()?;
        if receipt.hold.observation.id.as_str() != id {
            return Err(Error::corruption("wrong retirement key"));
        }
        Ok(receipt)
    }
    fn bytes(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(self).map_err(Error::backend)
    }
}

/// Persistence port for table/branch/volume ownership metadata.
///
/// Never stores standalone block volumes or snapshots; real volumes and COW snapshots
/// live exclusively in `gamja-agent`'s `pool::block` and `BranchStore`.
pub(crate) trait OwnerStateBackend: Send + Sync {
    #[cfg(all(test, feature = "user"))]
    fn load_table_owners(&self) -> Result<BTreeMap<String, String>>;
    #[cfg(feature = "user")]
    fn save_table_owner(&self, table: &str, owner: &str) -> Result<()>;
    #[cfg(feature = "user")]
    fn remove_table_owner(&self, table: &str) -> Result<()>;
    #[cfg(feature = "user")]
    fn load_volume_meta(&self) -> Result<BTreeMap<String, VolumeOwnerMeta>>;
    #[cfg(feature = "user")]
    fn find_volume_meta(&self, volume_id: &str) -> Result<Option<VolumeOwnerMeta>>;
    #[cfg(all(test, feature = "user"))]
    fn save_volume_meta(&self, volume_id: &str, meta: &VolumeOwnerMeta) -> Result<()>;
    /// Migration-only reader of legacy `_gamja.console.owners` `"branch"` rows (raw bytes so
    /// non-UTF-8 or non-canonical values fail closed in `BranchOwner::parse`).
    #[cfg(all(test, feature = "user"))]
    fn load_legacy_branch_owners(&self) -> Result<BTreeMap<String, Vec<u8>>>;
    /// Evidence for retiring this exact legacy value, never authority to delete a branch.
    fn record_branch_delete(&self, id: &BranchId) -> Result<()>;
    fn legacy_branch_page(&self, cursor: Option<TableKey>) -> Result<OwnerPage>;
    /// Inspect a retained row in migration tests.
    #[cfg(all(any(test, feature = "test-support"), feature = "user"))]
    fn find_legacy_branch_owner(&self, branch_id: &str) -> Result<Option<Vec<u8>>>;
    #[cfg(all(any(test, feature = "test-support"), feature = "user"))]
    fn save_legacy_branch_owner(&self, branch_id: &str, raw_owner: &[u8]) -> Result<()>;
    /// Returns `true` once the one-shot legacy branch owner migration marker has been persisted.
    #[cfg(feature = "user")]
    fn branch_owner_migration_done(&self) -> Result<bool>;
    #[cfg(feature = "user")]
    fn certify_branch_owners(&self) -> Result<()>;
    #[cfg(feature = "user")]
    fn retirement_page(&self, cursor: Option<TableKey>) -> Result<OwnerPage>;
    #[cfg(feature = "user")]
    fn consume_legacy_row(
        &self,
        _: &OrphanHold,
        _: &[u8],
        _: &dyn Fn() -> Result<()>,
    ) -> Result<()> {
        Err(Error::FeatureNotActive)
    }
    #[cfg(feature = "user")]
    fn confirm_release(&self, _: &OrphanHold) -> Result<()> {
        Err(Error::FeatureNotActive)
    }
}

/// Durable `_gamja.console.owners`-backed User Space metadata backend.
pub(crate) struct TableOwnerStateBackend {
    tables: PlatformTableClient,
}

impl TableOwnerStateBackend {
    /// Migration only. Normal Auto-RAG routes never access this partition.
    #[cfg(feature = "user")]
    pub(crate) fn legacy_rag_rows(&self) -> Result<BTreeMap<String, String>> {
        let mut owners = BTreeMap::new();
        let mut cursor = None;
        for _ in 0..MAX_OWNER_SCAN_PAGES {
            let page = self.record_page("autorag", cursor)?;
            for row in page.rows {
                let (id, raw) = row?;
                contracts::auto_rag::validate_free_form_policy_id(&id)?;
                let owner = String::from_utf8(raw)
                    .map_err(|_| Error::corruption("invalid Auto-RAG owner"))?;
                if owners.insert(id, owner).is_some() {
                    return Err(Error::conflict("duplicate Auto-RAG owner"));
                }
            }
            cursor = page.next;
            if cursor.is_none() {
                return Ok(owners);
            }
        }
        Err(Error::ResourceExhausted(
            "incomplete Auto-RAG owner migration scan".into(),
        ))
    }

    #[cfg(feature = "user")]
    pub(crate) fn retire_rag_row(&self, id: &str) -> Result<()> {
        self.delete_record("autorag", id)
    }

    #[cfg(all(test, feature = "user"))]
    pub(crate) fn seed_rag_row(&self, id: &str, owner: &str) -> Result<()> {
        self.put_record("autorag", id, owner.as_bytes())
    }

    pub(crate) fn new(tables: PlatformTableClient) -> Self {
        Self { tables }
    }

    fn key(kind: &str, resource_id: &str) -> TableKey {
        TableKey {
            pk: KeyScalar::String(kind.to_owned()),
            sk: Some(KeyScalar::String(resource_id.to_owned())),
        }
    }

    fn record(kind: &str, id: &str, bytes: Vec<u8>) -> Item {
        Item::from([
            ("resource_kind".into(), AttributeValue::S(kind.into())),
            ("resource_id".into(), AttributeValue::S(id.into())),
            ("val".into(), AttributeValue::B(bytes)),
        ])
    }

    #[cfg(feature = "user")]
    fn ticket(&self, id: &str) -> Result<Option<Retirement>> {
        self.get_record(RETIREMENTS, id)?
            .map(|item| Retirement::decode(id, &Self::record_value(item)?))
            .transpose()
    }

    fn absent_or_matches(value: Vec<u8>) -> ConditionExpr {
        let mut guard = Self::matches_value(value);
        guard
            .expression
            .insert_str(0, "attribute_not_exists(resource_id) OR ");
        guard
    }

    fn matches_value(value: Vec<u8>) -> ConditionExpr {
        ConditionExpr {
            expression: "val = :observed".into(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::from([(":observed".into(), AttributeValue::B(value))]),
        }
    }

    #[cfg(feature = "user")]
    fn put_record(&self, kind: &str, resource_id: &str, bytes: &[u8]) -> Result<()> {
        let table_id = self.tables.ensure_table(&console_owners_spec())?;
        let item = Self::record(kind, resource_id, bytes.to_vec());
        self.tables.tables().put_item(&PutItemReq {
            table_id,
            item,
            condition: None,
            return_values: ReturnValues::None,
        })?;
        Ok(())
    }

    #[cfg(feature = "user")]
    fn delete_record(&self, kind: &str, resource_id: &str) -> Result<()> {
        let table_id = self.tables.ensure_table(&console_owners_spec())?;
        self.tables.tables().delete_item(&DeleteItemReq {
            table_id,
            key: Self::key(kind, resource_id),
            condition: None,
            return_values: ReturnValues::None,
        })?;
        Ok(())
    }

    fn get_record(&self, kind: &str, resource_id: &str) -> Result<Option<Item>> {
        let table_id = self.tables.ensure_table(&console_owners_spec())?;
        let resp = self.tables.tables().get_item(&GetItemReq {
            table_id,
            key: Self::key(kind, resource_id),
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })?;
        Ok(resp.item)
    }

    fn record_value(mut item: Item) -> Result<Vec<u8>> {
        match item.remove("val") {
            Some(AttributeValue::B(raw)) => Ok(raw),
            _ => Err(Error::corruption("missing or invalid owner value")),
        }
    }

    fn record_page(&self, kind: &str, cursor: Option<TableKey>) -> Result<OwnerPage> {
        let table_id = self.tables.ensure_table(&console_owners_spec())?;
        let request = QueryReq {
            table_id,
            index_name: None,
            key_condition: KeyCondition {
                expression: "resource_kind = :k".to_owned(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([(
                    ":k".to_owned(),
                    AttributeValue::S(kind.to_owned()),
                )]),
            },
            filter: None,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            scan_index_forward: true,
            consistent_read: true,
            limit: MAX_QUERY_LIMIT,
            exclusive_start_key: cursor,
        };
        let resp = self.tables.tables().query(&request)?;
        if let Some(next) = &resp.last_evaluated_key {
            let Some(KeyScalar::String(id)) = &next.sk else {
                return Err(Error::corruption("missing owner continuation sort key"));
            };
            if !matches!(&next.pk, KeyScalar::String(pk) if pk == kind)
                || matches!(request.exclusive_start_key, Some(TableKey { sk: Some(KeyScalar::String(ref previous)), .. }) if previous >= id)
            {
                return Err(Error::corruption("invalid or stalled owner continuation"));
            }
        }

        let rows = resp
            .items
            .into_iter()
            .map(|mut item| {
                let Some(AttributeValue::S(id)) = item.remove("resource_id") else {
                    return Err(Error::corruption("missing or invalid owner resource_id"));
                };
                Ok((id, Self::record_value(item)?))
            })
            .collect();
        Ok(OwnerPage {
            rows,
            next: resp.last_evaluated_key,
        })
    }

    #[cfg(feature = "user")]
    fn list_records(&self, kind: &str) -> Result<Vec<(String, Vec<u8>)>> {
        let mut out = Vec::new();
        let mut cursor = None;
        for _ in 0..MAX_OWNER_SCAN_PAGES {
            let page = self.record_page(kind, cursor)?;
            out.extend(page.rows.into_iter().flatten());
            cursor = page.next;
            if cursor.is_none() {
                return Ok(out);
            }
        }
        Err(Error::ResourceExhausted(
            format!(
                "owner metadata scan for kind '{kind}' exceeded page cap ({MAX_OWNER_SCAN_PAGES})"
            )
            .into(),
        ))
    }

    #[cfg(all(test, feature = "user"))]
    fn load_str_owners(&self, kind: &str) -> Result<BTreeMap<String, String>> {
        let mut map = BTreeMap::new();
        for (sk, raw) in self.list_records(kind)? {
            if let Ok(owner) = String::from_utf8(raw) {
                map.insert(sk, owner);
            }
        }
        Ok(map)
    }
}

impl OwnerStateBackend for TableOwnerStateBackend {
    #[cfg(all(test, feature = "user"))]
    fn load_table_owners(&self) -> Result<BTreeMap<String, String>> {
        self.load_str_owners(KIND_TABLE_OWNER)
    }

    #[cfg(feature = "user")]
    fn save_table_owner(&self, table: &str, owner: &str) -> Result<()> {
        self.put_record(KIND_TABLE_OWNER, table, owner.as_bytes())
    }

    #[cfg(feature = "user")]
    fn remove_table_owner(&self, table: &str) -> Result<()> {
        self.delete_record(KIND_TABLE_OWNER, table)
    }

    #[cfg(feature = "user")]
    fn load_volume_meta(&self) -> Result<BTreeMap<String, VolumeOwnerMeta>> {
        let mut map = BTreeMap::new();
        for (vol_id, raw) in self.list_records(KIND_VOLUME_OWNER)? {
            if let Ok(meta) = serde_json::from_slice::<VolumeOwnerMeta>(&raw) {
                map.insert(vol_id, meta);
            }
        }
        Ok(map)
    }

    #[cfg(feature = "user")]
    fn find_volume_meta(&self, volume_id: &str) -> Result<Option<VolumeOwnerMeta>> {
        let Some(item) = self.get_record(KIND_VOLUME_OWNER, volume_id)? else {
            return Ok(None);
        };
        let Some(AttributeValue::B(raw)) = item.get("val") else {
            return Ok(None);
        };
        Ok(serde_json::from_slice::<VolumeOwnerMeta>(raw).ok())
    }

    #[cfg(all(test, feature = "user"))]
    fn save_volume_meta(&self, volume_id: &str, meta: &VolumeOwnerMeta) -> Result<()> {
        let bytes = serde_json::to_vec(meta).map_err(model::Error::backend)?;
        self.put_record(KIND_VOLUME_OWNER, volume_id, &bytes)
    }

    #[cfg(all(test, feature = "user"))]
    fn load_legacy_branch_owners(&self) -> Result<BTreeMap<String, Vec<u8>>> {
        let mut map = BTreeMap::new();
        for (sk, raw) in self.list_records(KIND_LEGACY_BRANCH_OWNER)? {
            map.insert(sk, raw);
        }
        Ok(map)
    }

    #[cfg(feature = "user")]
    fn retirement_page(&self, cursor: Option<TableKey>) -> Result<OwnerPage> {
        self.record_page(RETIREMENTS, cursor)
    }

    #[cfg(feature = "user")]
    fn consume_legacy_row(
        &self,
        hold: &OrphanHold,
        raw: &[u8],
        revalidate: &dyn Fn() -> Result<()>,
    ) -> Result<()> {
        use RetirementState::*;
        hold.validate()?;
        let id = hold.observation.id.as_str();
        if LegacyObservation::new(hold.observation.id.clone(), raw) != hold.observation {
            return Err(Error::conflict("legacy observation changed"));
        }
        let table_id = self.tables.ensure_table(&console_owners_spec())?;
        let pending = Retirement {
            hold: hold.clone(),
            state: Pending,
        };
        let consumed = Retirement {
            state: Consumed,
            ..pending.clone()
        };
        if self.ticket(id)?.is_none() {
            let result = self.tables.tables().put_item(&PutItemReq {
                table_id,
                item: Self::record(RETIREMENTS, id, pending.bytes()?),
                condition: Some(ConditionExpr {
                    expression: "attribute_not_exists(resource_id)".into(),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::new(),
                }),
                return_values: ReturnValues::None,
            });
            if result.is_err() && self.ticket(id)?.is_none() {
                return result.map(drop);
            }
        }
        let current = self
            .ticket(id)?
            .ok_or_else(|| Error::conflict("missing retirement ticket"))?;
        if current != pending {
            if current.hold == *hold && matches!(current.state, Consumed | Released) {
                return Ok(());
            }
            return Err(Error::conflict("retirement ticket changed"));
        }
        // A takeover may have crossed a placement change since the pending
        // ticket was created. Only the same exclusive hold can authorize the CAS.
        revalidate()?;
        let result = self
            .tables
            .tables()
            .transact_write(&TransactWriteReq::untokenized(vec![
                TransactWriteAction::Delete {
                    table_id,
                    key: Self::key(DELETE_INTENTS, id),
                    condition: Some(Self::absent_or_matches(hold.observation.digest.to_vec())),
                },
                TransactWriteAction::Delete {
                    table_id,
                    key: Self::key(KIND_LEGACY_BRANCH_OWNER, id),
                    condition: Some(Self::matches_value(raw.to_vec())),
                },
                TransactWriteAction::Put {
                    table_id,
                    item: Self::record(RETIREMENTS, id, consumed.bytes()?),
                    condition: Some(Self::matches_value(pending.bytes()?)),
                },
            ]));
        // Neither a timeout nor a missing legacy key proves that our CAS won.
        if self
            .ticket(id)?
            .is_some_and(|t| t.hold == *hold && matches!(t.state, Consumed | Released))
        {
            return Ok(());
        }
        result?;
        Err(Error::outcome_unknown("missing consumption receipt"))
    }

    #[cfg(feature = "user")]
    fn confirm_release(&self, hold: &OrphanHold) -> Result<()> {
        let table_id = self.tables.ensure_table(&console_owners_spec())?;
        let id = hold.observation.id.as_str();
        let consumed = Retirement {
            hold: hold.clone(),
            state: RetirementState::Consumed,
        };
        let released = Retirement {
            state: RetirementState::Released,
            ..consumed.clone()
        };
        let result = self.tables.tables().put_item(&PutItemReq {
            table_id,
            item: Self::record(RETIREMENTS, id, released.bytes()?),
            condition: Some(Self::matches_value(consumed.bytes()?)),
            return_values: ReturnValues::None,
        });
        if result.is_err() && self.ticket(id)?.as_ref() == Some(&released) {
            return Ok(());
        }
        result.map(drop)
    }

    fn record_branch_delete(&self, branch: &BranchId) -> Result<()> {
        let id = branch.as_str();
        let Some(row) = self.get_record(KIND_LEGACY_BRANCH_OWNER, id)? else {
            return Ok(());
        };
        let raw = Self::record_value(row)?;
        let digest = LegacyObservation::new(branch.clone(), &raw).digest.to_vec();
        let table_id = self.tables.ensure_table(&console_owners_spec())?;
        self.tables
            .tables()
            .transact_write(&TransactWriteReq::untokenized(vec![
                TransactWriteAction::ConditionCheck {
                    table_id,
                    key: Self::key(KIND_LEGACY_BRANCH_OWNER, id),
                    condition: Self::matches_value(raw),
                },
                TransactWriteAction::Put {
                    table_id,
                    item: Self::record(DELETE_INTENTS, id, digest.clone()),
                    condition: Some(Self::absent_or_matches(digest)),
                },
            ]))
            .map(drop)
    }

    fn legacy_branch_page(&self, cursor: Option<TableKey>) -> Result<OwnerPage> {
        self.record_page(KIND_LEGACY_BRANCH_OWNER, cursor)
    }

    #[cfg(all(any(test, feature = "test-support"), feature = "user"))]
    fn find_legacy_branch_owner(&self, branch_id: &str) -> Result<Option<Vec<u8>>> {
        self.get_record(KIND_LEGACY_BRANCH_OWNER, branch_id)?
            .map(Self::record_value)
            .transpose()
    }

    #[cfg(all(any(test, feature = "test-support"), feature = "user"))]
    fn save_legacy_branch_owner(&self, branch_id: &str, raw_owner: &[u8]) -> Result<()> {
        self.put_record(KIND_LEGACY_BRANCH_OWNER, branch_id, raw_owner)
    }

    #[cfg(feature = "user")]
    fn branch_owner_migration_done(&self) -> Result<bool> {
        Ok(self
            .get_record(
                KIND_BRANCH_OWNER_MIGRATION,
                BRANCH_OWNER_MIGRATION_MARKER_ID,
            )?
            .map(Self::record_value)
            .transpose()?
            .as_deref()
            == Some(QUALIFIED_INVENTORY))
    }

    #[cfg(feature = "user")]
    fn certify_branch_owners(&self) -> Result<()> {
        self.put_record(
            KIND_BRANCH_OWNER_MIGRATION,
            BRANCH_OWNER_MIGRATION_MARKER_ID,
            QUALIFIED_INVENTORY,
        )
    }
}

/// Fail-closed User Space metadata backend used when no durable table client is configured.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct UnavailableOwnerStateBackend;

#[cfg(test)]
impl OwnerStateBackend for UnavailableOwnerStateBackend {
    #[cfg(all(test, feature = "user"))]
    fn load_table_owners(&self) -> Result<BTreeMap<String, String>> {
        Err(controller_unavailable())
    }

    #[cfg(feature = "user")]
    fn save_table_owner(&self, _table: &str, _owner: &str) -> Result<()> {
        Err(controller_unavailable())
    }

    #[cfg(feature = "user")]
    fn remove_table_owner(&self, _table: &str) -> Result<()> {
        Err(controller_unavailable())
    }

    #[cfg(feature = "user")]
    fn load_volume_meta(&self) -> Result<BTreeMap<String, VolumeOwnerMeta>> {
        Err(controller_unavailable())
    }

    #[cfg(feature = "user")]
    fn find_volume_meta(&self, _volume_id: &str) -> Result<Option<VolumeOwnerMeta>> {
        Err(controller_unavailable())
    }

    #[cfg(all(test, feature = "user"))]
    fn save_volume_meta(&self, _volume_id: &str, _meta: &VolumeOwnerMeta) -> Result<()> {
        Err(controller_unavailable())
    }

    #[cfg(all(test, feature = "user"))]
    fn load_legacy_branch_owners(&self) -> Result<BTreeMap<String, Vec<u8>>> {
        Err(controller_unavailable())
    }

    #[cfg(feature = "user")]
    fn retirement_page(&self, _: Option<TableKey>) -> Result<OwnerPage> {
        Err(controller_unavailable())
    }
    fn record_branch_delete(&self, _: &BranchId) -> Result<()> {
        Err(controller_unavailable())
    }
    fn legacy_branch_page(&self, _cursor: Option<TableKey>) -> Result<OwnerPage> {
        Err(controller_unavailable())
    }

    #[cfg(all(any(test, feature = "test-support"), feature = "user"))]
    fn find_legacy_branch_owner(&self, _branch_id: &str) -> Result<Option<Vec<u8>>> {
        Err(controller_unavailable())
    }

    #[cfg(all(any(test, feature = "test-support"), feature = "user"))]
    fn save_legacy_branch_owner(&self, _branch_id: &str, _raw_owner: &[u8]) -> Result<()> {
        Err(controller_unavailable())
    }

    #[cfg(feature = "user")]
    fn certify_branch_owners(&self) -> Result<()> {
        Err(controller_unavailable())
    }
    #[cfg(feature = "user")]
    fn branch_owner_migration_done(&self) -> Result<bool> {
        Err(controller_unavailable())
    }
}

#[cfg(test)]
#[derive(Default)]
struct InMemoryOwnerState {
    #[cfg(feature = "user")]
    table_owners: BTreeMap<String, String>,

    #[cfg(feature = "user")]
    volume_meta: BTreeMap<String, VolumeOwnerMeta>,
    legacy_branch_owners: BTreeMap<String, Vec<u8>>,
    #[cfg(feature = "user")]
    branch_migration_done: bool,
}

/// Test-only in-memory User Space metadata backend.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct InMemoryOwnerStateBackend {
    state: parking_lot::Mutex<InMemoryOwnerState>,
    #[cfg(feature = "user")]
    pub(crate) legacy_reads: parking_lot::Mutex<Vec<String>>,
}

#[cfg(test)]
impl OwnerStateBackend for InMemoryOwnerStateBackend {
    #[cfg(all(test, feature = "user"))]
    fn load_table_owners(&self) -> Result<BTreeMap<String, String>> {
        Ok(self.state.lock().table_owners.clone())
    }

    #[cfg(feature = "user")]
    fn save_table_owner(&self, table: &str, owner: &str) -> Result<()> {
        self.state
            .lock()
            .table_owners
            .insert(table.to_owned(), owner.to_owned());
        Ok(())
    }

    #[cfg(feature = "user")]
    fn remove_table_owner(&self, table: &str) -> Result<()> {
        self.state.lock().table_owners.remove(table);
        Ok(())
    }

    #[cfg(feature = "user")]
    fn load_volume_meta(&self) -> Result<BTreeMap<String, VolumeOwnerMeta>> {
        Ok(self.state.lock().volume_meta.clone())
    }

    #[cfg(feature = "user")]
    fn find_volume_meta(&self, volume_id: &str) -> Result<Option<VolumeOwnerMeta>> {
        Ok(self.state.lock().volume_meta.get(volume_id).cloned())
    }

    #[cfg(feature = "user")]
    fn save_volume_meta(&self, volume_id: &str, meta: &VolumeOwnerMeta) -> Result<()> {
        self.state
            .lock()
            .volume_meta
            .insert(volume_id.to_owned(), meta.clone());
        Ok(())
    }

    #[cfg(all(test, feature = "user"))]
    fn load_legacy_branch_owners(&self) -> Result<BTreeMap<String, Vec<u8>>> {
        Ok(self.state.lock().legacy_branch_owners.clone())
    }

    #[cfg(feature = "user")]
    fn retirement_page(&self, _: Option<TableKey>) -> Result<OwnerPage> {
        Ok(OwnerPage {
            rows: Vec::new(),
            next: None,
        })
    }
    fn record_branch_delete(&self, _: &BranchId) -> Result<()> {
        Ok(())
    }
    fn legacy_branch_page(&self, cursor: Option<TableKey>) -> Result<OwnerPage> {
        assert!(cursor.is_none());
        Ok(OwnerPage {
            rows: self
                .state
                .lock()
                .legacy_branch_owners
                .clone()
                .into_iter()
                .map(Ok)
                .collect(),
            next: None,
        })
    }

    #[cfg(all(any(test, feature = "test-support"), feature = "user"))]
    fn find_legacy_branch_owner(&self, branch_id: &str) -> Result<Option<Vec<u8>>> {
        self.legacy_reads.lock().push(branch_id.to_owned());
        Ok(self
            .state
            .lock()
            .legacy_branch_owners
            .get(branch_id)
            .cloned())
    }

    #[cfg(feature = "user")]
    fn save_legacy_branch_owner(&self, branch_id: &str, raw_owner: &[u8]) -> Result<()> {
        self.state
            .lock()
            .legacy_branch_owners
            .insert(branch_id.to_owned(), raw_owner.to_vec());
        Ok(())
    }

    #[cfg(feature = "user")]
    fn certify_branch_owners(&self) -> Result<()> {
        self.state.lock().branch_migration_done = true;
        Ok(())
    }
    #[cfg(feature = "user")]
    fn branch_owner_migration_done(&self) -> Result<bool> {
        Ok(self.state.lock().branch_migration_done)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use contracts::{
        table::{QueryResp, TablePort},
        test_support::MemTable,
    };
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    #[test]
    #[cfg(feature = "user")]
    fn retirement_consumes_the_observed_row_once_and_preserves_changed_values() -> Result<()> {
        use contracts::branch::BranchId;
        use contracts::replication::{AuthorityTerm, ReplicaGroupId};
        use contracts::table::decision::{
            BranchPhase, BranchPlacement, BranchReservation, DecisionAuthority,
        };
        let tables = PlatformTableClient::from_unified(Arc::new(MemTable::new()));
        let owners = TableOwnerStateBackend::new(tables.clone());
        let id = BranchId::parse("retired")?;
        let observation = LegacyObservation::new(id.clone(), b"alice");
        let hold = OrphanHold {
            reservation: BranchReservation {
                branch: id.as_str().into(),
                revision: 7,
                incarnation: 7,
                operation: observation.operation(7),
                placement: BranchPlacement {
                    participant: DecisionAuthority {
                        group: ReplicaGroupId([57; 16]),
                        term: AuthorityTerm(1),
                    },
                    shard: 3,
                    epoch: 1,
                    revision: 9,
                },
                retirement: None,
                fork: None,
                phase: BranchPhase::Inspect,
            },
            observation,
        };
        owners.save_legacy_branch_owner(id.as_str(), b"alice")?;
        owners.record_branch_delete(&id)?;
        owners.record_branch_delete(&id)?;
        assert!(owners.get_record(DELETE_INTENTS, id.as_str())?.is_some());
        assert!(
            owners
                .consume_legacy_row(&hold, b"alice", &|| Err(Error::conflict(
                    "placement changed"
                )))
                .is_err()
        );
        assert_eq!(
            owners.find_legacy_branch_owner(id.as_str())?,
            Some(b"alice".to_vec())
        );
        assert_eq!(
            owners.ticket(id.as_str())?.unwrap().state,
            RetirementState::Pending
        );
        owners.save_legacy_branch_owner(id.as_str(), b"bob")?;
        assert!(owners.record_branch_delete(&id).is_err());
        assert!(
            owners
                .consume_legacy_row(&hold, b"alice", &|| Ok(()))
                .is_err()
        );
        assert_eq!(
            owners.find_legacy_branch_owner(id.as_str())?,
            Some(b"bob".to_vec())
        );
        assert_eq!(
            owners.ticket(id.as_str())?.unwrap().state,
            RetirementState::Pending
        );
        assert!(owners.confirm_release(&hold).is_err());
        owners.save_legacy_branch_owner(id.as_str(), b"alice")?;
        owners.consume_legacy_row(&hold, b"alice", &|| Ok(()))?;
        drop(owners);
        let recovered = TableOwnerStateBackend::new(tables);
        assert!(recovered.get_record(DELETE_INTENTS, id.as_str())?.is_none());
        assert_eq!(recovered.find_legacy_branch_owner(id.as_str())?, None);
        recovered.consume_legacy_row(&hold, b"alice", &|| Ok(()))?;
        let receipt = recovered.retirement_page(None)?.rows.pop().unwrap()?;
        assert_eq!(
            Retirement::decode(&receipt.0, &receipt.1)?,
            Retirement {
                hold: hold.clone(),
                state: RetirementState::Consumed
            }
        );
        recovered.confirm_release(&hold)?;
        recovered.confirm_release(&hold)?;
        assert_eq!(
            recovered.ticket(id.as_str())?.unwrap().state,
            RetirementState::Released
        );
        Ok(())
    }
    struct PaginatedOwnerTable {
        inner: MemTable,
        pages: usize,
        trailing_cursor: bool,
        queries: Arc<AtomicUsize>,
    }

    contracts::delegate_platform_ensure!(PaginatedOwnerTable, inner);

    impl contracts::test_support::TestTablePort for PaginatedOwnerTable {
        fn delegate(&self) -> Option<&dyn contracts::table::TablePort> {
            Some(&self.inner)
        }
        fn query(&self, req: &QueryReq) -> Result<QueryResp> {
            let kind = match req.key_condition.expr_attr_values.get(":k") {
                Some(AttributeValue::S(k)) => k.as_str(),
                _ => "unknown",
            };
            #[cfg(feature = "user")]
            if kind == RETIREMENTS {
                return self.inner.query(req);
            }
            let page_idx = self.queries.fetch_add(1, Ordering::SeqCst);
            #[cfg(feature = "user")]
            if kind == KIND_LEGACY_BRANCH_OWNER {
                // Exercise the real in-memory table's exclusive cursor with a small
                // byte budget, independent of the requested row count.
                use contracts::table::{MAX_ITEM_BYTES, validated_item_bytes};
                let mut page = self.inner.query(req)?;
                let mut remaining = 80usize;
                for (index, item) in page.items.iter().enumerate() {
                    let bytes = validated_item_bytes(item, MAX_ITEM_BYTES)?;
                    if bytes > remaining && index > 0 {
                        let Some(AttributeValue::S(id)) = page.items[index - 1].get("resource_id")
                        else {
                            panic!("expected owner sort key");
                        };
                        page.last_evaluated_key = Some(TableOwnerStateBackend::key(kind, id));
                        page.items.truncate(index);
                        page.scanned_count = index;
                        break;
                    }
                    remaining = remaining.saturating_sub(bytes);
                }
                return Ok(page);
            }
            let resource_id = format!("res-{page_idx:03}");
            let mut item = Item::new();
            item.insert("resource_kind".into(), AttributeValue::S(kind.into()));
            item.insert("resource_id".into(), AttributeValue::S(resource_id.clone()));
            item.insert("val".into(), AttributeValue::B(b"owner-a".to_vec()));
            let has_more = page_idx + 1 < self.pages || self.trailing_cursor;
            let last_evaluated_key =
                has_more.then(|| TableOwnerStateBackend::key(kind, &resource_id));
            Ok(QueryResp {
                items: vec![item],
                last_evaluated_key,
                scanned_count: 1,
            })
        }
    }
    contracts::test_support::impl_table_port!(PaginatedOwnerTable);

    pub(crate) fn test_paginated_owner_tables(
        pages: usize,
        trailing_cursor: bool,
    ) -> (PlatformTableClient, Arc<AtomicUsize>) {
        let queries = Arc::new(AtomicUsize::new(0));
        let table = Arc::new(PaginatedOwnerTable {
            inner: MemTable::new(),
            pages,
            trailing_cursor,
            queries: queries.clone(),
        });
        (PlatformTableClient::new(table.clone(), table), queries)
    }

    #[test]
    fn list_records_succeeds_at_exact_page_cap_without_continuation() {
        let (tables, queries) = test_paginated_owner_tables(MAX_OWNER_SCAN_PAGES, false);
        let backend = TableOwnerStateBackend::new(tables);
        let owners = backend
            .load_str_owners("test")
            .expect("exact page cap succeeds");
        assert_eq!(owners.len(), MAX_OWNER_SCAN_PAGES);
        assert_eq!(queries.load(Ordering::SeqCst), MAX_OWNER_SCAN_PAGES);
        assert_eq!(owners.get("res-000").map(String::as_str), Some("owner-a"));
        assert_eq!(
            owners
                .get(&format!("res-{:03}", MAX_OWNER_SCAN_PAGES - 1))
                .map(String::as_str),
            Some("owner-a")
        );
    }

    #[test]
    fn list_records_fails_closed_when_page_cap_leaves_continuation_key() {
        for (label, call) in [
            (
                "test",
                (|b: &TableOwnerStateBackend| b.load_str_owners("test").map(|_| ()))
                    as fn(&TableOwnerStateBackend) -> Result<()>,
            ),
            #[cfg(feature = "user")]
            ("table", |b| b.load_table_owners().map(|_| ())),
            #[cfg(feature = "user")]
            ("volume", |b| b.load_volume_meta().map(|_| ())),
        ] {
            let (tables, queries) = test_paginated_owner_tables(MAX_OWNER_SCAN_PAGES, true);
            let backend = TableOwnerStateBackend::new(tables);
            let err = call(&backend).expect_err("truncated owner scan must fail closed");
            assert!(
                matches!(err, Error::ResourceExhausted(ref msg) if msg.contains("page cap")),
                "{label}: expected ResourceExhausted page-cap error, got {err:?}"
            );
            assert_eq!(
                queries.load(Ordering::SeqCst),
                MAX_OWNER_SCAN_PAGES,
                "{label}: scan must stop at MAX_OWNER_SCAN_PAGES"
            );
        }
    }
}
