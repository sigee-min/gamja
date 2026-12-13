//! Canonical owner-persistence port (`_gamja.console.owners`) shared by the User Portal
//! (`UserOpsService` ACLs) and the Admin Console (branch/Auto-RAG owner registration).

#[cfg(test)]
use crate::shared::controller_unavailable;
#[cfg(feature = "user")]
use crate::user_volumes_hooks::VolumeOwnerMeta;
#[cfg(feature = "user")]
use contracts::table::GetItemReq;
use contracts::table::{
    AttributeValue, DeleteItemReq, Item, KeyScalar, PlatformTableClient, PutItemReq, ReturnValues,
    TableKey, platform_specs::console_owners_spec,
};
#[cfg(any(test, feature = "user"))]
use contracts::table::{KeyCondition, MAX_QUERY_LIMIT, QueryReq};
#[cfg(any(test, feature = "user"))]
use model::Error;
use model::Result;
#[cfg(any(test, feature = "user"))]
use std::collections::BTreeMap;
#[cfg(any(test, feature = "user"))]
pub(crate) struct OwnerPage {
    pub rows: Vec<Result<(String, Vec<u8>)>>,
    pub next: Option<TableKey>,
}

#[cfg(feature = "user")]
const KIND_TABLE_OWNER: &str = "table";
const KIND_AUTORAG_OWNER: &str = "autorag";
#[cfg(feature = "user")]
const KIND_VOLUME_OWNER: &str = "volume";
#[cfg(feature = "user")]
const KIND_LEGACY_BRANCH_OWNER: &str = "branch";
#[cfg(feature = "user")]
const KIND_BRANCH_OWNER_MIGRATION: &str = "branch_owner_migration";
#[cfg(feature = "user")]
const BRANCH_OWNER_MIGRATION_MARKER_ID: &str = "v2_gjbr02_done";
#[cfg(any(test, feature = "user"))]
const MAX_OWNER_SCAN_PAGES: usize = 32;

/// Persistence port for table/branch/autorag/volume ownership metadata.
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
    #[cfg(any(test, feature = "user"))]
    fn load_autorag_owners(&self) -> Result<BTreeMap<String, String>>;
    #[cfg(feature = "user")]
    fn find_autorag_owner(&self, policy_id: &str) -> Result<Option<String>>;
    fn save_autorag_owner(&self, policy_id: &str, owner: &str) -> Result<()>;
    fn remove_autorag_owner(&self, policy_id: &str) -> Result<()>;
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
    #[cfg(feature = "user")]
    fn legacy_branch_page(&self, cursor: Option<TableKey>) -> Result<OwnerPage>;
    /// Migration-only point lookup of a single legacy `"branch"` row for pre-activation GJBR01
    /// read-only authorization.
    #[cfg(feature = "user")]
    fn find_legacy_branch_owner(&self, branch_id: &str) -> Result<Option<Vec<u8>>>;
    /// Delete a legacy `"branch"` row AFTER `adopt_legacy_owner` has durably succeeded.
    #[cfg(feature = "user")]
    fn remove_legacy_branch_owner(&self, branch_id: &str) -> Result<()>;
    #[cfg(all(any(test, feature = "test-support"), feature = "user"))]
    fn save_legacy_branch_owner(&self, branch_id: &str, raw_owner: &[u8]) -> Result<()>;
    /// Returns `true` once the one-shot legacy branch owner migration marker has been persisted.
    #[cfg(feature = "user")]
    fn branch_owner_migration_done(&self) -> Result<bool>;
    /// Persists the one-shot legacy branch owner migration completion marker.
    #[cfg(feature = "user")]
    fn mark_branch_owner_migration_done(&self) -> Result<()>;
}

/// Durable `_gamja.console.owners`-backed User Space metadata backend.
pub(crate) struct TableOwnerStateBackend {
    tables: PlatformTableClient,
}

impl TableOwnerStateBackend {
    pub(crate) fn new(tables: PlatformTableClient) -> Self {
        Self { tables }
    }

    fn key(kind: &str, resource_id: &str) -> TableKey {
        TableKey {
            pk: KeyScalar::String(kind.to_owned()),
            sk: Some(KeyScalar::String(resource_id.to_owned())),
        }
    }

    fn put_record(&self, kind: &str, resource_id: &str, bytes: &[u8]) -> Result<()> {
        let table_id = self.tables.ensure_table(&console_owners_spec())?;
        let mut item = Item::new();
        item.insert(
            "resource_kind".to_owned(),
            AttributeValue::S(kind.to_owned()),
        );
        item.insert(
            "resource_id".to_owned(),
            AttributeValue::S(resource_id.to_owned()),
        );
        item.insert("val".to_owned(), AttributeValue::B(bytes.to_vec()));
        self.tables.tables().put_item(&PutItemReq {
            table_id,
            item,
            condition: None,
            return_values: ReturnValues::None,
        })?;
        Ok(())
    }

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

    #[cfg(feature = "user")]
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

    #[cfg(any(test, feature = "user"))]
    fn record_value(mut item: Item) -> Result<Vec<u8>> {
        match item.remove("val") {
            Some(AttributeValue::B(raw)) => Ok(raw),
            _ => Err(Error::corruption("missing or invalid owner value")),
        }
    }

    #[cfg(any(test, feature = "user"))]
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

    #[cfg(any(test, feature = "user"))]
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

    #[cfg(any(test, feature = "user"))]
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

    #[cfg(any(test, feature = "user"))]
    fn load_autorag_owners(&self) -> Result<BTreeMap<String, String>> {
        self.load_str_owners(KIND_AUTORAG_OWNER)
    }

    #[cfg(feature = "user")]
    fn find_autorag_owner(&self, policy_id: &str) -> Result<Option<String>> {
        let Some(mut item) = self.get_record(KIND_AUTORAG_OWNER, policy_id)? else {
            return Ok(None);
        };
        let Some(AttributeValue::B(raw)) = item.remove("val") else {
            return Err(Error::corruption("missing Auto-RAG owner value"));
        };
        String::from_utf8(raw)
            .map(Some)
            .map_err(|_| Error::corruption("invalid Auto-RAG owner value"))
    }

    fn save_autorag_owner(&self, policy_id: &str, owner: &str) -> Result<()> {
        self.put_record(KIND_AUTORAG_OWNER, policy_id, owner.as_bytes())
    }

    fn remove_autorag_owner(&self, policy_id: &str) -> Result<()> {
        self.delete_record(KIND_AUTORAG_OWNER, policy_id)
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
    fn legacy_branch_page(&self, cursor: Option<TableKey>) -> Result<OwnerPage> {
        self.record_page(KIND_LEGACY_BRANCH_OWNER, cursor)
    }

    #[cfg(feature = "user")]
    fn find_legacy_branch_owner(&self, branch_id: &str) -> Result<Option<Vec<u8>>> {
        self.get_record(KIND_LEGACY_BRANCH_OWNER, branch_id)?
            .map(Self::record_value)
            .transpose()
    }

    #[cfg(feature = "user")]
    fn remove_legacy_branch_owner(&self, branch_id: &str) -> Result<()> {
        self.delete_record(KIND_LEGACY_BRANCH_OWNER, branch_id)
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
            .is_some())
    }

    #[cfg(feature = "user")]
    fn mark_branch_owner_migration_done(&self) -> Result<()> {
        self.put_record(
            KIND_BRANCH_OWNER_MIGRATION,
            BRANCH_OWNER_MIGRATION_MARKER_ID,
            b"done",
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

    #[cfg(any(test, feature = "user"))]
    fn load_autorag_owners(&self) -> Result<BTreeMap<String, String>> {
        Err(controller_unavailable())
    }

    #[cfg(feature = "user")]
    fn find_autorag_owner(&self, _policy_id: &str) -> Result<Option<String>> {
        Err(controller_unavailable())
    }

    fn save_autorag_owner(&self, _policy_id: &str, _owner: &str) -> Result<()> {
        Err(controller_unavailable())
    }

    fn remove_autorag_owner(&self, _policy_id: &str) -> Result<()> {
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
    fn legacy_branch_page(&self, _cursor: Option<TableKey>) -> Result<OwnerPage> {
        Err(controller_unavailable())
    }

    #[cfg(feature = "user")]
    fn find_legacy_branch_owner(&self, _branch_id: &str) -> Result<Option<Vec<u8>>> {
        Err(controller_unavailable())
    }

    #[cfg(feature = "user")]
    fn remove_legacy_branch_owner(&self, _branch_id: &str) -> Result<()> {
        Err(controller_unavailable())
    }

    #[cfg(all(any(test, feature = "test-support"), feature = "user"))]
    fn save_legacy_branch_owner(&self, _branch_id: &str, _raw_owner: &[u8]) -> Result<()> {
        Err(controller_unavailable())
    }

    #[cfg(feature = "user")]
    fn branch_owner_migration_done(&self) -> Result<bool> {
        Err(controller_unavailable())
    }

    #[cfg(feature = "user")]
    fn mark_branch_owner_migration_done(&self) -> Result<()> {
        Err(controller_unavailable())
    }
}

#[cfg(test)]
#[derive(Default)]
struct InMemoryOwnerState {
    #[cfg(feature = "user")]
    table_owners: BTreeMap<String, String>,
    autorag_owners: BTreeMap<String, String>,
    #[cfg(feature = "user")]
    volume_meta: BTreeMap<String, VolumeOwnerMeta>,
    #[cfg(feature = "user")]
    legacy_branch_owners: BTreeMap<String, Vec<u8>>,
    #[cfg(feature = "user")]
    branch_migration_done: bool,
    #[cfg(feature = "user")]
    fail_legacy_branch_owner_removal: bool,
}

/// Test-only in-memory User Space metadata backend.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct InMemoryOwnerStateBackend {
    state: parking_lot::Mutex<InMemoryOwnerState>,
    #[cfg(feature = "user")]
    pub(crate) legacy_reads: parking_lot::Mutex<Vec<String>>,
    #[cfg(feature = "user")]
    pub(crate) before_legacy_read: parking_lot::Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

#[cfg(all(test, feature = "user"))]
impl InMemoryOwnerStateBackend {
    pub(crate) fn fail_legacy_branch_owner_removal(&self) {
        self.state.lock().fail_legacy_branch_owner_removal = true;
    }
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

    #[cfg(any(test, feature = "user"))]
    fn load_autorag_owners(&self) -> Result<BTreeMap<String, String>> {
        Ok(self.state.lock().autorag_owners.clone())
    }

    #[cfg(feature = "user")]
    fn find_autorag_owner(&self, policy_id: &str) -> Result<Option<String>> {
        Ok(self.state.lock().autorag_owners.get(policy_id).cloned())
    }

    fn save_autorag_owner(&self, policy_id: &str, owner: &str) -> Result<()> {
        self.state
            .lock()
            .autorag_owners
            .insert(policy_id.to_owned(), owner.to_owned());
        Ok(())
    }

    fn remove_autorag_owner(&self, policy_id: &str) -> Result<()> {
        self.state.lock().autorag_owners.remove(policy_id);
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
    fn legacy_branch_page(&self, cursor: Option<TableKey>) -> Result<OwnerPage> {
        assert!(cursor.is_none());
        Ok(OwnerPage {
            rows: self
                .load_legacy_branch_owners()?
                .into_iter()
                .map(Ok)
                .collect(),
            next: None,
        })
    }

    #[cfg(feature = "user")]
    fn find_legacy_branch_owner(&self, branch_id: &str) -> Result<Option<Vec<u8>>> {
        self.legacy_reads.lock().push(branch_id.to_owned());
        let hook = self.before_legacy_read.lock().take();
        if let Some(hook) = hook {
            hook();
        }
        Ok(self
            .state
            .lock()
            .legacy_branch_owners
            .get(branch_id)
            .cloned())
    }

    #[cfg(feature = "user")]
    fn remove_legacy_branch_owner(&self, branch_id: &str) -> Result<()> {
        let mut state = self.state.lock();
        if state.fail_legacy_branch_owner_removal {
            return Err(Error::Io(std::io::Error::other(
                "injected legacy branch owner removal failure",
            )));
        }
        state.legacy_branch_owners.remove(branch_id);
        Ok(())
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
    fn branch_owner_migration_done(&self) -> Result<bool> {
        Ok(self.state.lock().branch_migration_done)
    }

    #[cfg(feature = "user")]
    fn mark_branch_owner_migration_done(&self) -> Result<()> {
        self.state.lock().branch_migration_done = true;
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use contracts::{
        table::{
            AbortTransactReq, BatchGetReq, BatchGetResp, BatchWriteReq, BatchWriteResp,
            CommitTransactReq, DeleteItemResp, EnsurePlatformTablesReply,
            EnsurePlatformTablesRequest, GetItemResp, PlatformTableEnsurePort, PrepareTransactReq,
            PrepareTransactResp, PutItemResp, QueryResp, TableId, TableMetricsSnapshot, TablePort,
            TransactWriteReq, TransactWriteResp, UpdateItemReq, UpdateItemResp,
        },
        test_support::MemTable,
    };
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    struct PaginatedOwnerTable {
        inner: MemTable,
        pages: usize,
        trailing_cursor: bool,
        queries: Arc<AtomicUsize>,
    }

    impl PlatformTableEnsurePort for PaginatedOwnerTable {
        fn ensure_platform_tables(
            &self,
            req: &EnsurePlatformTablesRequest,
        ) -> Result<EnsurePlatformTablesReply> {
            self.inner.ensure_platform_tables(req)
        }
    }

    impl TablePort for PaginatedOwnerTable {
        fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
            self.inner.put_item(req)
        }
        fn get_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
            self.inner.get_item(req)
        }
        fn update_item(&self, req: &UpdateItemReq) -> Result<UpdateItemResp> {
            self.inner.update_item(req)
        }
        fn delete_item(&self, req: &DeleteItemReq) -> Result<DeleteItemResp> {
            self.inner.delete_item(req)
        }
        fn query(&self, req: &QueryReq) -> Result<QueryResp> {
            let page_idx = self.queries.fetch_add(1, Ordering::SeqCst);
            let kind = match req.key_condition.expr_attr_values.get(":k") {
                Some(AttributeValue::S(k)) => k.as_str(),
                _ => "unknown",
            };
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
        fn batch_get(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
            self.inner.batch_get(req)
        }
        fn batch_write(&self, req: &BatchWriteReq) -> Result<BatchWriteResp> {
            self.inner.batch_write(req)
        }
        fn transact_write(&self, req: &TransactWriteReq) -> Result<TransactWriteResp> {
            self.inner.transact_write(req)
        }
        fn prepare_transact_item(&self, req: &PrepareTransactReq) -> Result<PrepareTransactResp> {
            self.inner.prepare_transact_item(req)
        }
        fn commit_transact(&self, req: &CommitTransactReq) -> Result<()> {
            self.inner.commit_transact(req)
        }
        fn abort_transact(&self, req: &AbortTransactReq) -> Result<()> {
            self.inner.abort_transact(req)
        }
        fn table_metrics(&self, table_id: TableId) -> Result<TableMetricsSnapshot> {
            self.inner.table_metrics(table_id)
        }
    }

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
            .load_autorag_owners()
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
                "autorag",
                (|b: &TableOwnerStateBackend| b.load_autorag_owners().map(|_| ()))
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
