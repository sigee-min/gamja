//! User Portal table and volume owner metadata in `_gamja.console.owners`.

#[cfg(test)]
use crate::shared::controller_unavailable;
use crate::user_volumes_hooks::VolumeOwnerMeta;
use contracts::table::GetItemReq;
use contracts::table::{
    AttributeValue, Item, KeyScalar, PlatformTableClient, TableKey,
    platform_specs::console_owners_spec,
};
use contracts::table::{DeleteItemReq, PutItemReq, ReturnValues};
use contracts::table::{KeyCondition, MAX_QUERY_LIMIT, QueryReq};
use model::Error;
use model::Result;
use std::collections::BTreeMap;
pub(crate) struct OwnerPage {
    pub rows: Vec<Result<(String, Vec<u8>)>>,
    pub next: Option<TableKey>,
}

const KIND_TABLE_OWNER: &str = "table";

const KIND_VOLUME_OWNER: &str = "volume";
const MAX_OWNER_SCAN_PAGES: usize = 32;

/// Persistence port for table and volume ownership metadata.
///
/// Never stores standalone block volumes or snapshots; real volumes and COW snapshots
/// live exclusively in `gamja-agent`'s `pool::block` and `BranchStore`.
pub(crate) trait OwnerStateBackend: Send + Sync {
    #[cfg(test)]
    fn load_table_owners(&self) -> Result<BTreeMap<String, String>>;
    fn save_table_owner(&self, table: &str, owner: &str) -> Result<()>;
    fn remove_table_owner(&self, table: &str) -> Result<()>;
    fn load_volume_meta(&self) -> Result<BTreeMap<String, VolumeOwnerMeta>>;
    fn find_volume_meta(&self, volume_id: &str) -> Result<Option<VolumeOwnerMeta>>;
    #[cfg(test)]
    fn save_volume_meta(&self, volume_id: &str, meta: &VolumeOwnerMeta) -> Result<()>;
}

/// Durable `_gamja.console.owners`-backed User Space metadata backend.
pub(crate) struct TableOwnerStateBackend {
    tables: PlatformTableClient,
}

impl TableOwnerStateBackend {
    /// Migration only. Normal Auto-RAG routes never access this partition.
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

    pub(crate) fn retire_rag_row(&self, id: &str) -> Result<()> {
        self.delete_record("autorag", id)
    }

    #[cfg(test)]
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

    #[cfg(test)]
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
    #[cfg(test)]
    fn load_table_owners(&self) -> Result<BTreeMap<String, String>> {
        self.load_str_owners(KIND_TABLE_OWNER)
    }

    fn save_table_owner(&self, table: &str, owner: &str) -> Result<()> {
        self.put_record(KIND_TABLE_OWNER, table, owner.as_bytes())
    }

    fn remove_table_owner(&self, table: &str) -> Result<()> {
        self.delete_record(KIND_TABLE_OWNER, table)
    }

    fn load_volume_meta(&self) -> Result<BTreeMap<String, VolumeOwnerMeta>> {
        let mut map = BTreeMap::new();
        for (vol_id, raw) in self.list_records(KIND_VOLUME_OWNER)? {
            if let Ok(meta) = serde_json::from_slice::<VolumeOwnerMeta>(&raw) {
                map.insert(vol_id, meta);
            }
        }
        Ok(map)
    }

    fn find_volume_meta(&self, volume_id: &str) -> Result<Option<VolumeOwnerMeta>> {
        let Some(item) = self.get_record(KIND_VOLUME_OWNER, volume_id)? else {
            return Ok(None);
        };
        let Some(AttributeValue::B(raw)) = item.get("val") else {
            return Ok(None);
        };
        Ok(serde_json::from_slice::<VolumeOwnerMeta>(raw).ok())
    }

    #[cfg(test)]
    fn save_volume_meta(&self, volume_id: &str, meta: &VolumeOwnerMeta) -> Result<()> {
        let bytes = serde_json::to_vec(meta).map_err(model::Error::backend)?;
        self.put_record(KIND_VOLUME_OWNER, volume_id, &bytes)
    }
}
/// Fail-closed User Space metadata backend used when no durable table client is configured.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct UnavailableOwnerStateBackend;

#[cfg(test)]
impl OwnerStateBackend for UnavailableOwnerStateBackend {
    #[cfg(test)]
    fn load_table_owners(&self) -> Result<BTreeMap<String, String>> {
        Err(controller_unavailable())
    }

    fn save_table_owner(&self, _table: &str, _owner: &str) -> Result<()> {
        Err(controller_unavailable())
    }

    fn remove_table_owner(&self, _table: &str) -> Result<()> {
        Err(controller_unavailable())
    }

    fn load_volume_meta(&self) -> Result<BTreeMap<String, VolumeOwnerMeta>> {
        Err(controller_unavailable())
    }

    fn find_volume_meta(&self, _volume_id: &str) -> Result<Option<VolumeOwnerMeta>> {
        Err(controller_unavailable())
    }

    #[cfg(test)]
    fn save_volume_meta(&self, _volume_id: &str, _meta: &VolumeOwnerMeta) -> Result<()> {
        Err(controller_unavailable())
    }
}

#[cfg(test)]
#[derive(Default)]
struct InMemoryOwnerState {
    table_owners: BTreeMap<String, String>,

    volume_meta: BTreeMap<String, VolumeOwnerMeta>,
}

/// Test-only in-memory User Space metadata backend.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct InMemoryOwnerStateBackend {
    state: parking_lot::Mutex<InMemoryOwnerState>,
}

#[cfg(test)]
impl OwnerStateBackend for InMemoryOwnerStateBackend {
    #[cfg(test)]
    fn load_table_owners(&self) -> Result<BTreeMap<String, String>> {
        Ok(self.state.lock().table_owners.clone())
    }

    fn save_table_owner(&self, table: &str, owner: &str) -> Result<()> {
        self.state
            .lock()
            .table_owners
            .insert(table.to_owned(), owner.to_owned());
        Ok(())
    }

    fn remove_table_owner(&self, table: &str) -> Result<()> {
        self.state.lock().table_owners.remove(table);
        Ok(())
    }

    fn load_volume_meta(&self) -> Result<BTreeMap<String, VolumeOwnerMeta>> {
        Ok(self.state.lock().volume_meta.clone())
    }

    fn find_volume_meta(&self, volume_id: &str) -> Result<Option<VolumeOwnerMeta>> {
        Ok(self.state.lock().volume_meta.get(volume_id).cloned())
    }

    fn save_volume_meta(&self, volume_id: &str, meta: &VolumeOwnerMeta) -> Result<()> {
        self.state
            .lock()
            .volume_meta
            .insert(volume_id.to_owned(), meta.clone());
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use contracts::{table::QueryResp, test_support::MemTable};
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
            let page_idx = self.queries.fetch_add(1, Ordering::SeqCst);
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
            ("table", |b| b.load_table_owners().map(|_| ())),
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
