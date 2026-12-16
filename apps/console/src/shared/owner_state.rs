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
struct OwnerPage {
    rows: Vec<(String, Vec<u8>)>,
    next: Option<TableKey>,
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

    fn parse_record(mut item: Item, expected_kind: &str) -> Result<(String, Vec<u8>)> {
        match item.remove("resource_kind") {
            Some(AttributeValue::S(ref kind)) if kind == expected_kind => {}
            _ => return Err(Error::corruption("missing or invalid owner resource_kind")),
        }
        let id = match item.remove("resource_id") {
            Some(AttributeValue::S(id)) if !id.trim().is_empty() => id,
            _ => return Err(Error::corruption("missing or invalid owner resource_id")),
        };
        let raw = match item.remove("val") {
            Some(AttributeValue::B(raw)) => raw,
            _ => return Err(Error::corruption("missing or invalid owner value")),
        };
        Ok((id, raw))
    }

    fn decode_volume_meta(raw: &[u8]) -> Result<VolumeOwnerMeta> {
        serde_json::from_slice::<VolumeOwnerMeta>(raw)
            .map_err(|_| Error::corruption("invalid volume owner metadata JSON"))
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
            .map(|item| Self::parse_record(item, kind))
            .collect::<Result<Vec<_>>>()?;
        Ok(OwnerPage {
            rows,
            next: resp.last_evaluated_key,
        })
    }

    fn load_records<T>(
        &self,
        kind: &str,
        decode: impl Fn(Vec<u8>) -> Result<T>,
    ) -> Result<BTreeMap<String, T>> {
        let mut map = BTreeMap::new();
        let mut cursor = None;
        for _ in 0..MAX_OWNER_SCAN_PAGES {
            let page = self.record_page(kind, cursor)?;
            for (id, raw) in page.rows {
                map.insert(id, decode(raw)?);
            }
            cursor = page.next;
            if cursor.is_none() {
                return Ok(map);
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
        self.load_records(kind, |raw| {
            String::from_utf8(raw).map_err(|_| Error::corruption("invalid UTF-8 owner value"))
        })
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
        self.load_records(KIND_VOLUME_OWNER, |raw| Self::decode_volume_meta(&raw))
    }

    fn find_volume_meta(&self, volume_id: &str) -> Result<Option<VolumeOwnerMeta>> {
        let Some(item) = self.get_record(KIND_VOLUME_OWNER, volume_id)? else {
            return Ok(None);
        };
        let (id, raw) = Self::parse_record(item, KIND_VOLUME_OWNER)?;
        if id != volume_id {
            return Err(Error::corruption("mismatched owner resource_id"));
        }
        Self::decode_volume_meta(&raw).map(Some)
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
pub(crate) mod tests {
    use super::*;
    use contracts::{
        table::{GetItemResp, QueryResp},
        test_support::MemTable,
    };
    use parking_lot::Mutex;
    use std::collections::VecDeque;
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
            let val = if kind == KIND_VOLUME_OWNER {
                br#"{"owner":"owner-a"}"#.to_vec()
            } else {
                b"owner-a".to_vec()
            };
            item.insert("val".into(), AttributeValue::B(val));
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

    struct ScriptedOwnerTable {
        inner: MemTable,
        query_pages: Mutex<VecDeque<Result<QueryResp>>>,
        get_responses: Mutex<VecDeque<Result<GetItemResp>>>,
        queries: Arc<AtomicUsize>,
    }

    contracts::delegate_platform_ensure!(ScriptedOwnerTable, inner);

    impl contracts::test_support::TestTablePort for ScriptedOwnerTable {
        fn delegate(&self) -> Option<&dyn contracts::table::TablePort> {
            Some(&self.inner)
        }
        fn query(&self, req: &QueryReq) -> Result<QueryResp> {
            self.queries.fetch_add(1, Ordering::SeqCst);
            if let Some(next) = self.query_pages.lock().pop_front() {
                return next;
            }
            contracts::table::TablePort::query(&self.inner, req)
        }
        fn get_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
            if let Some(next) = self.get_responses.lock().pop_front() {
                return next;
            }
            contracts::table::TablePort::get_item(&self.inner, req)
        }
    }
    contracts::test_support::impl_table_port!(ScriptedOwnerTable);

    fn scripted_owner_backend(
        query_pages: Vec<Result<QueryResp>>,
        get_responses: Vec<Result<GetItemResp>>,
    ) -> (TableOwnerStateBackend, Arc<AtomicUsize>) {
        let queries = Arc::new(AtomicUsize::new(0));
        let table = Arc::new(ScriptedOwnerTable {
            inner: MemTable::new(),
            query_pages: Mutex::new(query_pages.into()),
            get_responses: Mutex::new(get_responses.into()),
            queries: queries.clone(),
        });
        let client = PlatformTableClient::new(table.clone(), table);
        (TableOwnerStateBackend::new(client), queries)
    }

    fn assert_no_raw_payload(err: &Error, secrets: &[&str]) {
        let display = err.to_string();
        let debug = format!("{err:?}");
        for secret in secrets {
            assert!(
                !display.contains(secret) && !debug.contains(secret),
                "diagnostic leaked raw payload '{secret}': display='{display}', debug='{debug}'"
            );
        }
    }

    fn raw_put(tables: &PlatformTableClient, item: Item) {
        let table_id = tables.ensure_table(&console_owners_spec()).unwrap();
        tables
            .tables()
            .put_item(&PutItemReq {
                table_id,
                item,
                condition: None,
                return_values: ReturnValues::None,
            })
            .unwrap();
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

    #[test]
    fn rejects_malformed_resource_id_on_paginated_and_point_reads() {
        let bad_items = |kind: &str, valid_val: Vec<u8>| -> Vec<(&'static str, Item)> {
            vec![
                (
                    "missing resource_id",
                    Item::from([
                        ("resource_kind".into(), AttributeValue::S(kind.into())),
                        ("val".into(), AttributeValue::B(valid_val.clone())),
                    ]),
                ),
                (
                    "non-string resource_id (binary)",
                    Item::from([
                        ("resource_kind".into(), AttributeValue::S(kind.into())),
                        (
                            "resource_id".into(),
                            AttributeValue::B(b"secret-bin-id".to_vec()),
                        ),
                        ("val".into(), AttributeValue::B(valid_val.clone())),
                    ]),
                ),
                (
                    "non-string resource_id (number)",
                    Item::from([
                        ("resource_kind".into(), AttributeValue::S(kind.into())),
                        ("resource_id".into(), AttributeValue::N("42".into())),
                        ("val".into(), AttributeValue::B(valid_val.clone())),
                    ]),
                ),
                (
                    "empty resource_id",
                    Item::from([
                        ("resource_kind".into(), AttributeValue::S(kind.into())),
                        ("resource_id".into(), AttributeValue::S(String::new())),
                        ("val".into(), AttributeValue::B(valid_val.clone())),
                    ]),
                ),
                (
                    "whitespace resource_id",
                    Item::from([
                        ("resource_kind".into(), AttributeValue::S(kind.into())),
                        ("resource_id".into(), AttributeValue::S("   ".into())),
                        ("val".into(), AttributeValue::B(valid_val.clone())),
                    ]),
                ),
                (
                    "wrong resource_kind",
                    Item::from([
                        ("resource_kind".into(), AttributeValue::S("other".into())),
                        ("resource_id".into(), AttributeValue::S("res-1".into())),
                        ("val".into(), AttributeValue::B(valid_val)),
                    ]),
                ),
            ]
        };

        for (case, bad_item) in bad_items(KIND_TABLE_OWNER, b"secret-alice".to_vec()) {
            let valid_item =
                TableOwnerStateBackend::record(KIND_TABLE_OWNER, "valid-tbl", b"alice".to_vec());
            let (backend, _) = scripted_owner_backend(
                vec![Ok(QueryResp {
                    items: vec![valid_item, bad_item],
                    last_evaluated_key: None,
                    scanned_count: 2,
                })],
                vec![],
            );
            let err = backend
                .load_table_owners()
                .expect_err("malformed table resource_id must fail");
            assert!(
                matches!(err, Error::Corruption(_)),
                "table/{case}: expected Error::Corruption, got {err:?}"
            );
            assert_no_raw_payload(&err, &["secret-bin-id", "secret-alice"]);
        }

        let valid_vol_val = br#"{"owner":"secret-alice","namespace":"alice"}"#.to_vec();
        for (case, bad_item) in bad_items(KIND_VOLUME_OWNER, valid_vol_val.clone()) {
            let valid_item = TableOwnerStateBackend::record(
                KIND_VOLUME_OWNER,
                "vol-valid",
                valid_vol_val.clone(),
            );
            let (backend, _) = scripted_owner_backend(
                vec![Ok(QueryResp {
                    items: vec![valid_item, bad_item.clone()],
                    last_evaluated_key: None,
                    scanned_count: 2,
                })],
                vec![Ok(GetItemResp {
                    item: Some(bad_item),
                })],
            );
            let list_err = backend
                .load_volume_meta()
                .expect_err("malformed volume resource_id must fail list");
            assert!(
                matches!(list_err, Error::Corruption(_)),
                "volume list/{case}: expected Error::Corruption, got {list_err:?}"
            );
            assert_no_raw_payload(&list_err, &["secret-bin-id", "secret-alice"]);

            let point_err = backend
                .find_volume_meta("vol-target")
                .expect_err("malformed volume resource_id must fail point read");
            assert!(
                matches!(point_err, Error::Corruption(_)),
                "volume point/{case}: expected Error::Corruption, got {point_err:?}"
            );
            assert_no_raw_payload(&point_err, &["secret-bin-id", "secret-alice"]);
        }

        // Point read returning a row for a different resource_id must also fail with Corruption.
        let mismatched =
            TableOwnerStateBackend::record(KIND_VOLUME_OWNER, "vol-other", valid_vol_val);
        let (backend, _) = scripted_owner_backend(
            vec![],
            vec![Ok(GetItemResp {
                item: Some(mismatched),
            })],
        );
        let err = backend
            .find_volume_meta("vol-expected")
            .expect_err("mismatched resource_id must fail");
        assert!(
            matches!(err, Error::Corruption(_)),
            "expected Error::Corruption, got {err:?}"
        );
        assert_no_raw_payload(&err, &["secret-alice"]);
    }

    #[test]
    fn rejects_missing_or_wrong_type_val_on_paginated_and_point_reads() {
        let bad_val_items = |kind: &str, id: &str| -> Vec<(&'static str, Item)> {
            vec![
                (
                    "missing val",
                    Item::from([
                        ("resource_kind".into(), AttributeValue::S(kind.into())),
                        ("resource_id".into(), AttributeValue::S(id.into())),
                    ]),
                ),
                (
                    "string val",
                    Item::from([
                        ("resource_kind".into(), AttributeValue::S(kind.into())),
                        ("resource_id".into(), AttributeValue::S(id.into())),
                        (
                            "val".into(),
                            AttributeValue::S("secret-string-val-payload".into()),
                        ),
                    ]),
                ),
                (
                    "number val",
                    Item::from([
                        ("resource_kind".into(), AttributeValue::S(kind.into())),
                        ("resource_id".into(), AttributeValue::S(id.into())),
                        ("val".into(), AttributeValue::N("987654321".into())),
                    ]),
                ),
                (
                    "null val",
                    Item::from([
                        ("resource_kind".into(), AttributeValue::S(kind.into())),
                        ("resource_id".into(), AttributeValue::S(id.into())),
                        ("val".into(), AttributeValue::Null),
                    ]),
                ),
            ]
        };

        for (case, bad_item) in bad_val_items(KIND_TABLE_OWNER, "tbl-bad") {
            let tables = PlatformTableClient::from_unified(Arc::new(MemTable::new()));
            let backend = TableOwnerStateBackend::new(tables.clone());
            backend.save_table_owner("tbl-good", "alice").unwrap();
            raw_put(&tables, bad_item);
            let err = backend
                .load_table_owners()
                .expect_err("missing/wrong-type val must fail table owner scan");
            assert!(
                matches!(err, Error::Corruption(_)),
                "table/{case}: expected Error::Corruption, got {err:?}"
            );
            assert_no_raw_payload(&err, &["secret-string-val-payload", "987654321"]);
        }

        for (case, bad_item) in bad_val_items(KIND_VOLUME_OWNER, "vol-bad") {
            let tables = PlatformTableClient::from_unified(Arc::new(MemTable::new()));
            let backend = TableOwnerStateBackend::new(tables.clone());
            backend
                .save_volume_meta(
                    "vol-good",
                    &VolumeOwnerMeta {
                        owner: Some("alice".into()),
                        namespace: Some("alice".into()),
                        ..Default::default()
                    },
                )
                .unwrap();
            raw_put(&tables, bad_item);

            let list_err = backend
                .load_volume_meta()
                .expect_err("missing/wrong-type val must fail volume meta scan");
            assert!(
                matches!(list_err, Error::Corruption(_)),
                "volume list/{case}: expected Error::Corruption, got {list_err:?}"
            );
            assert_no_raw_payload(&list_err, &["secret-string-val-payload", "987654321"]);

            let point_err = backend.find_volume_meta("vol-bad").expect_err(
                "missing/wrong-type val must fail point read instead of returning None",
            );
            assert!(
                matches!(point_err, Error::Corruption(_)),
                "volume point/{case}: expected Error::Corruption, got {point_err:?}"
            );
            assert_no_raw_payload(&point_err, &["secret-string-val-payload", "987654321"]);
        }
    }

    #[test]
    fn rejects_invalid_utf8_owner_and_malformed_volume_json_without_partial_map() {
        // Invalid UTF-8 table owner alongside a valid table owner.
        let tables = PlatformTableClient::from_unified(Arc::new(MemTable::new()));
        let backend = TableOwnerStateBackend::new(tables.clone());
        backend.save_table_owner("tbl-good", "alice").unwrap();
        raw_put(
            &tables,
            TableOwnerStateBackend::record(
                KIND_TABLE_OWNER,
                "tbl-bad-utf8",
                vec![
                    0xff, 0xfe, b's', b'e', b'c', b'r', b'e', b't', b'-', b'u', b't', b'f', b'8',
                ],
            ),
        );
        let err = backend
            .load_table_owners()
            .expect_err("invalid UTF-8 owner must fail closed");
        assert!(
            matches!(err, Error::Corruption(_)),
            "expected Error::Corruption, got {err:?}"
        );
        assert_no_raw_payload(&err, &["secret-utf8"]);

        // Malformed volume JSON variants alongside a valid volume owner row.
        for (label, raw_json, secret) in [
            (
                "truncated json",
                b"{secret-raw-json-syntax".as_slice(),
                "secret-raw-json-syntax",
            ),
            (
                "wrong top-level json string",
                br#""secret-top-level-token""#.as_slice(),
                "secret-top-level-token",
            ),
            (
                "wrong field type",
                br#"{"owner":42,"namespace":"secret-field-ns"}"#.as_slice(),
                "secret-field-ns",
            ),
        ] {
            let tables = PlatformTableClient::from_unified(Arc::new(MemTable::new()));
            let backend = TableOwnerStateBackend::new(tables.clone());
            backend
                .save_volume_meta(
                    "vol-good",
                    &VolumeOwnerMeta {
                        owner: Some("alice".into()),
                        namespace: Some("alice".into()),
                        ..Default::default()
                    },
                )
                .unwrap();
            raw_put(
                &tables,
                TableOwnerStateBackend::record(KIND_VOLUME_OWNER, "vol-bad", raw_json.to_vec()),
            );

            let list_err = backend
                .load_volume_meta()
                .expect_err("malformed volume JSON must fail list");
            assert!(
                matches!(list_err, Error::Corruption(_)),
                "list/{label}: expected Error::Corruption, got {list_err:?}"
            );
            assert_no_raw_payload(&list_err, &[secret]);

            let point_err = backend
                .find_volume_meta("vol-bad")
                .expect_err("malformed volume JSON must fail point read");
            assert!(
                matches!(point_err, Error::Corruption(_)),
                "point/{label}: expected Error::Corruption, got {point_err:?}"
            );
            assert_no_raw_payload(&point_err, &[secret]);

            // Valid row and genuinely absent row still behave properly on point reads.
            let good = backend
                .find_volume_meta("vol-good")
                .expect("valid point read succeeds")
                .expect("valid row present");
            assert_eq!(good.owner.as_deref(), Some("alice"));
            assert_eq!(good.namespace.as_deref(), Some("alice"));
            assert!(
                backend
                    .find_volume_meta("vol-absent")
                    .expect("absent point read succeeds")
                    .is_none()
            );
        }
    }

    #[test]
    fn rejects_bad_later_page_after_valid_first_page() {
        let valid_table_page = || {
            Ok(QueryResp {
                items: vec![TableOwnerStateBackend::record(
                    KIND_TABLE_OWNER,
                    "res-000",
                    b"alice".to_vec(),
                )],
                last_evaluated_key: Some(TableOwnerStateBackend::key(KIND_TABLE_OWNER, "res-000")),
                scanned_count: 1,
            })
        };
        let valid_volume_page = || {
            Ok(QueryResp {
                items: vec![TableOwnerStateBackend::record(
                    KIND_VOLUME_OWNER,
                    "res-000",
                    br#"{"owner":"alice","namespace":"alice"}"#.to_vec(),
                )],
                last_evaluated_key: Some(TableOwnerStateBackend::key(KIND_VOLUME_OWNER, "res-000")),
                scanned_count: 1,
            })
        };

        let table_bad_pages: Vec<(&'static str, Item, &'static str)> = vec![
            (
                "malformed resource_id",
                Item::from([
                    (
                        "resource_kind".into(),
                        AttributeValue::S(KIND_TABLE_OWNER.into()),
                    ),
                    ("val".into(), AttributeValue::B(b"secret-p2-id".to_vec())),
                ]),
                "secret-p2-id",
            ),
            (
                "wrong-type val",
                Item::from([
                    (
                        "resource_kind".into(),
                        AttributeValue::S(KIND_TABLE_OWNER.into()),
                    ),
                    ("resource_id".into(), AttributeValue::S("res-001".into())),
                    ("val".into(), AttributeValue::S("secret-p2-str-val".into())),
                ]),
                "secret-p2-str-val",
            ),
            (
                "invalid utf8",
                TableOwnerStateBackend::record(
                    KIND_TABLE_OWNER,
                    "res-001",
                    vec![0xff, b's', b'e', b'c', b'r', b'e', b't', b'-', b'p', b'2'],
                ),
                "secret-p2",
            ),
        ];

        for (case, bad_item, secret) in table_bad_pages {
            let (backend, queries) = scripted_owner_backend(
                vec![
                    valid_table_page(),
                    Ok(QueryResp {
                        items: vec![bad_item],
                        last_evaluated_key: None,
                        scanned_count: 1,
                    }),
                ],
                vec![],
            );
            let err = backend
                .load_table_owners()
                .expect_err("bad page 2 must reject scan");
            assert!(
                matches!(err, Error::Corruption(_)),
                "table page2/{case}: expected Error::Corruption, got {err:?}"
            );
            assert_eq!(queries.load(Ordering::SeqCst), 2);
            assert_no_raw_payload(&err, &[secret]);
        }

        let volume_bad_pages: Vec<(&'static str, Item, &'static str)> = vec![
            (
                "malformed resource_id",
                Item::from([
                    (
                        "resource_kind".into(),
                        AttributeValue::S(KIND_VOLUME_OWNER.into()),
                    ),
                    (
                        "val".into(),
                        AttributeValue::B(br#"{"owner":"secret-p2-vol"}"#.to_vec()),
                    ),
                ]),
                "secret-p2-vol",
            ),
            (
                "wrong-type val",
                Item::from([
                    (
                        "resource_kind".into(),
                        AttributeValue::S(KIND_VOLUME_OWNER.into()),
                    ),
                    ("resource_id".into(), AttributeValue::S("res-001".into())),
                    ("val".into(), AttributeValue::S("secret-p2-vol-val".into())),
                ]),
                "secret-p2-vol-val",
            ),
            (
                "malformed volume json",
                TableOwnerStateBackend::record(
                    KIND_VOLUME_OWNER,
                    "res-001",
                    br#""secret-p2-bad-json""#.to_vec(),
                ),
                "secret-p2-bad-json",
            ),
        ];

        for (case, bad_item, secret) in volume_bad_pages {
            let (backend, queries) = scripted_owner_backend(
                vec![
                    valid_volume_page(),
                    Ok(QueryResp {
                        items: vec![bad_item],
                        last_evaluated_key: None,
                        scanned_count: 1,
                    }),
                ],
                vec![],
            );
            let err = backend
                .load_volume_meta()
                .expect_err("bad volume page 2 must reject scan");
            assert!(
                matches!(err, Error::Corruption(_)),
                "volume page2/{case}: expected Error::Corruption, got {err:?}"
            );
            assert_eq!(queries.load(Ordering::SeqCst), 2);
            assert_no_raw_payload(&err, &[secret]);
        }
    }

    #[test]
    fn propagates_storage_errors_on_paginated_and_point_reads() {
        type ErrorFactory = fn() -> Error;
        let error_cases: [(&str, ErrorFactory); 3] = [
            ("io", || Error::Io(std::io::Error::other("table io down"))),
            ("busy", || {
                Error::ResourceExhausted("owner table busy".into())
            }),
            ("backend", || Error::backend_message("table rpc down")),
        ];

        for (label, make_err) in error_cases {
            // Page 0 error on table & volume scans.
            let (backend, _) = scripted_owner_backend(vec![Err(make_err())], vec![]);
            let err = backend.load_table_owners().unwrap_err();
            assert_eq!(
                err.kind(),
                make_err().kind(),
                "table page0/{label}: {err:?}"
            );

            let (backend, _) = scripted_owner_backend(vec![Err(make_err())], vec![]);
            let err = backend.load_volume_meta().unwrap_err();
            assert_eq!(
                err.kind(),
                make_err().kind(),
                "volume page0/{label}: {err:?}"
            );

            // Page 1 error after valid page 0.
            let (backend, queries) = scripted_owner_backend(
                vec![
                    Ok(QueryResp {
                        items: vec![TableOwnerStateBackend::record(
                            KIND_VOLUME_OWNER,
                            "res-000",
                            br#"{"owner":"alice"}"#.to_vec(),
                        )],
                        last_evaluated_key: Some(TableOwnerStateBackend::key(
                            KIND_VOLUME_OWNER,
                            "res-000",
                        )),
                        scanned_count: 1,
                    }),
                    Err(make_err()),
                ],
                vec![],
            );
            let err = backend.load_volume_meta().unwrap_err();
            assert_eq!(
                err.kind(),
                make_err().kind(),
                "volume page1/{label}: {err:?}"
            );
            assert_eq!(queries.load(Ordering::SeqCst), 2);

            // Point read storage error.
            let (backend, _) = scripted_owner_backend(vec![], vec![Err(make_err())]);
            let err = backend.find_volume_meta("vol-a").unwrap_err();
            assert_eq!(err.kind(), make_err().kind(), "point/{label}: {err:?}");
        }
    }
}
