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

    fn scripted_owner_backend(
        query_pages: Vec<Result<QueryResp>>,
        get_responses: Vec<Result<GetItemResp>>,
    ) -> (TableOwnerStateBackend, Arc<AtomicUsize>) {
        let queries = Arc::new(AtomicUsize::new(0));
        let q_count = Arc::clone(&queries);
        let query_pages = Mutex::new(VecDeque::from(query_pages));
        let get_responses = Mutex::new(VecDeque::from(get_responses));
        let mem = Arc::new(MemTable::new());
        let client = contracts::test_support::HookedTable::new(mem.clone())
            .on_query(move |port, req| {
                q_count.fetch_add(1, Ordering::SeqCst);
                if let Some(next) = query_pages.lock().pop_front() {
                    return next;
                }
                port.query(req)
            })
            .on_get(move |port, req| {
                if let Some(next) = get_responses.lock().pop_front() {
                    return next;
                }
                port.get_item(req)
            })
            .platform_client(mem);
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

    pub(crate) fn raw_put(tables: &PlatformTableClient, item: Item) {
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

    fn item_with(kind: &str, id: Option<AttributeValue>, val: Option<AttributeValue>) -> Item {
        let mut item = Item::from([("resource_kind".into(), AttributeValue::S(kind.into()))]);
        if let Some(id) = id {
            item.insert("resource_id".into(), id);
        }
        if let Some(val) = val {
            item.insert("val".into(), val);
        }
        item
    }

    fn single_page(items: Vec<Item>, cursor: Option<TableKey>) -> Result<QueryResp> {
        let scanned_count = items.len();
        Ok(QueryResp {
            items,
            last_evaluated_key: cursor,
            scanned_count,
        })
    }

    fn assert_corruption<T: std::fmt::Debug>(res: Result<T>, label: &str, secrets: &[&str]) {
        let err = res.expect_err(&format!("{label}: expected Corruption error"));
        assert!(
            matches!(err, Error::Corruption(_)),
            "{label}: expected Error::Corruption, got {err:?}"
        );
        assert_no_raw_payload(&err, secrets);
    }

    fn alice_vol_meta() -> VolumeOwnerMeta {
        VolumeOwnerMeta {
            owner: Some("alice".into()),
            namespace: Some("alice".into()),
            ..Default::default()
        }
    }

    pub(crate) fn test_paginated_owner_tables(
        pages: usize,
        trailing_cursor: bool,
    ) -> (PlatformTableClient, Arc<AtomicUsize>) {
        let queries = Arc::new(AtomicUsize::new(0));
        let q_count = Arc::clone(&queries);
        let mem = Arc::new(MemTable::new());
        let client = contracts::test_support::HookedTable::new(mem.clone())
            .on_query(move |_, req| {
                let kind = match req.key_condition.expr_attr_values.get(":k") {
                    Some(AttributeValue::S(k)) => k.as_str(),
                    _ => "unknown",
                };
                let page_idx = q_count.fetch_add(1, Ordering::SeqCst);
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
                let has_more = page_idx + 1 < pages || trailing_cursor;
                let last_evaluated_key =
                    has_more.then(|| TableOwnerStateBackend::key(kind, &resource_id));
                Ok(QueryResp {
                    items: vec![item],
                    last_evaluated_key,
                    scanned_count: 1,
                })
            })
            .platform_client(mem);
        (client, queries)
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
        let bad_items = |kind: &str, valid_val: &[u8]| -> Vec<(&'static str, Item)> {
            let val = || Some(AttributeValue::B(valid_val.to_vec()));
            vec![
                ("missing resource_id", item_with(kind, None, val())),
                (
                    "non-string resource_id (binary)",
                    item_with(
                        kind,
                        Some(AttributeValue::B(b"secret-bin-id".to_vec())),
                        val(),
                    ),
                ),
                (
                    "non-string resource_id (number)",
                    item_with(kind, Some(AttributeValue::N("42".into())), val()),
                ),
                (
                    "empty resource_id",
                    item_with(kind, Some(AttributeValue::S(String::new())), val()),
                ),
                (
                    "whitespace resource_id",
                    item_with(kind, Some(AttributeValue::S("   ".into())), val()),
                ),
                (
                    "wrong resource_kind",
                    item_with("other", Some(AttributeValue::S("res-1".into())), val()),
                ),
            ]
        };

        let secrets = ["secret-bin-id", "secret-alice"];
        for (case, bad_item) in bad_items(KIND_TABLE_OWNER, b"secret-alice") {
            let valid =
                TableOwnerStateBackend::record(KIND_TABLE_OWNER, "valid-tbl", b"alice".to_vec());
            let (backend, _) =
                scripted_owner_backend(vec![single_page(vec![valid, bad_item], None)], vec![]);
            assert_corruption(
                backend.load_table_owners(),
                &format!("table/{case}"),
                &secrets,
            );
        }

        let valid_vol_val = br#"{"owner":"secret-alice","namespace":"alice"}"#;
        for (case, bad_item) in bad_items(KIND_VOLUME_OWNER, valid_vol_val) {
            let valid = TableOwnerStateBackend::record(
                KIND_VOLUME_OWNER,
                "vol-valid",
                valid_vol_val.to_vec(),
            );
            let (backend, _) = scripted_owner_backend(
                vec![single_page(vec![valid, bad_item.clone()], None)],
                vec![Ok(GetItemResp {
                    item: Some(bad_item),
                })],
            );
            assert_corruption(
                backend.load_volume_meta(),
                &format!("volume list/{case}"),
                &secrets,
            );
            assert_corruption(
                backend.find_volume_meta("vol-target"),
                &format!("volume point/{case}"),
                &secrets,
            );
        }

        // Point read returning a row for a different resource_id must also fail with Corruption.
        let mismatched =
            TableOwnerStateBackend::record(KIND_VOLUME_OWNER, "vol-other", valid_vol_val.to_vec());
        let (backend, _) = scripted_owner_backend(
            vec![],
            vec![Ok(GetItemResp {
                item: Some(mismatched),
            })],
        );
        assert_corruption(
            backend.find_volume_meta("vol-expected"),
            "volume point/mismatched resource_id",
            &["secret-alice"],
        );
    }

    #[test]
    fn rejects_bad_val_and_payload_without_partial_map() {
        let bad_vals =
            |kind: &str, id: &str| -> Vec<(&'static str, Item, &'static [&'static str])> {
                let id = || Some(AttributeValue::S(id.into()));
                vec![
                    (
                        "missing val",
                        item_with(kind, id(), None),
                        &["secret-string-val-payload", "987654321"],
                    ),
                    (
                        "string val",
                        item_with(
                            kind,
                            id(),
                            Some(AttributeValue::S("secret-string-val-payload".into())),
                        ),
                        &["secret-string-val-payload", "987654321"],
                    ),
                    (
                        "number val",
                        item_with(kind, id(), Some(AttributeValue::N("987654321".into()))),
                        &["secret-string-val-payload", "987654321"],
                    ),
                    (
                        "null val",
                        item_with(kind, id(), Some(AttributeValue::Null)),
                        &["secret-string-val-payload", "987654321"],
                    ),
                ]
            };

        let mut table_cases = bad_vals(KIND_TABLE_OWNER, "tbl-bad");
        table_cases.push((
            "invalid utf8",
            TableOwnerStateBackend::record(
                KIND_TABLE_OWNER,
                "tbl-bad-utf8",
                [0xff, 0xfe].into_iter().chain(*b"secret-utf8").collect(),
            ),
            &["secret-utf8"],
        ));
        for (case, bad_item, secrets) in table_cases {
            let tables = PlatformTableClient::from_unified(Arc::new(MemTable::new()));
            let backend = TableOwnerStateBackend::new(tables.clone());
            backend.save_table_owner("tbl-good", "alice").unwrap();
            raw_put(&tables, bad_item);
            assert_corruption(
                backend.load_table_owners(),
                &format!("table/{case}"),
                secrets,
            );
        }

        let mut volume_cases = bad_vals(KIND_VOLUME_OWNER, "vol-bad");
        volume_cases.extend([
            (
                "truncated json",
                TableOwnerStateBackend::record(
                    KIND_VOLUME_OWNER,
                    "vol-bad",
                    b"{secret-raw-json-syntax".to_vec(),
                ),
                &["secret-raw-json-syntax"][..],
            ),
            (
                "wrong top-level json string",
                TableOwnerStateBackend::record(
                    KIND_VOLUME_OWNER,
                    "vol-bad",
                    br#""secret-top-level-token""#.to_vec(),
                ),
                &["secret-top-level-token"][..],
            ),
            (
                "wrong field type",
                TableOwnerStateBackend::record(
                    KIND_VOLUME_OWNER,
                    "vol-bad",
                    br#"{"owner":42,"namespace":"secret-field-ns"}"#.to_vec(),
                ),
                &["secret-field-ns"][..],
            ),
        ]);
        for (case, bad_item, secrets) in volume_cases {
            let tables = PlatformTableClient::from_unified(Arc::new(MemTable::new()));
            let backend = TableOwnerStateBackend::new(tables.clone());
            backend
                .save_volume_meta("vol-good", &alice_vol_meta())
                .unwrap();
            raw_put(&tables, bad_item);

            assert_corruption(
                backend.load_volume_meta(),
                &format!("volume list/{case}"),
                secrets,
            );
            assert_corruption(
                backend.find_volume_meta("vol-bad"),
                &format!("volume point/{case}"),
                secrets,
            );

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
        let cases: Vec<(&str, &str, Item, &str)> = vec![
            (
                KIND_TABLE_OWNER,
                "malformed resource_id",
                item_with(
                    KIND_TABLE_OWNER,
                    None,
                    Some(AttributeValue::B(b"secret-p2-id".to_vec())),
                ),
                "secret-p2-id",
            ),
            (
                KIND_TABLE_OWNER,
                "wrong-type val",
                item_with(
                    KIND_TABLE_OWNER,
                    Some(AttributeValue::S("res-001".into())),
                    Some(AttributeValue::S("secret-p2-str-val".into())),
                ),
                "secret-p2-str-val",
            ),
            (
                KIND_TABLE_OWNER,
                "invalid utf8",
                TableOwnerStateBackend::record(
                    KIND_TABLE_OWNER,
                    "res-001",
                    [0xff].into_iter().chain(*b"secret-p2").collect(),
                ),
                "secret-p2",
            ),
            (
                KIND_VOLUME_OWNER,
                "malformed resource_id",
                item_with(
                    KIND_VOLUME_OWNER,
                    None,
                    Some(AttributeValue::B(br#"{"owner":"secret-p2-vol"}"#.to_vec())),
                ),
                "secret-p2-vol",
            ),
            (
                KIND_VOLUME_OWNER,
                "wrong-type val",
                item_with(
                    KIND_VOLUME_OWNER,
                    Some(AttributeValue::S("res-001".into())),
                    Some(AttributeValue::S("secret-p2-vol-val".into())),
                ),
                "secret-p2-vol-val",
            ),
            (
                KIND_VOLUME_OWNER,
                "malformed volume json",
                TableOwnerStateBackend::record(
                    KIND_VOLUME_OWNER,
                    "res-001",
                    br#""secret-p2-bad-json""#.to_vec(),
                ),
                "secret-p2-bad-json",
            ),
        ];

        for (kind, case, bad_item, secret) in cases {
            let valid_val = if kind == KIND_VOLUME_OWNER {
                br#"{"owner":"alice","namespace":"alice"}"#.as_slice()
            } else {
                b"alice".as_slice()
            };
            let page1 = single_page(
                vec![TableOwnerStateBackend::record(
                    kind,
                    "res-000",
                    valid_val.to_vec(),
                )],
                Some(TableOwnerStateBackend::key(kind, "res-000")),
            );
            let (backend, queries) =
                scripted_owner_backend(vec![page1, single_page(vec![bad_item], None)], vec![]);
            let res = if kind == KIND_VOLUME_OWNER {
                backend.load_volume_meta().map(|_| ())
            } else {
                backend.load_table_owners().map(|_| ())
            };
            assert_corruption(res, &format!("{kind} page2/{case}"), &[secret]);
            assert_eq!(queries.load(Ordering::SeqCst), 2);
        }
    }

    #[test]
    fn propagates_storage_errors_on_paginated_and_point_reads() {
        use model::ErrorKind;

        type ErrorCase = (&'static str, fn() -> Error, ErrorKind);
        let error_cases: [ErrorCase; 3] = [
            (
                "io",
                || Error::Io(std::io::Error::other("table io down")),
                ErrorKind::Io,
            ),
            (
                "busy",
                || Error::ResourceExhausted("owner table busy".into()),
                ErrorKind::ResourceExhausted,
            ),
            (
                "backend",
                || Error::backend_message("table rpc down"),
                ErrorKind::Backend,
            ),
        ];

        for (label, make_err, expected_kind) in error_cases {
            let (backend, _) = scripted_owner_backend(vec![Err(make_err())], vec![]);
            assert_eq!(
                backend.load_table_owners().unwrap_err().kind(),
                expected_kind,
                "table page0/{label}"
            );

            let (backend, _) = scripted_owner_backend(vec![Err(make_err())], vec![]);
            assert_eq!(
                backend.load_volume_meta().unwrap_err().kind(),
                expected_kind,
                "volume page0/{label}"
            );

            let page0 = single_page(
                vec![TableOwnerStateBackend::record(
                    KIND_VOLUME_OWNER,
                    "res-000",
                    br#"{"owner":"alice"}"#.to_vec(),
                )],
                Some(TableOwnerStateBackend::key(KIND_VOLUME_OWNER, "res-000")),
            );
            let (backend, queries) = scripted_owner_backend(vec![page0, Err(make_err())], vec![]);
            assert_eq!(
                backend.load_volume_meta().unwrap_err().kind(),
                expected_kind,
                "volume page1/{label}"
            );
            assert_eq!(queries.load(Ordering::SeqCst), 2);

            let (backend, _) = scripted_owner_backend(vec![], vec![Err(make_err())]);
            assert_eq!(
                backend.find_volume_meta("vol-a").unwrap_err().kind(),
                expected_kind,
                "point/{label}"
            );
        }
    }
}
