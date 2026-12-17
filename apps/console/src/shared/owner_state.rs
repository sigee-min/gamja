//! User Portal table and volume owner metadata in `_gamja.console.owners`.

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
    fn save_table_owner(&self, table: &str, owner: &str) -> Result<()>;
    fn remove_table_owner(&self, table: &str) -> Result<()>;
    fn load_volume_meta(&self) -> Result<BTreeMap<String, VolumeOwnerMeta>>;
    fn find_volume_meta(&self, volume_id: &str) -> Result<Option<VolumeOwnerMeta>>;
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

}

impl OwnerStateBackend for TableOwnerStateBackend {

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

}

