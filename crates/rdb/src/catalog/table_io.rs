//! Leaf table I/O for [`RdbCatalog`]; depends on neither bootstrap, publication, nor epoch logic.

use super::RdbCatalog;
use contracts::{
    rdb::{RdbError, RdbResult},
    table::{
        AttributeValue, ConditionExpr, DeleteItemReq, GetItemReq, Item, KeyCondition, KeyScalar,
        PutItemReq, QueryReq, ReturnValues, TableId, TableKey,
    },
};

pub(super) fn table_key(pk: &str, sk: Option<&str>) -> TableKey {
    TableKey {
        pk: KeyScalar::String(pk.to_owned()),
        sk: sk.map(|v| KeyScalar::String(v.to_owned())),
    }
}

impl RdbCatalog {
    pub(super) fn get_raw(
        &self,
        table_id: TableId,
        pk: &str,
        sk: Option<&str>,
    ) -> RdbResult<Option<Item>> {
        self.client
            .tables()
            .get_item(&GetItemReq {
                table_id,
                key: table_key(pk, sk),
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: Default::default(),
            })
            .map(|resp| resp.item)
            .map_err(RdbError::from_model_error)
    }

    pub(super) fn put_raw(&self, table_id: TableId, item: Item) -> RdbResult<()> {
        self.put_raw_conditional(table_id, item, None)
            .map_err(RdbError::from_model_error)
    }

    pub(super) fn put_raw_conditional(
        &self,
        table_id: TableId,
        item: Item,
        condition: Option<ConditionExpr>,
    ) -> model::Result<()> {
        self.client
            .tables()
            .put_item(&PutItemReq {
                table_id,
                item,
                condition,
                return_values: ReturnValues::None,
            })
            .map(|_| ())
    }

    pub(super) fn delete_raw(
        &self,
        table_id: TableId,
        pk: &str,
        sk: Option<&str>,
    ) -> RdbResult<()> {
        self.client
            .tables()
            .delete_item(&DeleteItemReq {
                table_id,
                key: table_key(pk, sk),
                condition: None,
                return_values: ReturnValues::None,
            })
            .map(|_| ())
            .map_err(RdbError::from_model_error)
    }

    pub(super) fn partition(
        table_id: TableId,
        pk_attr: &str,
        pk_val: &str,
        limit: usize,
    ) -> QueryReq {
        QueryReq {
            table_id,
            index_name: None,
            key_condition: KeyCondition {
                expression: format!("{pk_attr} = :pk"),
                expr_attr_names: Default::default(),
                expr_attr_values: [(":pk".into(), AttributeValue::S(pk_val.to_owned()))].into(),
            },
            filter: None,
            selection: Default::default(),
            expr_attr_names: Default::default(),
            consistent_read: true,
            scan_index_forward: true,
            limit,
            exclusive_start_key: None,
        }
    }

    pub(super) fn query_pk(
        &self,
        table_id: TableId,
        pk_attr: &str,
        pk_val: &str,
    ) -> RdbResult<Vec<Item>> {
        let mut items = Vec::new();
        let mut cursor = None;
        loop {
            let page = self
                .client
                .tables()
                .query(&QueryReq {
                    exclusive_start_key: cursor,
                    ..Self::partition(table_id, pk_attr, pk_val, 512)
                })
                .map_err(RdbError::from_model_error)?;
            items.extend(page.items);
            cursor = page.last_evaluated_key;
            if cursor.is_none() {
                break;
            }
        }
        Ok(items)
    }
}
