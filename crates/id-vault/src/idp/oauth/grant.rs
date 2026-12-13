//! Conditional grant consumption and issuance through the table transaction port.
use super::*;
use contracts::table::{ConditionExpr, TransactWriteReq};

impl OidcIdp {
    pub(super) fn consume_action(
        &self,
        pk: &str,
        grant: &impl Serialize,
        raw: String,
        expiry: u64,
        family: Option<&str>,
    ) -> Result<TransactWriteAction> {
        let item = encode_json_item(pk, SK_META, grant, |item| {
            set_ttl(item, Some(expiry));
            item.insert("used".into(), AttributeValue::Bool(true));
            if let Some(id) = family {
                item.insert("gsi_family_id_pk".into(), AttributeValue::S(id.into()));
            }
        })?;
        Ok(TransactWriteAction::Put {
            table_id: self.store.ids.idp_tokens,
            item,
            condition: Some(unused_condition(raw)),
        })
    }

    pub(in crate::idp) fn commit_grant(&self, items: Vec<TransactWriteAction>) -> Result<()> {
        self.store
            .table
            .transact_write(&TransactWriteReq {
                client_request_token: None,
                items,
            })
            .map_err(|e| match e {
                Error::Conflict(_) => Error::Unauthorized,
                other => other,
            })?;
        Ok(())
    }
}
fn unused_condition(prev_payload: String) -> ConditionExpr {
    let expr_attr_values = BTreeMap::from([
        (":false".to_owned(), AttributeValue::Bool(false)),
        (":prev".to_owned(), AttributeValue::S(prev_payload)),
    ]);
    ConditionExpr {
        expression: "attribute_exists(pk) AND payload = :prev AND (used = :false OR attribute_not_exists(used))".to_owned(),
        expr_attr_names: BTreeMap::new(),
        expr_attr_values,
    }
}
