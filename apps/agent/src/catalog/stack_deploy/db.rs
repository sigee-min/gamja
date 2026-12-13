use super::*;
use contracts::table::{
    AttributeValue as V, ConditionExpr, GetItemReq, Item, KeyCondition, KeyScalar, QueryReq,
    TableKey, TransactWriteAction as Action, TransactWriteReq,
};

pub(super) struct Db<'a> {
    pub table: &'a dyn TablePort,
    pub id: TableId,
    pub t: &'a StackTarget,
}

pub(super) fn pack(v: &impl Serialize) -> Result<Vec<u8>> {
    serde_json::to_vec(v).map_err(storage)
}
pub(super) fn unpack<T: serde::de::DeserializeOwned>(v: &[u8]) -> Result<T> {
    serde_json::from_slice(v).map_err(storage)
}
pub(super) fn condition(name: &str, expected: Option<V>) -> ConditionExpr {
    let (expression, expr_attr_values) = match expected {
        None => ("attribute_not_exists(pk)".to_owned(), BTreeMap::new()),
        Some(v) => (format!("{name} = :v"), BTreeMap::from([(":v".into(), v)])),
    };
    ConditionExpr {
        expression,
        expr_attr_names: BTreeMap::new(),
        expr_attr_values,
    }
}
pub(super) fn payload(item: &Item) -> Result<&[u8]> {
    match item.get("payload") {
        Some(V::B(b)) => Ok(b),
        _ => Err(storage("missing registry payload")),
    }
}
pub(super) fn sk(item: &Item) -> Result<&str> {
    match item.get("sk") {
        Some(V::S(s)) => Ok(s),
        _ => Err(storage("invalid sort key")),
    }
}

impl Db<'_> {
    pub fn prefix(&self, kind: &str) -> String {
        format!("{kind}/{}/{}/", self.t.stack, self.t.target)
    }
    pub fn dep(&self) -> String {
        format!("dep/{}/{}", self.t.stack, self.t.target)
    }
    pub(super) fn key(&self, key: &str) -> TableKey {
        TableKey {
            pk: KeyScalar::String(self.t.account.clone()),
            sk: Some(KeyScalar::String(key.into())),
        }
    }
    pub fn get(&self, key: &str) -> Result<Option<Vec<u8>>> {
        self.table
            .get_item(&GetItemReq {
                table_id: self.id,
                key: self.key(key),
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            })
            .map_err(storage)?
            .item
            .map(|mut item| match item.remove("payload") {
                Some(V::B(bytes)) => Ok(bytes),
                _ => Err(storage("missing registry payload")),
            })
            .transpose()
    }
    pub fn page(
        &self,
        prefix: &str,
        start: Option<&str>,
        limit: usize,
    ) -> Result<(Vec<Item>, Option<String>)> {
        self.query_page(prefix, start, limit, None)
    }

    // Initialize headers written before transactional blocker accounting.
    pub fn count_blockers(&self) -> Result<usize> {
        let mut count = 0;
        for kind in ["pend", "ret"] {
            let prefix = self.prefix(kind);
            let mut cursor = None;
            loop {
                let (rows, next) =
                    self.query_page(&prefix, cursor.as_deref(), 100, Some("sk".into()))?;
                count += rows.len();
                cursor = next;
                if cursor.is_none() {
                    break;
                }
            }
        }
        Ok(count)
    }

    fn query_page(
        &self,
        prefix: &str,
        start: Option<&str>,
        limit: usize,
        projection_expr: Option<String>,
    ) -> Result<(Vec<Item>, Option<String>)> {
        #[cfg(test)]
        super::tests::PAGES.set(super::tests::PAGES.get() + 1);
        if start.is_some_and(|s| !s.starts_with(prefix)) {
            return Err(storage("invalid cursor"));
        }
        let r = self
            .table
            .query(&QueryReq {
                table_id: self.id,
                index_name: None,
                key_condition: KeyCondition {
                    expression: "pk = :p AND begins_with(sk, :s)".into(),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::from([
                        (":p".into(), V::S(self.t.account.clone())),
                        (":s".into(), V::S(prefix.into())),
                    ]),
                },
                filter: None,
                projection_expr,
                expr_attr_names: BTreeMap::new(),
                consistent_read: true,
                scan_index_forward: true,
                limit,
                exclusive_start_key: start.map(|s| self.key(s)),
            })
            .map_err(storage)?;
        let next = match r.last_evaluated_key.map(|k| k.sk) {
            Some(Some(KeyScalar::String(s)))
                if start.is_none_or(|prev| s.as_str() > prev) && s.starts_with(prefix) =>
            {
                Some(s)
            }
            None => None,
            _ => return Err(storage("invalid registry page progression")),
        };
        Ok((r.items, next))
    }
    pub fn write(
        &self,
        key: String,
        value: Option<Vec<u8>>,
        condition: Option<ConditionExpr>,
    ) -> Action {
        let table_id = self.id;
        match value {
            None => Action::Delete {
                table_id,
                key: self.key(&key),
                condition,
            },
            Some(bytes) => Action::Put {
                table_id,
                item: Item::from([
                    ("pk".into(), V::S(self.t.account.clone())),
                    ("sk".into(), V::S(key)),
                    ("payload".into(), V::B(bytes)),
                ]),
                condition,
            },
        }
    }
    pub fn header(&self) -> Result<Option<Header>> {
        let Some(bytes) = self.get(&self.dep())? else {
            return Ok(None);
        };
        let mut h: Header = unpack(&bytes)?;
        if h.revision.is_empty() {
            h.revision.clone_from(&h.etag);
            h.destroy = h.summary.state == Status::Destroying;
        }
        Ok(Some(h))
    }
    pub fn prepare(
        &self,
        previous: Option<String>,
        header: Option<&Header>,
        mut items: Vec<Action>,
    ) -> Result<TransactWriteReq> {
        let mut action = self.write(
            self.dep(),
            header.map(pack).transpose()?,
            Some(condition("row_etag", previous.map(V::S))),
        );
        if let (Some(h), Action::Put { item, .. }) = (header, &mut action) {
            item.insert("row_etag".into(), V::S(h.etag.clone()));
        }
        items.insert(0, action);
        let req = TransactWriteReq::untokenized(items);
        req.validate().map_err(storage)?;
        Ok(req)
    }
}
