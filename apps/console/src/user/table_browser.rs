//! Table and vector collections share the table's keyset and exact item lookup.
use super::{
    browser::{self, Request, source_error},
    rdb::map_data_source_error,
};
use crate::{
    router::user::UserHttpAuth,
    table_view::resolve_table,
    user_ops::{ApiResult, UserApiError, UserOpsService},
    user_tables_ops::TableItemsQueryRequest,
};
use async_trait::async_trait;
use contracts::table::TableSchema;
use dashboard::data_source::*;
use serde_json::Value as Json;

struct Tables<'a> {
    ops: &'a UserOpsService,
    auth: &'a UserHttpAuth,
    vector: bool,
    partition: Option<String>,
    branch: Option<&'a str>,
}

impl UserOpsService {
    pub(crate) async fn browse_tables(
        &self,
        auth: &UserHttpAuth,
        path: Option<&str>,
        vector: bool,
        branch: Option<&str>,
        req: Request,
    ) -> ApiResult<Json> {
        let (table, partition) = match &req {
            Request::Containers => (None, None),
            Request::Collections { container } => (Some(container.as_str()), None),
            Request::Page { request, partition } => (
                Some(request.collection.container_id.as_str()),
                partition.clone(),
            ),
            Request::Item { collection, .. } => (Some(collection.container_id.as_str()), None),
        };
        if table != path {
            return Err(
                model::Error::InvalidArgument("Table must match request path".into()).into(),
            );
        }
        if let Some(name) = table {
            self.authorize_table(auth, name, "describe").await?;
        }
        req.execute(&Tables {
            ops: self,
            auth,
            vector,
            partition,
            branch,
        })
        .await
        .map_err(map_data_source_error)
    }
}

fn error(e: UserApiError) -> DataSourceError {
    match e {
        UserApiError::Core(e) => source_error(e),
        UserApiError::Forbidden(_) | UserApiError::Json { status: 403, .. } => {
            source_error(model::Error::Unauthorized)
        }
        _ => source_error(model::Error::backend_message("Table request failed")),
    }
}

fn collections(s: &TableSchema, vector: bool) -> Vec<(Collection, Option<&str>)> {
    if !vector {
        return vec![(browser::collection(&s.name, "Items", "items"), None)];
    }
    s.vector_indexes
        .iter()
        .map(|i| (&i.name, &i.vector_attr, "V"))
        .chain(
            s.multi_vector_indexes
                .iter()
                .map(|i| (&i.name, &i.attribute, "MV")),
        )
        .chain(
            s.sparse_indexes
                .iter()
                .map(|i| (&i.name, &i.attribute, "SV")),
        )
        .map(|(name, attr, kind)| {
            (
                browser::collection(&s.name, name, kind),
                Some(attr.as_str()),
            )
        })
        .collect()
}

fn shape<'a>(
    s: &'a TableSchema,
    c: &Collection,
    vector: bool,
) -> Result<(CollectionSchema, Option<&'a str>), DataSourceError> {
    let (_, attr) = collections(s, vector)
        .into_iter()
        .find(|(candidate, _)| candidate == c)
        .ok_or_else(|| source_error(model::Error::NotFound))?;
    let mut fields = vec![("pk", "partition key", true)];
    if s.key_schema.sort_key.is_some() {
        fields.push(("sk", "sort key", true))
    }
    if vector {
        fields.extend([("dimensions", "int", false), ("norm", "float", false)])
    }
    fields.push(("item", "DynamoDB JSON", false));
    Ok((browser::schema(c, &fields), attr))
}

fn vector_stats(value: &Json, kind: &str) -> Option<(Value, Value)> {
    let values = value.get(kind)?.as_array()?;
    let dimensions = match kind {
        "MV" => values.first()?.as_array()?.len(),
        "SV" => values
            .iter()
            .filter_map(|v| v[0].as_u64())
            .max()?
            .checked_add(1)? as usize,
        _ => values.len(),
    };
    let mut norm = 0.0_f64;
    for value in values {
        match kind {
            "MV" => {
                for n in value.as_array()? {
                    norm = norm.hypot(n.as_f64()?);
                }
            }
            "SV" => norm = norm.hypot(value[1].as_f64()?),
            _ => norm = norm.hypot(value.as_f64()?),
        }
    }
    Some((Value::Int(dimensions as i64), Value::Float(norm)))
}

fn row(s: &TableSchema, c: &Collection, attr: Option<&str>, item: Json) -> Option<Vec<Value>> {
    let mut cells = Vec::new();
    for k in std::iter::once(&s.key_schema.partition_key).chain(s.key_schema.sort_key.iter()) {
        let raw = item.get(&k.name)?.as_object()?.values().next()?.as_str()?;
        cells.push(Value::String(raw.into()));
    }
    if let Some(attr) = attr {
        let (dims, norm) = vector_stats(item.get(attr)?, &c.kind)?;
        cells.extend([dims, norm]);
    }
    cells.push(Value::Json(item));
    Some(cells)
}

impl Tables<'_> {
    async fn resolve(&self, id: &str) -> Result<TableSchema, DataSourceError> {
        let name = id.to_owned();
        self.ops
            .run_table_blocking("Describe table failed", move |pool, ctrl| {
                Ok(resolve_table(pool, ctrl, &name)?.0)
            })
            .await
            .map_err(source_error)
    }
}

#[async_trait]
impl DataSource for Tables<'_> {
    async fn list_containers(&self) -> Result<Vec<Container>, DataSourceError> {
        Ok(self
            .ops
            .list_tables(self.auth)
            .await
            .map_err(error)?
            .tables
            .into_iter()
            .filter(|t| {
                !self.vector
                    || !t.vector_indexes.is_empty()
                    || !t.multi_vector_indexes.is_empty()
                    || !t.sparse_indexes.is_empty()
            })
            .map(|t| browser::container(t.name, "table"))
            .collect())
    }
    async fn list_collections(&self, id: &str) -> Result<Vec<Collection>, DataSourceError> {
        Ok(collections(&self.resolve(id).await?, self.vector)
            .into_iter()
            .map(|(c, _)| c)
            .collect())
    }
    async fn describe(&self, c: &Collection) -> Result<CollectionSchema, DataSourceError> {
        Ok(shape(&self.resolve(&c.container_id).await?, c, self.vector)?.0)
    }
    async fn page(&self, r: &PageRequest) -> Result<PageResult, DataSourceError> {
        r.validate()?;
        let c = &r.collection;
        let req = TableItemsQueryRequest {
            mode: if self.partition.is_some() {
                "query"
            } else {
                "scan"
            }
            .into(),
            pk: self.partition.clone(),
            sk: None,
            cursor: r.cursor.clone(),
            limit: Some(r.limit as usize),
            branch_name: self.branch.map(str::to_owned),
            as_of_ms: None,
        };
        let (s, page) = self
            .ops
            .query_table_items(self.auth, &c.container_id, req)
            .await
            .map_err(error)?;
        let (schema, attr) = shape(&s, c, self.vector)?;
        Ok(PageResult {
            schema,
            rows: page
                .items
                .into_iter()
                .filter_map(|item| row(&s, c, attr, item))
                .collect(),
            next_cursor: page.next_cursor,
            truncated: false,
        })
    }
    async fn get_item(
        &self,
        c: &Collection,
        key: &ItemKey,
    ) -> Result<Option<Vec<Value>>, DataSourceError> {
        let part = |name: &str| {
            key.values
                .iter()
                .find(|(k, _)| k == name)
                .and_then(|(_, v)| v.as_str())
                .map(str::to_owned)
        };
        let req = TableItemsQueryRequest {
            mode: "get".into(),
            pk: part("pk"),
            sk: part("sk"),
            cursor: None,
            limit: Some(1),
            branch_name: self.branch.map(str::to_owned),
            as_of_ms: None,
        };
        let (s, page) = self
            .ops
            .query_table_items(self.auth, &c.container_id, req)
            .await
            .map_err(error)?;
        let (_, attr) = shape(&s, c, self.vector)?;
        Ok(page
            .items
            .into_iter()
            .next()
            .and_then(|item| row(&s, c, attr, item)))
    }
}

#[test]
fn dense_sparse_and_multi_vector_statistics() {
    use serde_json::json;
    for (kind, value, dimensions) in [
        ("V", json!({"V":[3,4]}), 2),
        ("SV", json!({"SV":[[0,3],[8,4]]}), 9),
        ("MV", json!({"MV":[[3,0],[0,4]]}), 2),
    ] {
        assert_eq!(
            vector_stats(&value, kind),
            Some((Value::Int(dimensions), Value::Float(5.0)))
        );
    }
    assert_eq!(vector_stats(&json!({"S":"missing"}), "V"), None);
}
