//! The same permission-filtered ListObjectsV2 cursor and request budget as the catalog.
use super::{ConsoleHttpHandler, Query, visible_catalog_buckets};
use crate::user::browser::{self, Request, source_error};
use crate::user_storage::{Catalog, Entry};
use async_trait::async_trait;
use dashboard::data_source::*;
use model::Error;
use std::sync::Arc;

struct S3<'a> {
    handler: &'a ConsoleHttpHandler,
    cookie: &'a str,
    access: Arc<auth::user::Access>,
    catalog: Arc<dyn Catalog>,
    visible: Vec<String>,
}

impl ConsoleHttpHandler {
    pub(super) async fn browse_s3(
        &self,
        cookie: &str,
        access: auth::user::Access,
        request: Request,
    ) -> model::Result<super::Response<super::Full<super::Bytes>>> {
        let catalog = self.user_catalog.clone().ok_or(Error::NotFound)?;
        let visible = visible_catalog_buckets(catalog.as_ref(), &access)?;
        let source = S3 {
            handler: self,
            cookie,
            access: Arc::new(access),
            catalog,
            visible,
        };
        let response = request.execute(&source).await;
        if matches!(response, Err(DataSourceError::AccessDenied { .. })) {
            return Ok(super::text(403, "Access denied"));
        }
        let response = response.map_err(|e| match e {
            DataSourceError::NotFound(_) => Error::NotFound,
            DataSourceError::InvalidArgument(m) => Error::InvalidArgument(m.into()),
            _ => Error::backend_message("Object browser failed"),
        })?;
        super::catalog_json(&response)
    }
}

fn row(entry: Entry, preview: Value) -> Vec<Value> {
    vec![
        Value::String(entry.key),
        Value::Int(entry.size as i64),
        entry
            .modified_unix_seconds
            .map_or(Value::Null, |n| Value::Int(n as i64)),
        entry.version.map_or(Value::Null, Value::String),
        entry.content_hash.map_or(Value::Null, Value::String),
        preview,
    ]
}

#[async_trait]
impl DataSource for S3<'_> {
    async fn list_containers(&self) -> Result<Vec<Container>, DataSourceError> {
        Ok(self
            .visible
            .iter()
            .map(|b| browser::container(b.clone(), "bucket"))
            .collect())
    }
    async fn list_collections(&self, id: &str) -> Result<Vec<Collection>, DataSourceError> {
        if !self.visible.iter().any(|b| b == id) {
            return Err(source_error(Error::Unauthorized));
        }
        Ok(vec![browser::collection(id, "Objects", "objects")])
    }
    async fn describe(&self, c: &Collection) -> Result<CollectionSchema, DataSourceError> {
        if !self.list_collections(&c.container_id).await?.contains(c) {
            return Err(source_error(Error::NotFound));
        }
        Ok(browser::schema(
            c,
            &[
                ("key", "string", true),
                ("size", "bytes", false),
                ("modified", "unix seconds", false),
                ("version", "string", false),
                ("hash", "string", false),
                ("preview", "first 4 KiB", false),
            ],
        ))
    }
    async fn page(&self, r: &PageRequest) -> Result<PageResult, DataSourceError> {
        r.validate()?;
        let schema = self.describe(&r.collection).await?;
        let bucket = &r.collection.container_id;
        let query = Query {
            bucket: Some(bucket.clone()),
            prefix: String::new(),
            after: r.cursor.clone(),
            limit: r.limit.min(64) as usize,
            folders: false,
        };
        let page = self
            .handler
            .catalog_page(
                self.cookie,
                self.catalog.clone(),
                self.access.clone(),
                bucket,
                &query,
            )
            .await
            .map_err(source_error)?;
        Ok(PageResult {
            schema,
            rows: page
                .objects
                .into_iter()
                .map(|e| row(e, Value::Null))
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
        self.describe(c).await?;
        let [(field, Value::String(key))] = key.values.as_slice() else {
            return Err(DataSourceError::InvalidArgument(
                "Expected object key".into(),
            ));
        };
        let bucket = c.container_id.clone();
        if field != "key"
            || key.is_empty()
            || key.len() > 4096
            || !self.access.visible(&bucket, key)
        {
            return Err(source_error(Error::Unauthorized));
        }
        let permit = self
            .handler
            .authority
            .try_acquire_catalog_slot()
            .map_err(source_error)?;
        let catalog = self.catalog.clone();
        let key = key.clone();
        match tokio::task::spawn_blocking(move || {
            let _permit = permit;
            catalog.preview(&bucket, &key)
        })
        .await
        .map_err(|_| source_error(Error::backend_message("Preview failed")))?
        {
            Ok((entry, bytes)) => Ok(Some(row(
                entry,
                String::from_utf8(bytes)
                    .map(Value::String)
                    .unwrap_or_else(|e| Value::Bytes(e.into_bytes())),
            ))),
            Err(Error::NotFound) => Ok(None),
            Err(e) => Err(source_error(e)),
        }
    }
}
