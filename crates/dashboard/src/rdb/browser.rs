//! [`RdbBrowser`] implementing [`crate::data_source::DataSource`] and a read-only SQL runner
//! over the `gw-rdb` AWS RDS Data API.

use super::{
    NO_PRIMARY_KEY_NOTICE, RdbTarget, SQL_RUNNER_MAX_BYTES, SQL_RUNNER_MAX_ROWS,
    SQL_RUNNER_TIMEOUT_SECS,
    client::{
        AwsField, DataApiBeginTxRequest, DataApiExecuteRequest, DataApiResultCap,
        DataApiRollbackTxRequest, DataApiSqlParameter, RdsDataApiTransport, field_from_value,
        field_to_value,
    },
    sql::{
        attach_rollback_failure, build_keyset_predicate, decode_cursor, encode_cursor,
        format_rollback_failure, quote_ident, resolve_key_columns, type_hint_for_sql_type,
        typed_param_expr, validate_unique_item_key,
    },
};
use crate::data_source::{
    Collection, CollectionSchema, Container, DataSource, DataSourceError, FieldSpec, ItemKey,
    PageRequest, PageResult, Value,
};
use async_trait::async_trait;
use contracts::rdb::ExecuteStatementRequest;
use std::{
    collections::{BTreeMap, HashSet},
    sync::Arc,
    time::Duration,
};

pub use super::{RdbSqlRunnerColumn, RdbSqlRunnerResult};

const ROLLBACK_MAX_ATTEMPTS: usize = 3;
const ROLLBACK_RETRY_BACKOFF: Duration = Duration::from_millis(10);

/// Console RDB browser over the `gw-rdb` Data API.
pub struct RdbBrowser {
    transport: Arc<dyn RdsDataApiTransport>,
    target: RdbTarget,
}

impl RdbBrowser {
    pub fn new(transport: Arc<dyn RdsDataApiTransport>, target: RdbTarget) -> Self {
        Self { transport, target }
    }

    pub fn target(&self) -> &RdbTarget {
        &self.target
    }

    /// Execute one SQL statement inside an explicit read-only transaction:
    /// `BeginTransaction` -> `SET TRANSACTION READ ONLY` -> `SET LOCAL statement_timeout = '30s'`
    /// -> statement (with `x-gamja-result-max-rows: 1000` and `x-gamja-result-max-bytes: 1048576`)
    /// -> `RollbackTransaction`.
    pub async fn run_sql_readonly(
        &self,
        database: Option<&str>,
        schema: Option<&str>,
        sql: &str,
    ) -> Result<RdbSqlRunnerResult, DataSourceError> {
        let trimmed = sql.trim();
        if trimmed.is_empty() {
            return Err(DataSourceError::InvalidArgument(
                "SQL statement must not be empty".into(),
            ));
        }

        let db = database
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.target.database)
            .to_owned();
        let sch = schema
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.target.schema)
            .to_owned();

        let tx = self
            .transport
            .begin_transaction(&DataApiBeginTxRequest {
                resource_arn: self.target.resource_arn.clone(),
                secret_arn: Some(self.target.secret_arn.clone()),
                database: Some(db.clone()),
                schema: Some(sch.clone()),
            })
            .await?;

        let tx_id = tx.transaction_id;
        let exec_result = self
            .execute_readonly_in_tx(&tx_id, &db, &sch, trimmed)
            .await;

        let rollback_result = self.rollback_tx_reliable(&tx_id).await;

        match (exec_result, rollback_result) {
            (Ok(resp), Ok(())) => {
                let columns = resp
                    .response
                    .column_metadata
                    .unwrap_or_default()
                    .into_iter()
                    .map(|c| RdbSqlRunnerColumn {
                        name: if c.label.is_empty() { c.name } else { c.label },
                        data_type: c.type_name,
                        nullable: c.nullable != 0,
                    })
                    .collect();
                let rows = decode_records(resp.response.records);
                let row_count = rows.len();
                let truncated = resp.truncated;
                let truncation_notice = truncated.then(|| {
                    format!(
                        "Results truncated at {SQL_RUNNER_MAX_ROWS} rows or 1 MiB limit; refine your query with WHERE or LIMIT."
                    )
                });
                Ok(RdbSqlRunnerResult {
                    columns,
                    rows,
                    row_count,
                    truncated,
                    truncation_notice,
                    request_id: resp.request_id,
                })
            }
            (Ok(_), Err(rb_err)) => Err(format_rollback_failure(rb_err)),
            (Err(exec_err), Ok(())) => Err(exec_err),
            (Err(exec_err), Err(rb_err)) => Err(attach_rollback_failure(exec_err, rb_err)),
        }
    }

    async fn rollback_tx_reliable(&self, tx_id: &str) -> Result<(), DataSourceError> {
        let req = DataApiRollbackTxRequest {
            resource_arn: self.target.resource_arn.clone(),
            secret_arn: Some(self.target.secret_arn.clone()),
            transaction_id: tx_id.to_owned(),
        };
        let mut last_err = None;
        for attempt in 0..ROLLBACK_MAX_ATTEMPTS {
            match self.transport.rollback_transaction(&req).await {
                Ok(_) => return Ok(()),
                Err(err) => {
                    let retryable = matches!(
                        err,
                        DataSourceError::Backend { .. } | DataSourceError::Timeout { .. }
                    );
                    last_err = Some(err);
                    if !retryable || attempt + 1 == ROLLBACK_MAX_ATTEMPTS {
                        break;
                    }
                    tokio::time::sleep(ROLLBACK_RETRY_BACKOFF).await;
                }
            }
        }
        Err(last_err.unwrap_or_else(|| DataSourceError::Backend {
            message: "read-only transaction rollback failed".into(),
            request_id: None,
        }))
    }

    fn query_request(
        &self,
        database: &str,
        schema: &str,
        sql: String,
        parameters: Vec<DataApiSqlParameter>,
    ) -> DataApiExecuteRequest {
        DataApiExecuteRequest {
            request: ExecuteStatementRequest {
                resource_arn: self.target.resource_arn.clone(),
                secret_arn: Some(self.target.secret_arn.clone()),
                sql,
                database: Some(database.to_owned()),
                schema: Some(schema.to_owned()),
                parameters,
                transaction_id: None,
                include_result_metadata: true,
                continue_after_timeout: false,
                format_records_as: None,
            },
            result_cap: None,
        }
    }

    async fn execute_readonly_in_tx(
        &self,
        tx_id: &str,
        database: &str,
        schema: &str,
        sql: &str,
    ) -> Result<super::client::DataApiExecuteResponse, DataSourceError> {
        let mut set_ro = self.query_request(
            database,
            schema,
            "SET TRANSACTION READ ONLY".to_owned(),
            Vec::new(),
        );
        set_ro.request.transaction_id = Some(tx_id.to_owned());
        set_ro.request.include_result_metadata = false;
        self.transport.execute_statement(&set_ro).await?;

        let mut set_timeout = self.query_request(
            database,
            schema,
            format!("SET LOCAL statement_timeout = '{SQL_RUNNER_TIMEOUT_SECS}s'"),
            Vec::new(),
        );
        set_timeout.request.transaction_id = Some(tx_id.to_owned());
        set_timeout.request.include_result_metadata = false;
        self.transport.execute_statement(&set_timeout).await?;

        let mut stmt = self.query_request(database, schema, sql.to_owned(), Vec::new());
        stmt.request.transaction_id = Some(tx_id.to_owned());
        stmt.result_cap = Some(DataApiResultCap {
            max_rows: Some(SQL_RUNNER_MAX_ROWS),
            max_bytes: Some(SQL_RUNNER_MAX_BYTES),
        });
        self.transport.execute_statement(&stmt).await
    }

    async fn execute_catalog_query(
        &self,
        database: &str,
        sql: &str,
        parameters: Vec<DataApiSqlParameter>,
    ) -> Result<Vec<Vec<Value>>, DataSourceError> {
        let req = self.query_request(database, &self.target.schema, sql.to_owned(), parameters);
        let resp = self.transport.execute_statement(&req).await?;
        Ok(decode_records(resp.response.records))
    }
}

fn decode_records(records: Option<Vec<Vec<AwsField>>>) -> Vec<Vec<Value>> {
    records
        .unwrap_or_default()
        .iter()
        .map(|row| row.iter().map(field_to_value).collect())
        .collect()
}

#[async_trait]
impl DataSource for RdbBrowser {
    async fn list_containers(&self) -> Result<Vec<Container>, DataSourceError> {
        let rows = self
            .execute_catalog_query(
                &self.target.database,
                "SELECT datname FROM pg_catalog.pg_database WHERE datallowconn = true AND datistemplate = false ORDER BY datname ASC",
                Vec::new(),
            )
            .await?;

        let cluster_name = self.target.cluster_name();
        let cluster_id = format!("cluster:{cluster_name}");
        let mut cluster_meta = BTreeMap::new();
        cluster_meta.insert("resource_arn".to_owned(), self.target.resource_arn.clone());

        let mut containers = Vec::with_capacity(rows.len() + 1);
        containers.push(Container {
            id: cluster_id.clone(),
            name: cluster_name,
            kind: "cluster".to_owned(),
            parent_id: None,
            metadata: cluster_meta,
        });

        for row in rows {
            if let Some(db_name) = row.first().and_then(Value::as_str) {
                containers.push(Container {
                    id: db_name.to_owned(),
                    name: db_name.to_owned(),
                    kind: "database".to_owned(),
                    parent_id: Some(cluster_id.clone()),
                    metadata: BTreeMap::new(),
                });
            }
        }
        Ok(containers)
    }

    async fn list_collections(
        &self,
        container_id: &str,
    ) -> Result<Vec<Collection>, DataSourceError> {
        let db = container_id.trim();
        if db.is_empty() {
            return Err(DataSourceError::InvalidArgument(
                "database container_id must not be empty".into(),
            ));
        }

        let rows = self
            .execute_catalog_query(
                db,
                "SELECT table_schema, table_name, table_type \
                 FROM information_schema.tables \
                 WHERE table_schema NOT IN ('pg_catalog', 'information_schema') \
                 ORDER BY table_schema ASC, table_name ASC",
                Vec::new(),
            )
            .await?;

        let mut collections = Vec::with_capacity(rows.len());
        for row in rows {
            let Some(schema_name) = row.first().and_then(Value::as_str) else {
                continue;
            };
            let Some(table_name) = row.get(1).and_then(Value::as_str) else {
                continue;
            };
            let kind = row
                .get(2)
                .and_then(Value::as_str)
                .unwrap_or("BASE TABLE")
                .to_owned();
            collections.push(Collection {
                id: format!("{schema_name}.{table_name}"),
                container_id: db.to_owned(),
                namespace: Some(schema_name.to_owned()),
                name: table_name.to_owned(),
                kind,
            });
        }
        Ok(collections)
    }

    async fn describe(&self, collection: &Collection) -> Result<CollectionSchema, DataSourceError> {
        let schema_name = collection
            .namespace
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.target.schema);
        let params = vec![
            DataApiSqlParameter {
                name: "schema".to_owned(),
                value: AwsField::String(schema_name.to_owned()),
                type_hint: None,
            },
            DataApiSqlParameter {
                name: "table".to_owned(),
                value: AwsField::String(collection.name.clone()),
                type_hint: None,
            },
        ];

        let col_rows = self
            .execute_catalog_query(
                &collection.container_id,
                "SELECT column_name, ordinal_position, is_nullable, data_type \
                 FROM information_schema.columns \
                 WHERE table_schema = :schema AND table_name = :table \
                 ORDER BY ordinal_position ASC",
                params.clone(),
            )
            .await?;

        if col_rows.is_empty() {
            return Err(DataSourceError::NotFound(format!(
                "table '{schema_name}.{}' not found in database '{}'",
                collection.name, collection.container_id
            )));
        }

        let pk_rows = self
            .execute_catalog_query(
                &collection.container_id,
                "SELECT column_name, ordinal_position \
                 FROM information_schema.key_column_usage \
                 WHERE table_schema = :schema AND table_name = :table \
                 ORDER BY ordinal_position ASC",
                params,
            )
            .await?;

        let key_fields: Vec<String> = pk_rows
            .into_iter()
            .filter_map(|r| r.first().and_then(Value::as_str).map(str::to_owned))
            .collect();
        let key_set: HashSet<&str> = key_fields.iter().map(String::as_str).collect();

        let mut fields = Vec::with_capacity(col_rows.len());
        for (idx, row) in col_rows.into_iter().enumerate() {
            let Some(col_name) = row.first().and_then(Value::as_str) else {
                continue;
            };
            let ordinal = row
                .get(1)
                .and_then(Value::as_i64)
                .and_then(|n| u32::try_from(n).ok())
                .unwrap_or((idx + 1) as u32);
            let nullable = row
                .get(2)
                .and_then(Value::as_str)
                .is_none_or(|s| s.eq_ignore_ascii_case("YES"));
            let data_type = row
                .get(3)
                .and_then(Value::as_str)
                .unwrap_or("text")
                .to_owned();
            fields.push(FieldSpec {
                name: col_name.to_owned(),
                data_type,
                nullable,
                is_key: key_set.contains(col_name),
                ordinal,
            });
        }

        let paging_supported = !key_fields.is_empty();
        let notice = (!paging_supported).then(|| NO_PRIMARY_KEY_NOTICE.to_owned());

        Ok(CollectionSchema {
            collection: collection.clone(),
            fields,
            key_fields,
            paging_supported,
            notice,
        })
    }

    async fn page(&self, req: &PageRequest) -> Result<PageResult, DataSourceError> {
        req.validate()?;
        let schema = self.describe(&req.collection).await?;
        if !schema.paging_supported || schema.key_fields.is_empty() {
            return Err(DataSourceError::PagingUnavailable {
                message: NO_PRIMARY_KEY_NOTICE.to_owned(),
            });
        }

        let schema_name = req
            .collection
            .namespace
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.target.schema);
        let quoted_table = format!(
            "{}.{}",
            quote_ident(schema_name)?,
            quote_ident(&req.collection.name)?
        );
        let select_cols = schema
            .fields
            .iter()
            .map(|f| quote_ident(&f.name))
            .collect::<Result<Vec<_>, _>>()?
            .join(", ");
        let order_by = schema
            .key_fields
            .iter()
            .map(|pk| Ok(format!("{} ASC", quote_ident(pk)?)))
            .collect::<Result<Vec<_>, DataSourceError>>()?
            .join(", ");

        let pk_cols = resolve_key_columns(&schema)?;
        let mut parameters = Vec::new();
        let where_clause = if let Some(raw_cursor) = req.cursor.as_deref().filter(|s| !s.is_empty())
        {
            let cursor_vals = decode_cursor(raw_cursor, pk_cols.len())?;
            for (i, (val, (_, data_type))) in cursor_vals.iter().zip(pk_cols.iter()).enumerate() {
                parameters.push(DataApiSqlParameter {
                    name: format!("pk{i}"),
                    value: field_from_value(val)?,
                    type_hint: type_hint_for_sql_type(data_type),
                });
            }
            build_keyset_predicate(&pk_cols)?
        } else {
            String::new()
        };

        let fetch_limit = u64::from(req.limit) + 1;
        let sql = format!(
            "SELECT {select_cols} FROM {quoted_table}{where_clause} ORDER BY {order_by} LIMIT {fetch_limit}"
        );

        let exec_req =
            self.query_request(&req.collection.container_id, schema_name, sql, parameters);
        let resp = self.transport.execute_statement(&exec_req).await?;

        let mut rows = decode_records(resp.response.records);

        let limit = req.limit as usize;
        let has_more = rows.len() > limit;
        if has_more {
            rows.truncate(limit);
        }

        let pk_indices: Vec<usize> = schema
            .key_fields
            .iter()
            .map(|pk| {
                schema
                    .fields
                    .iter()
                    .position(|f| f.name == *pk)
                    .ok_or_else(|| DataSourceError::Backend {
                        message: format!("primary key column '{pk}' missing from table schema"),
                        request_id: resp.request_id.clone(),
                    })
            })
            .collect::<Result<Vec<_>, _>>()?;

        let next_cursor = if has_more {
            rows.last()
                .map(|last_row| {
                    let key_vals: Vec<Value> = pk_indices
                        .iter()
                        .map(|&idx| last_row.get(idx).cloned().unwrap_or(Value::Null))
                        .collect();
                    encode_cursor(&key_vals)
                })
                .transpose()?
        } else {
            None
        };

        Ok(PageResult {
            schema,
            rows,
            next_cursor,
            truncated: resp.truncated,
        })
    }

    async fn get_item(
        &self,
        collection: &Collection,
        key: &ItemKey,
    ) -> Result<Option<Vec<Value>>, DataSourceError> {
        if key.values.is_empty() {
            return Err(DataSourceError::InvalidArgument(
                "item key must contain at least one column value".into(),
            ));
        }
        let schema = self.describe(collection).await?;
        let schema_name = collection
            .namespace
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.target.schema);
        let quoted_table = format!(
            "{}.{}",
            quote_ident(schema_name)?,
            quote_ident(&collection.name)?
        );
        let select_cols = schema
            .fields
            .iter()
            .map(|f| quote_ident(&f.name))
            .collect::<Result<Vec<_>, _>>()?
            .join(", ");

        let validated_key = validate_unique_item_key(&schema, key)?;
        let mut predicates = Vec::with_capacity(validated_key.len());
        let mut parameters = Vec::with_capacity(validated_key.len());
        for (i, (col, data_type, val)) in validated_key.into_iter().enumerate() {
            let param_name = format!("k{i}");
            predicates.push(format!(
                "{} = {}",
                quote_ident(col)?,
                typed_param_expr(&param_name, data_type)
            ));
            parameters.push(DataApiSqlParameter {
                name: param_name,
                value: field_from_value(val)?,
                type_hint: type_hint_for_sql_type(data_type),
            });
        }

        let sql = format!(
            "SELECT {select_cols} FROM {quoted_table} WHERE {} LIMIT 1",
            predicates.join(" AND ")
        );
        let exec_req = self.query_request(&collection.container_id, schema_name, sql, parameters);
        let resp = self.transport.execute_statement(&exec_req).await?;

        Ok(decode_records(resp.response.records).into_iter().next())
    }
}
