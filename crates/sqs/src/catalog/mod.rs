//! SQS queue & DLQ move-task catalog backed by `_gamja.sqs.queues` and `_gamja.sqs.move_tasks`
//! over `Arc<dyn TablePort>` + `Arc<dyn PlatformTableEnsurePort>`.

mod move_tasks;
mod mutations;
mod publication;
pub use publication::QueueChange;
pub mod record;

pub use record::{QueueRecord, RedriveAllowPolicy, RedrivePolicy};

use contracts::{
    sqs::{
        CreateQueueReq, CreateQueueResp, DEFAULT_MAX_MESSAGE_SIZE, DEFAULT_MESSAGE_RETENTION_SECS,
        DEFAULT_VISIBILITY_TIMEOUT_SECS, SqsError, SqsErrorCode, SqsResult, canonical_queue_arn,
        parse_queue_arn, parse_queue_url_parts, platform_table_specs, queue_gamja_arn,
        validate_queue_name,
    },
    table::platform_specs::{
        SQS_DLQ_TARGET_INDEX, SQS_MOVE_TASKS_TABLE, SQS_QUEUE_ARN_INDEX, SQS_QUEUES_TABLE,
    },
    table::{
        AttributeValue, ConditionExpr, DeleteItemReq, GetItemReq, KeyCondition, KeyScalar,
        PlatformTableEnsurePort, PutItemReq, QueryReq, ReturnValues, TableId, TableKey, TablePort,
    },
};
use model::{
    Error as ModelError,
    time::{Clock, SystemClock},
};
use parking_lot::Mutex;
use record::{apply_attributes, attributes_match_existing, queue_not_exists_condition};
use std::{collections::BTreeMap, sync::Arc};

#[derive(Clone, Copy, Debug)]
pub(crate) struct EnsuredSqsTables {
    pub(crate) queues_id: TableId,
    pub(crate) move_tasks_id: TableId,
}

#[cfg(feature = "test-support")]
pub type GenerationIdSource =
    fn() -> Result<contracts::request_id::Ulid, contracts::request_id::RequestIdError>;

/// Catalog adapter over `_gamja.sqs.queues` and `_gamja.sqs.move_tasks`.
pub struct SqsCatalog {
    pub(crate) table: Arc<dyn TablePort>,
    ensure: Arc<dyn PlatformTableEnsurePort>,
    region: String,
    endpoint_base: String,
    clock: Arc<dyn Clock>,
    tables: Mutex<Option<EnsuredSqsTables>>,
    #[cfg(feature = "test-support")]
    generation_id: GenerationIdSource,
}

impl SqsCatalog {
    pub fn new(
        table: Arc<dyn TablePort>,
        ensure: Arc<dyn PlatformTableEnsurePort>,
        region: impl Into<String>,
        endpoint_base: impl Into<String>,
    ) -> Self {
        Self::with_clock(table, ensure, region, endpoint_base, Arc::new(SystemClock))
    }

    pub fn with_clock(
        table: Arc<dyn TablePort>,
        ensure: Arc<dyn PlatformTableEnsurePort>,
        region: impl Into<String>,
        endpoint_base: impl Into<String>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            table,
            ensure,
            region: region.into(),
            endpoint_base: endpoint_base.into().trim_end_matches('/').to_owned(),
            clock,
            tables: Mutex::new(None),
            #[cfg(feature = "test-support")]
            generation_id: contracts::request_id::Ulid::try_new,
        }
    }

    #[cfg(feature = "test-support")]
    pub(crate) fn with_generation_id(mut self, mint: GenerationIdSource) -> Self {
        self.generation_id = mint;
        self
    }

    // Independent agents and restarts can share a clock tick. Use the
    // random low bits of a fresh ULID and reserve zero for old rows.
    fn allocate_generation(&self) -> SqsResult<u64> {
        #[cfg(feature = "test-support")]
        let mint = self.generation_id;
        #[cfg(not(feature = "test-support"))]
        let mint = contracts::request_id::Ulid::try_new;
        let id = mint().map_err(|e| SqsError::internal(e.to_string()))?;
        Ok((id.to_u128() as u64).max(1))
    }

    pub fn queue_pk(namespace: &str, queue_name: &str) -> String {
        format!("{namespace}/{queue_name}")
    }

    fn split_queue_pk(pk: &str) -> SqsResult<(&str, &str)> {
        let Some((namespace, queue_name)) = pk.split_once('/') else {
            return Err(SqsError::non_existent_queue());
        };
        if namespace.is_empty() || queue_name.is_empty() {
            return Err(SqsError::non_existent_queue());
        }
        Ok((namespace, queue_name))
    }

    pub fn format_url(&self, namespace: &str, queue_name: &str) -> String {
        let acct = if namespace == "root" {
            "000000000000"
        } else {
            namespace
        };
        format!("{}/{acct}/{queue_name}", self.endpoint_base)
    }

    pub(crate) fn ensure_tables(&self) -> SqsResult<EnsuredSqsTables> {
        let mut guard = self.tables.lock();
        if let Some(t) = *guard {
            return Ok(t);
        }
        let reply = self
            .ensure
            .ensure_platform_tables(&platform_table_specs())
            .map_err(SqsError::from_model_error)?;
        let queues_id = reply
            .tables
            .iter()
            .find(|t| t.name == SQS_QUEUES_TABLE)
            .map(|t| t.table_id)
            .ok_or_else(|| SqsError::internal("missing _gamja.sqs.queues table"))?;
        let move_tasks_id = reply
            .tables
            .iter()
            .find(|t| t.name == SQS_MOVE_TASKS_TABLE)
            .map(|t| t.table_id)
            .ok_or_else(|| SqsError::internal("missing _gamja.sqs.move_tasks table"))?;
        let ensured = EnsuredSqsTables {
            queues_id,
            move_tasks_id,
        };
        *guard = Some(ensured);
        Ok(ensured)
    }

    fn queue_identity(req: &CreateQueueReq) -> SqsResult<(&str, bool)> {
        let ns = if req.namespace.is_empty() {
            "root"
        } else {
            req.namespace.as_str()
        };
        let wants_fifo = req
            .attributes
            .get("FifoQueue")
            .is_some_and(|v| v.eq_ignore_ascii_case("true"));
        let is_fifo_name = req.queue_name.ends_with(".fifo");
        if is_fifo_name && !wants_fifo && req.attributes.contains_key("FifoQueue") {
            return Err(SqsError::invalid_attr_val(
                "FIFO queue name must have FifoQueue=true",
            ));
        }
        let fifo = wants_fifo || is_fifo_name;
        validate_queue_name(&req.queue_name, fifo)?;

        Ok((ns, fifo))
    }

    fn new_queue(&self, req: &CreateQueueReq, ns: &str, fifo: bool) -> SqsResult<QueueRecord> {
        let pk = Self::queue_pk(ns, &req.queue_name);
        let now = self.clock.now_secs();
        let generation = self.allocate_generation()?;
        let mut rec = QueueRecord {
            storage_key: QueueRecord::generation_key(&pk, generation),
            pk,
            namespace: ns.to_owned(),
            queue_name: req.queue_name.clone(),
            queue_arn: queue_gamja_arn(&self.region, ns, &req.queue_name),
            queue_url: self.format_url(ns, &req.queue_name),
            fifo,
            content_based_dedup: false,
            dedup_scope: if fifo {
                "queue".to_owned()
            } else {
                String::new()
            },
            fifo_throughput_limit: if fifo {
                "perQueue".to_owned()
            } else {
                String::new()
            },
            delay_seconds: 0,
            max_message_size: DEFAULT_MAX_MESSAGE_SIZE,
            message_retention_period: DEFAULT_MESSAGE_RETENTION_SECS,
            receive_wait_time_seconds: 0,
            visibility_timeout: DEFAULT_VISIBILITY_TIMEOUT_SECS,
            policy: None,
            redrive_policy: None,
            dlq_target_arn: None,
            redrive_allow_policy: None,
            tags: req.tags.clone(),
            created_ts: now,
            last_modified_ts: now,
            last_purge_ms: 0,
            deleting: false,
            generation,
            revision: 1,
        };
        apply_attributes(&mut rec, &req.attributes, true)?;
        Ok(rec)
    }

    pub fn create_queue(&self, req: &CreateQueueReq) -> SqsResult<(CreateQueueResp, bool)> {
        let (ns, fifo) = Self::queue_identity(req)?;
        let pk = Self::queue_pk(ns, &req.queue_name);
        let matching = |existing: QueueRecord| {
            if existing.deleting {
                return Err(SqsError::new(
                    SqsErrorCode::QueueDeletedRecently,
                    "A queue with this name is currently being deleted",
                ));
            }
            if !attributes_match_existing(&existing, &req.attributes, fifo) {
                return Err(SqsError::queue_exists(
                    "A queue already exists with the same name and a different value for an attribute",
                ));
            }
            Ok((
                CreateQueueResp {
                    queue_url: existing.queue_url,
                    queue_arn: existing.queue_arn,
                },
                false,
            ))
        };

        if let Some(row) = self.get_queue_by_pk_uncached_raw(&pk)? {
            return matching(row);
        }
        let rec = self.new_queue(req, ns, fifo)?;
        if !self.save_queue_conditional(&rec, queue_not_exists_condition())? {
            return matching(self.get_queue_by_pk_uncached_raw(&pk)?.ok_or_else(|| {
                SqsError::new(
                    SqsErrorCode::QueueDeletedRecently,
                    "Queue removed during creation",
                )
            })?);
        }
        Ok((
            CreateQueueResp {
                queue_url: rec.queue_url,
                queue_arn: rec.queue_arn,
            },
            true,
        ))
    }

    pub fn get_queue_by_url(&self, queue_url: &str, default_ns: &str) -> SqsResult<QueueRecord> {
        let (ns, name) = parse_queue_url_parts(queue_url, default_ns)?;
        let pk = Self::queue_pk(&ns, &name);
        self.get_queue_by_pk(&pk)
    }

    pub fn get_queue_by_pk(&self, pk: &str) -> SqsResult<QueueRecord> {
        self.get_queue_by_pk_uncached_active(pk)?
            .ok_or_else(SqsError::non_existent_queue)
    }

    pub fn get_queue_by_pk_uncached_active(&self, pk: &str) -> SqsResult<Option<QueueRecord>> {
        Ok(self
            .get_queue_by_pk_uncached_raw(pk)?
            .filter(|rec| !rec.deleting))
    }

    pub(crate) fn get_queue_by_pk_uncached_raw(&self, pk: &str) -> SqsResult<Option<QueueRecord>> {
        self.read_queue(self.ensure_tables()?.queues_id, pk)
    }

    fn read_queue(&self, id: TableId, pk: &str) -> SqsResult<Option<QueueRecord>> {
        let (namespace, queue_name) = Self::split_queue_pk(pk)?;
        let resp = self
            .table
            .get_settled_item(&GetItemReq {
                table_id: id,
                key: TableKey {
                    pk: KeyScalar::String(namespace.to_owned()),
                    sk: Some(KeyScalar::String(queue_name.to_owned())),
                },
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            })
            .map_err(SqsError::from_model_error)?;
        match resp.item {
            Some(item) => Ok(Some(QueueRecord::from_item(&item)?)),
            None => Ok(None),
        }
    }

    /// Persist `deleting = true` in `_gamja.sqs.queues` so concurrent
    /// opens and restarts fail closed while purge and route unpinning complete (retryable if
    /// already marked `deleting = true`).
    pub fn mark_queue_deleting_by_url(
        &self,
        queue_url: &str,
        default_ns: &str,
    ) -> SqsResult<QueueRecord> {
        let (ns, name) = parse_queue_url_parts(queue_url, default_ns)?;
        let pk = Self::queue_pk(&ns, &name);
        let mut rec = self
            .get_queue_by_pk_uncached_raw(&pk)?
            .ok_or_else(SqsError::non_existent_queue)?;
        if !rec.deleting {
            let condition = rec.advance(self.clock.now_secs())?;
            rec.deleting = true;
            if !self.save_queue_conditional(&rec, condition)? {
                return Err(SqsError::non_existent_queue());
            }
        }
        Ok(rec)
    }

    /// Resolve a queue by an `arn:{aws,gamja}:sqs:...` ARN through its canonical `arn:gamja:` key.
    pub fn get_queue_by_arn(&self, arn: &str) -> SqsResult<QueueRecord> {
        let (region, ns, name) = parse_queue_arn(arn)?;
        let arn = queue_gamja_arn(&region, &ns, &name);
        let arn = arn.as_str();
        let pk = Self::queue_pk(&ns, &name);
        if let Ok(rec) = self.get_queue_by_pk(&pk)
            && rec.queue_arn == arn
        {
            return Ok(rec);
        }
        let tables = self.ensure_tables()?;
        let resp = self
            .table
            .query_settled(&QueryReq {
                table_id: tables.queues_id,
                index_name: Some(SQS_QUEUE_ARN_INDEX.to_owned()),
                key_condition: KeyCondition {
                    expression: "queue_arn = :arn".to_owned(),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::from([(
                        ":arn".to_owned(),
                        AttributeValue::S(arn.to_owned()),
                    )]),
                },
                filter: None,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
                consistent_read: false,
                scan_index_forward: true,
                limit: 1,
                exclusive_start_key: None,
            })
            .map_err(SqsError::from_model_error)?;
        let item = resp
            .items
            .into_iter()
            .next()
            .ok_or_else(SqsError::non_existent_queue)?;
        let rec = QueueRecord::from_item(&item)?;
        if rec.deleting {
            return Err(SqsError::non_existent_queue());
        }
        Ok(rec)
    }

    pub(crate) fn delete_queue_tombstone(&self, rec: &QueueRecord) -> SqsResult<()> {
        if !rec.deleting {
            return Err(SqsError::internal("missing queue tombstone"));
        }
        let pk = &rec.pk;
        let (namespace, queue_name) = Self::split_queue_pk(pk)?;
        let tables = self.ensure_tables()?;
        match self.table.delete_item(&DeleteItemReq {
            table_id: tables.queues_id,
            key: TableKey {
                pk: KeyScalar::String(namespace.to_owned()),
                sk: Some(KeyScalar::String(queue_name.to_owned())),
            },
            condition: Some(rec.condition()),
            return_values: ReturnValues::None,
        }) {
            Ok(_) => Ok(()),
            Err(ModelError::Conflict(_)) => match self.get_queue_by_pk_uncached_raw(pk)? {
                Some(row) if row.generation == rec.generation => {
                    Err(SqsError::internal("queue cleanup conflict"))
                }
                _ => Ok(()),
            },
            Err(err) => Err(SqsError::from_model_error(err)),
        }
    }

    pub fn list_queues(
        &self,
        namespace: &str,
        prefix: Option<&str>,
        next_token: Option<&str>,
        max_results: Option<u32>,
    ) -> SqsResult<(Vec<String>, Option<String>)> {
        let tables = self.ensure_tables()?;
        let limit = max_results.unwrap_or(1000).clamp(1, 1000) as usize;
        let name_prefix = prefix.filter(|p| !p.is_empty());
        let (expression, expr_attr_values) = if let Some(pfx) = name_prefix {
            (
                "namespace = :ns AND begins_with(queue_name, :pfx)".to_owned(),
                BTreeMap::from([
                    (":ns".to_owned(), AttributeValue::S(namespace.to_owned())),
                    (":pfx".to_owned(), AttributeValue::S(pfx.to_owned())),
                ]),
            )
        } else {
            (
                "namespace = :ns".to_owned(),
                BTreeMap::from([(":ns".to_owned(), AttributeValue::S(namespace.to_owned()))]),
            )
        };
        let start_key = next_token.map(|sk| TableKey {
            pk: KeyScalar::String(namespace.to_owned()),
            sk: Some(KeyScalar::String(sk.to_owned())),
        });
        let resp = self
            .table
            .query_settled(&QueryReq {
                table_id: tables.queues_id,
                index_name: None,
                key_condition: KeyCondition {
                    expression,
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values,
                },
                filter: None,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
                consistent_read: true,
                scan_index_forward: true,
                limit,
                exclusive_start_key: start_key,
            })
            .map_err(SqsError::from_model_error)?;
        let mut urls = Vec::with_capacity(resp.items.len());
        for item in &resp.items {
            if let Ok(rec) = QueueRecord::from_item(item)
                && !rec.deleting
            {
                urls.push(rec.queue_url);
            }
        }
        let next = resp.last_evaluated_key.and_then(|k| match k.sk {
            Some(KeyScalar::String(s)) => Some(s),
            _ => None,
        });
        Ok((urls, next))
    }

    pub fn list_dlq_source_queues(
        &self,
        dlq_arn: &str,
        next_token: Option<&str>,
        max_results: Option<u32>,
    ) -> SqsResult<(Vec<String>, Option<String>)> {
        let dlq_arn = canonical_queue_arn(dlq_arn)?;
        let dlq_arn = dlq_arn.as_str();
        let tables = self.ensure_tables()?;
        let limit = max_results.unwrap_or(1000).clamp(1, 1000) as usize;
        // The physical position embeds the target ARN and both base keys.
        // Table validates that position against the requested partition and index.
        let invalid = || SqsError::invalid_param("Invalid NextToken");
        let start_key = next_token
            .map(|token| {
                if token.is_empty()
                    || token.len() > 2 * contracts::table::item::MAX_INDEX_POSITION_BYTES
                {
                    return Err(invalid());
                }
                let position = model::hex::decode_vec(token).map_err(|_| invalid())?;
                Ok(TableKey {
                    pk: KeyScalar::String(dlq_arn.to_owned()),
                    sk: Some(KeyScalar::Binary(position)),
                })
            })
            .transpose()?;
        let resp = self
            .table
            .query_settled(&QueryReq {
                table_id: tables.queues_id,
                index_name: Some(SQS_DLQ_TARGET_INDEX.to_owned()),
                key_condition: KeyCondition {
                    expression: "dlq_target_arn = :arn".to_owned(),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::from([(
                        ":arn".to_owned(),
                        AttributeValue::S(dlq_arn.to_owned()),
                    )]),
                },
                filter: None,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
                consistent_read: false,
                scan_index_forward: true,
                limit,
                exclusive_start_key: start_key,
            })
            .map_err(|err| match err {
                ModelError::InvalidArgument(_) if next_token.is_some() => invalid(),
                other => SqsError::from_model_error(other),
            })?;
        let mut urls = Vec::with_capacity(resp.items.len());
        for item in &resp.items {
            if let Ok(rec) = QueueRecord::from_item(item)
                && !rec.deleting
            {
                urls.push(rec.queue_url);
            }
        }
        let next = resp
            .last_evaluated_key
            .map(|key| match key.sk {
                Some(KeyScalar::Binary(position)) => Ok(model::hex::encode(&position)),
                _ => Err(SqsError::internal("incomplete DLQ continuation")),
            })
            .transpose()?;
        Ok((urls, next))
    }

    pub(super) fn save_queue_conditional(
        &self,
        rec: &QueueRecord,
        condition: ConditionExpr,
    ) -> SqsResult<bool> {
        let tables = self.ensure_tables()?;
        match self.table.put_item(&PutItemReq {
            table_id: tables.queues_id,
            item: rec.to_item(),
            condition: Some(condition),
            return_values: ReturnValues::None,
        }) {
            Ok(_) => Ok(true),
            Err(ModelError::Conflict(_)) => Ok(false),
            Err(err) => Err(SqsError::from_model_error(err)),
        }
    }
}
