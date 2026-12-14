//! DynamoDB Streams pull adapter. Iterators never cross a polling cycle.
mod settlement;
use super::{
    EsmSupervisorConfig, EventSource, EventSourceMappingRecord, EventSourcePoller, PollOutcome,
    SqsPollerRuntime,
    pull::{json_call, mapping_target},
    record::{ESM_RESULT_FUNCTION_NOT_FOUND, ESM_RESULT_OK, TableStream},
};
use crate::{
    FunctionError, FunctionResult, FunctionService,
    ports::{CodeBundleStore, InternalService},
    store::{Checkpoint, PlatformFunctionMetadataStore},
};
use async_trait::async_trait;
use auth::TemporaryCredentials;
use http::HeaderValue;
use serde_json::{Value, json};
use std::{collections::BTreeMap, sync::Arc, time::Duration};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

type Service<C, R> = FunctionService<PlatformFunctionMetadataStore, C, R>;

pub struct TableStreamPoller<C, R> {
    service: Arc<Service<C, R>>,
    config: EsmSupervisorConfig,
}

impl<C, R> TableStreamPoller<C, R> {
    pub fn new(service: Arc<Service<C, R>>, config: EsmSupervisorConfig) -> Self {
        Self { service, config }
    }
}

struct Cycle<C, R> {
    service: Arc<Service<C, R>>,
    config: EsmSupervisorConfig,
    mapping: EventSourceMappingRecord,
    stream: TableStream,
    arn: String,
    snapshot: crate::service::FunctionSnapshot,
    cancel: CancellationToken,
}

// Keep only range metadata during backoff. Invocation retries re-read the
// range, while settlement retries resume the first unfinished side effect.
enum Step {
    Invoke { bisect: bool },
    Deliver,
    Checkpoint,
}

struct Part {
    end: u64,
    attempts: u32,
    step: Step,
}

struct Retry {
    next: u64,
    started: u64,
    ready: Instant,
    pending: Vec<Part>,
    failure: Option<(u32, FunctionError)>,
}

type Retries = BTreeMap<String, Retry>;

#[derive(Default)]
struct Round {
    processed: bool,
    retries: Retries,
}

fn invalid() -> FunctionError {
    FunctionError::Service("Invalid DynamoDB Streams response".into())
}

fn sequence(record: &Value) -> FunctionResult<u64> {
    record["dynamodb"]["SequenceNumber"]
        .as_str()
        .and_then(|s| s.parse().ok())
        .ok_or_else(invalid)
}

#[async_trait]
impl<C: CodeBundleStore, R: SqsPollerRuntime> EventSourcePoller for TableStreamPoller<C, R> {
    fn supports(&self, arn: &str) -> bool {
        contracts::authz::parse_arn(arn)
            .is_ok_and(|a| a.canonical_service() == "table" && a.resource.contains("/stream/"))
    }
    async fn poll_once(
        &self,
        mapping: &EventSourceMappingRecord,
        cancel: &CancellationToken,
    ) -> PollOutcome {
        let result = tokio::select! {
            biased;
            ()=cancel.cancelled()=>return PollOutcome::Idle,
            result=self.poll(mapping,cancel)=>result,
        };
        match result {
            Ok(true) => PollOutcome::Processed {
                processing_result: ESM_RESULT_OK.into(),
            },
            Ok(false) => {
                tokio::select! {()=cancel.cancelled()=>{},()=tokio::time::sleep(Duration::from_millis(250))=>{}}
                PollOutcome::Idle
            }
            Err(FunctionError::ResourceNotFound(_)) => PollOutcome::Error {
                processing_result: ESM_RESULT_FUNCTION_NOT_FOUND.into(),
            },
            Err(e) => PollOutcome::Error {
                processing_result: format!("PROBLEM: {}", e.detail()),
            },
        }
    }
}

impl<C: CodeBundleStore, R: SqsPollerRuntime> TableStreamPoller<C, R> {
    async fn poll(
        &self,
        m: &EventSourceMappingRecord,
        cancel: &CancellationToken,
    ) -> FunctionResult<bool> {
        let mut retries = Retries::new();
        let mut processed = false;
        loop {
            let mapping = self
                .service
                .metadata()
                .leased_stream(m, &self.config.owner_id)
                .await?;
            let EventSource::TableStream(stream) = mapping.source.clone() else {
                return Err(invalid());
            };
            let snapshot = self
                .service
                .resolve_esm_snapshot(&mapping.namespace, &mapping_target(&mapping)?)
                .await?;
            let cycle = Arc::new(Cycle {
                service: self.service.clone(),
                config: self.config.clone(),
                arn: mapping.parsed_arns()?.0.to_aws_arn(),
                mapping,
                stream,
                snapshot,
                cancel: cancel.clone(),
            });
            let round = cycle.run(retries).await?;
            processed |= round.processed;
            retries = round.retries;
            // Hand errors back to the worker only once no invocation budget
            // would be lost by ending this poll.
            if retries.values().all(|r| r.pending.is_empty()) {
                return match retries.into_values().find_map(|r| r.failure) {
                    Some((_, error)) => Err(error),
                    None => Ok(processed),
                };
            }
            let ready = retries
                .values()
                .map(|r| r.ready)
                .min()
                .ok_or_else(invalid)?;
            if !round.processed {
                tokio::time::sleep_until(ready.min(Instant::now() + Duration::from_millis(250)))
                    .await;
            }
        }
    }
}

impl<C: CodeBundleStore, R: SqsPollerRuntime> Cycle<C, R> {
    async fn creds(&self) -> FunctionResult<Arc<TemporaryCredentials>> {
        self.service
            .runtime()
            .assume_execution_credentials(
                &self.mapping.namespace,
                &self.mapping.function_name,
                &self.snapshot.settings.role_arn,
                30,
            )
            .await
    }

    async fn call(&self, op: &str, body: Value) -> FunctionResult<Option<Value>> {
        let target = HeaderValue::from_str(&format!("DynamoDBStreams_20120810.{op}"))
            .map_err(|_| invalid())?;
        let response = json_call(
            self.service.runtime().internal_bridge().as_ref(),
            InternalService::Table,
            target,
            body.to_string().into(),
            &self.creds().await?,
            Duration::from_secs(10),
            &self.cancel,
        )
        .await?;
        if response.status.is_success() {
            return serde_json::from_slice(&response.body)
                .map(Some)
                .map_err(|_| invalid());
        }
        let error = serde_json::from_slice::<Value>(&response.body).unwrap_or_default();
        if error["__type"].as_str().and_then(|s| s.rsplit('#').next())
            == Some("TrimmedDataAccessException")
        {
            return Ok(None);
        }
        Err(FunctionError::Service(format!(
            "Execution role DynamoDB {op} failed on {} (HTTP {})",
            self.arn, response.status
        )))
    }

    async fn iterator(
        &self,
        shard: &str,
        kind: &str,
        seq: Option<u64>,
    ) -> FunctionResult<Option<(String, u64)>> {
        let mut req = json!({"StreamArn":self.arn,"ShardId":shard,"ShardIteratorType":kind});
        if let Some(n) = seq {
            req["SequenceNumber"] = json!(n.to_string());
        }
        let Some(it) = self.call("GetShardIterator", req).await? else {
            return Ok(None);
        };
        let token = it["ShardIterator"].as_str().ok_or_else(invalid)?;
        let n = it["SequenceNumber"]
            .as_str()
            .and_then(|s| s.parse().ok())
            .ok_or_else(invalid)?;
        if seq.is_some_and(|expected| expected != n) {
            return Err(invalid());
        }
        Ok(Some((token.to_owned(), n)))
    }

    async fn run(self: Arc<Self>, mut retries: Retries) -> FunctionResult<Round> {
        let arn = self.mapping.parsed_arns()?.0;
        let table = arn.resource.split('/').nth(1).ok_or_else(invalid)?;
        self.call("ListStreams", json!({"TableName":table,"Limit":1}))
            .await?
            .ok_or_else(invalid)?;
        let mut marker = None;
        let mut round = Round::default();
        let mut tasks = tokio::task::JoinSet::new();
        loop {
            let mut req = json!({"StreamArn":self.arn});
            if let Some(id) = &marker {
                req["ExclusiveStartShardId"] = json!(id);
            }
            let page = self
                .call("DescribeStream", req)
                .await?
                .ok_or_else(invalid)?;
            let desc = &page["StreamDescription"];
            for shard in desc["Shards"].as_array().ok_or_else(invalid)? {
                let id = shard["ShardId"].as_str().ok_or_else(invalid)?.to_owned();
                if self.stream.drained_shards.contains(&id) {
                    continue;
                }
                if !self.stream.positions_initialized {
                    if self
                        .service
                        .metadata()
                        .checkpoint(&self.mapping, &id)
                        .await?
                        .is_none()
                    {
                        let (_, next) = self
                            .iterator(&id, "LATEST", None)
                            .await?
                            .ok_or_else(invalid)?;
                        self.service
                            .metadata()
                            .commit_position(
                                &self.mapping,
                                &self.config.owner_id,
                                &id,
                                None,
                                Some(next),
                            )
                            .await?;
                    }
                    continue;
                }
                let mut retry = retries.remove(&id).unwrap_or_else(|| Retry {
                    next: 0,
                    started: model::time::now_ms(),
                    ready: Instant::now(),
                    pending: Vec::new(),
                    failure: None,
                });
                if retry.ready > Instant::now() {
                    round.retries.insert(id, retry);
                    continue;
                }
                let cycle = self.clone();
                tasks.spawn(async move {
                    let result = cycle.read(&id, &mut retry).await;
                    (id, retry, result)
                });
                if tasks.len() >= self.config.node_max_concurrency.clamp(1, 16) {
                    collect(&mut tasks, &mut round, &self.config).await?;
                }
            }
            let Some(next) = desc.get("LastEvaluatedShardId") else {
                break;
            };
            let next = next.as_str().ok_or_else(invalid)?.to_owned();
            if marker.as_ref().is_some_and(|prev| prev >= &next) {
                return Err(invalid());
            }
            marker = Some(next);
        }
        if !self.stream.positions_initialized {
            self.service
                .metadata()
                .initialize_positions(&self.mapping, &self.config.owner_id)
                .await?;
        }
        while !tasks.is_empty() {
            collect(&mut tasks, &mut round, &self.config).await?;
        }
        Ok(round)
    }

    async fn read(&self, shard: &str, retry: &mut Retry) -> FunctionResult<bool> {
        let store = self.service.metadata();
        let mut checkpoint = store.checkpoint(&self.mapping, shard).await?;
        let mut next = checkpoint.as_ref().map(|cp| cp.next);
        let mut limit = self.mapping.batch_size as usize;
        if let Some(part) = retry.pending.last() {
            if next.is_some_and(|n| n != retry.next) {
                return Err(invalid());
            }
            if !matches!(part.step, Step::Invoke { .. }) {
                self.finish_settlement(shard, &mut checkpoint, retry, |_| {})
                    .await?;
                return Ok(true);
            }
            next = Some(retry.next);
            limit = usize::try_from(part.end.checked_sub(retry.next).ok_or_else(invalid)?)
                .map_err(|_| invalid())?;
        }
        let kind = if next.is_some() {
            "AT_SEQUENCE_NUMBER"
        } else {
            "TRIM_HORIZON"
        };
        let Some((mut token, first)) = self.iterator(shard, kind, next).await? else {
            retry.pending.clear();
            return self
                .trim(shard, checkpoint.as_ref(), next.ok_or_else(invalid)?)
                .await;
        };
        let mut batch = Vec::new();
        let mut bytes = br#"{"Records":[]}"#.len();
        let mut deadline = None;
        let mut gap = None;
        let closed = loop {
            let request = json!({"ShardIterator":token,"Limit":limit-batch.len()});
            let Some(mut page) = self.call("GetRecords", request).await? else {
                if !batch.is_empty() {
                    break false;
                }
                retry.pending.clear();
                return self.trim(shard, checkpoint.as_ref(), first).await;
            };
            let mut full = false;
            for mut record in page["Records"]
                .as_array_mut()
                .ok_or_else(invalid)?
                .drain(..)
            {
                let expected = first.checked_add(batch.len() as u64).ok_or_else(invalid)?;
                let actual = sequence(&record)?;
                if actual < expected || batch.len() >= limit {
                    return Err(invalid());
                }
                if actual > expected {
                    gap = Some((expected, actual));
                    full = true;
                    break;
                }
                record["eventSourceARN"] = json!(self.arn);
                bytes += record.to_string().len() + usize::from(!batch.is_empty());
                if !batch.is_empty() && bytes > self.service.policy().max_payload_bytes {
                    full = true;
                    break;
                }
                batch.push(record);
            }
            if full {
                break false;
            }
            let Some(value) = page.get("NextShardIterator") else {
                break true;
            };
            token = value.as_str().ok_or_else(invalid)?.to_owned();
            if batch.is_empty() || batch.len() >= limit {
                break false;
            }
            let end = *deadline.get_or_insert_with(|| {
                Instant::now()
                    + Duration::from_secs(self.mapping.maximum_batching_window_in_seconds.into())
            });
            if Instant::now() >= end {
                break false;
            }
            tokio::time::sleep_until(end.min(Instant::now() + Duration::from_millis(250))).await;
        };
        if !batch.is_empty() {
            self.settle(shard, &batch, &mut checkpoint, retry).await?;
            if !retry.pending.is_empty() {
                return Ok(true);
            }
        }
        if let Some((start, end)) = gap {
            retry.pending.clear();
            return self
                .discard_gap(shard, checkpoint.as_ref(), start, end)
                .await;
        }
        if closed {
            store
                .commit_position(
                    &self.mapping,
                    &self.config.owner_id,
                    shard,
                    checkpoint.as_ref(),
                    None,
                )
                .await?;
        }
        Ok(!batch.is_empty())
    }
}

async fn collect(
    tasks: &mut tokio::task::JoinSet<(String, Retry, FunctionResult<bool>)>,
    round: &mut Round,
    config: &EsmSupervisorConfig,
) -> FunctionResult<()> {
    let (id, mut retry, result) = tasks
        .join_next()
        .await
        .ok_or_else(invalid)?
        .map_err(|e| FunctionError::Service(e.to_string()))?;
    match result {
        Ok(did_work) => {
            round.processed |= did_work;
            retry.failure = None;
            if retry.pending.is_empty() {
                return Ok(());
            }
        }
        Err(error) => {
            let failures = retry.failure.map_or(1, |(n, _)| n.saturating_add(1));
            retry.ready = Instant::now() + config.retry_delay(failures);
            retry.failure = Some((failures, error));
        }
    }
    round.retries.insert(id, retry);
    Ok(())
}
