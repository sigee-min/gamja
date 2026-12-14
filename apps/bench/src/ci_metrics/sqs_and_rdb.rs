//! Deterministic `sqs` (`sqs::SqsEngine`) and `rdb` (`rdb::sql::parse_sql` + `rdb::RdbEngine`)
//! hot-path smoke scenarios.

use super::{Result, StoreFixture, build_current_thread_rt};
use contracts::{
    rdb::{RdbPort, RdbSessionContext, RdbValue},
    slab::SlabPort,
    sqs::{CreateQueueReq, DeleteMessageReq, ReceiveMessageReq, SendMessageReq, SqsPort},
    table::{PlatformTableClient, PlatformTableEnsurePort, TablePort},
};
use model::time::Clock;
use rdb::{RdbConfig, RdbEngine, SingleStoreRouter, sql::parse_sql};
use sqs::{SqsConfig, SqsEngine};
use std::{hint::black_box, sync::Arc};
use table::engine::TableEngine;

const SQS_MESSAGES: usize = 4;
const FIXED_QUEUE_GENERATION: u64 = 1_234_567_890_123_456_789;
/// Fixed non-trailing-zero timestamp (`1_700_000_001` secs) so `SqsCatalog`, `TimingWheel`,
/// `QueueRuntime`, and `TableEngine` produce 100% deterministic allocations independent of
/// wall-clock millisecond boundaries.
const FIXED_CLOCK_MS: u64 = 1_700_000_001_000;
const RDB_PARSE_ITERS: usize = 32;
const RDB_ROWS: usize = 4;

struct FixedClock(u64);

impl Clock for FixedClock {
    fn now_ms(&self) -> u64 {
        self.0
    }
}

/// Open the single-queue metrics fixture in a fresh directory.
pub fn open_sqs_fixture(
    dir: &std::path::Path,
    branch_frame_format: &contracts::branch::BranchFrameFormatSource,
) -> Result<Arc<SqsEngine>> {
    let store = StoreFixture::Sqs.open(dir)?;
    let slab: Arc<dyn SlabPort> = Arc::new(replication::slab::SlabFabric::open_embedded_container(
        store.block_container(),
        Some(Arc::clone(&store)),
    )?);
    let table = Arc::new(
        TableEngine::new(
            Arc::clone(&store),
            Arc::clone(&slab),
            branch_frame_format.clone(),
        )
        .with_clock(Arc::new(|| FIXED_CLOCK_MS)),
    );
    let ensure: Arc<dyn PlatformTableEnsurePort> = table.clone();
    let table_port: Arc<dyn TablePort> = table;
    let clock: Arc<dyn Clock> = Arc::new(FixedClock(FIXED_CLOCK_MS));
    // The catalog persists the random low 64 bits as a decimal number. Its width
    // affects every queue read, even with the wall clock fixed.
    let config = SqsConfig {
        generation_id: || {
            Ok(contracts::request_id::Ulid::from_parts(
                FIXED_CLOCK_MS,
                0,
                FIXED_QUEUE_GENERATION,
            ))
        },
        ..Default::default()
    };
    Ok(SqsEngine::open_with_clock(
        store, slab, table_port, ensure, config, clock,
    ))
}

pub(super) fn run_sqs(
    branch_frame_format: &contracts::branch::BranchFrameFormatSource,
) -> Result<u64> {
    let dir = tempfile::tempdir()?;
    let engine = open_sqs_fixture(dir.path(), branch_frame_format)?;
    let rt = build_current_thread_rt()?;

    rt.block_on(async {
        let mut ops = 0u64;
        let created = engine
            .create_queue(&CreateQueueReq {
                queue_name: "ci-metrics-q".into(),
                ..Default::default()
            })
            .await?;
        ops += 1;

        for i in 0..SQS_MESSAGES {
            let sent = engine
                .send_message(&SendMessageReq {
                    queue_url: created.queue_url.clone(),
                    message_body: format!("ci-metrics-sqs-body-{i:04}"),
                    ..Default::default()
                })
                .await?;
            black_box(&sent.message_id);
            ops += 1;
        }

        let batch = engine
            .receive_message(&ReceiveMessageReq {
                queue_url: created.queue_url.clone(),
                max_number_of_messages: Some(SQS_MESSAGES as u32),
                ..Default::default()
            })
            .await?;
        if batch.messages.len() != SQS_MESSAGES {
            return Err(format!(
                "sqs receive_message returned {} messages (expected {SQS_MESSAGES})",
                batch.messages.len()
            )
            .into());
        }
        ops += 1;
        for msg in batch.messages {
            engine
                .delete_message(&DeleteMessageReq {
                    queue_url: created.queue_url.clone(),
                    receipt_handle: msg.receipt_handle,
                })
                .await?;
            ops += 1;
        }

        Ok(ops)
    })
}

pub(super) fn run_rdb(
    branch_frame_format: &contracts::branch::BranchFrameFormatSource,
) -> Result<u64> {
    let mut ops = 0u64;
    let sample_sql =
        "SELECT id, name, score FROM metrics_items WHERE score >= $1 ORDER BY id ASC LIMIT 10";
    for _ in 0..RDB_PARSE_ITERS {
        let stmt = parse_sql(sample_sql)?;
        black_box(stmt);
        ops += 1;
    }

    let dir = tempfile::tempdir()?;
    let store = StoreFixture::Rdb.open(dir.path())?;
    let slab: Arc<dyn SlabPort> = Arc::new(replication::slab::SlabFabric::open_embedded_container(
        store.block_container(),
        Some(Arc::clone(&store)),
    )?);
    let table = Arc::new(TableEngine::new(
        Arc::clone(&store),
        Arc::clone(&slab),
        branch_frame_format.clone(),
    ));
    let ensure: Arc<dyn PlatformTableEnsurePort> = table.clone();
    let table_port: Arc<dyn TablePort> = table;
    let platform = PlatformTableClient::new(table_port, ensure);
    let router = Arc::new(SingleStoreRouter::new(store));
    let engine = RdbEngine::open(
        router,
        slab,
        platform,
        None,
        RdbConfig::default(),
        branch_frame_format.clone(),
    );
    let rt = build_current_thread_rt()?;

    rt.block_on(async {
        let session = RdbSessionContext::default();
        engine
            .execute_statement(
                &session,
                "CREATE TABLE metrics_items (id INT8 PRIMARY KEY, name TEXT NOT NULL, score INT4 NOT NULL)",
                &[],
            )
            .await?;
        ops += 1;

        for i in 0..RDB_ROWS {
            let id = (i + 1) as i64;
            let name = format!("item-{i:04}");
            let score = ((i * 7) % 100) as i32;
            engine
                .execute_statement(
                    &session,
                    "INSERT INTO metrics_items (id, name, score) VALUES ($1, $2, $3)",
                    &[
                        RdbValue::Int8(id),
                        RdbValue::Text(name),
                        RdbValue::Int4(score),
                    ],
                )
                .await?;
            ops += 1;
        }

        for threshold in [0i32, 25, 50, 75] {
            let result = engine
                .execute_statement(&session, sample_sql, &[RdbValue::Int4(threshold)])
                .await?;
            black_box(result.rows.len());
            ops += 1;
        }

        Ok(ops)
    })
}
