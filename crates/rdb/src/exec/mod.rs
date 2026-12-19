//! `RdbEngine`: top-level distributed MVCC SQL engine implementing [`contracts::rdb::RdbPort`].

pub mod ddl;
pub mod dml;
pub mod pg_catalog;
pub(crate) mod plan;
mod projection;
pub mod query;
mod transaction;

pub(crate) use projection::{empty_result, eval_projection_row, table_eval_columns};
pub(crate) use transaction::check_statement_deadline;

use crate::{
    catalog::{DatabaseMeta, IndexMeta, RdbCatalog, TableMeta},
    mvcc::{
        BeginTxParams, DEFAULT_IDLE_IN_TX_TIMEOUT_MS, MAX_ACTIVE_TXS, OutboxDelivery, TxManager,
    },
    sql::{Statement, parse_sql_in_schema, parser::parse_sql_with_set_values},
    storage::{RdbStoreRouter, branch_io::read_key, shard_key_for_database},
    vector_idx::VectorIndexRegistry,
};
use contracts::{
    branch::AsOfPoint,
    rdb::{
        RdbBatchExecuteResp, RdbBeginTxResp, RdbCommandTag, RdbCopyOutResp, RdbError, RdbFuture,
        RdbIsolationLevel, RdbOutboxMessage, RdbPort, RdbQueryResult, RdbResult, RdbResultCap,
        RdbRoleAuthInfo, RdbSessionContext, RdbTxId, RdbValue,
    },
    slab::SlabPort,
    sqs::SqsPort,
    table::PlatformTableClient,
};
use model::time::{Clock, SystemClock};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use volume::Store;

/// Default ceiling on materialized query working memory per statement (`64 MiB`).
pub const DEFAULT_MAX_QUERY_BYTES: usize = 64 * 1024 * 1024;
/// Default ceiling on `COPY ... TO STDOUT` export payload buffer (`64 MiB`).
pub const DEFAULT_MAX_COPY_OUT_BYTES: usize = 64 * 1024 * 1024;

/// Runtime configuration for [`RdbEngine`].
#[derive(Clone, Debug)]
pub struct RdbConfig {
    pub region: String,
    pub default_cluster: String,
    pub max_active_txs: usize,
    pub idle_in_transaction_timeout_ms: u64,
    pub bootstrap_scram_verifier: Option<String>,
    pub max_query_bytes: usize,
    pub max_copy_out_bytes: usize,
}

impl Default for RdbConfig {
    fn default() -> Self {
        Self {
            region: "us-east-1".into(),
            default_cluster: "default".into(),
            max_active_txs: MAX_ACTIVE_TXS,
            idle_in_transaction_timeout_ms: DEFAULT_IDLE_IN_TX_TIMEOUT_MS,
            bootstrap_scram_verifier: None,
            max_query_bytes: DEFAULT_MAX_QUERY_BYTES,
            max_copy_out_bytes: DEFAULT_MAX_COPY_OUT_BYTES,
        }
    }
}

type MissingDefaultsCache = model::cache::ShardedCache<(u32, u32, u64), Arc<[RdbValue]>>;

/// Distributed MVCC SQL engine combining `_gamja.rdb.*` catalog, `OverlayWal`/`SlabFabric` TOAST
/// tuples, `crates/branch` 0ms COW branching, `crates/vector` `pgvector`, and `SqsPort` outbox.
#[derive(Clone)]
pub struct RdbEngine {
    pub(crate) branch_writer: Option<Arc<dyn contracts::table::decision::BranchWriterPort>>,
    pub(crate) store_router: Arc<dyn RdbStoreRouter>,
    pub(crate) slab: Arc<dyn SlabPort>,
    pub(crate) catalog: Arc<RdbCatalog>,
    pub(crate) tx_manager: Arc<TxManager>,
    pub(crate) vector_indexes: Arc<VectorIndexRegistry>,
    pub(crate) outbox: Option<Arc<OutboxDelivery>>,
    pub(crate) config: Arc<RdbConfig>,

    pub(crate) database_lifecycle: Arc<parking_lot::RwLock<()>>,
    pub(crate) schema_guard: Arc<parking_lot::ReentrantMutex<()>>,
    pub(crate) rows_scanned: Arc<AtomicU64>,
    missing_defaults_cache: Arc<MissingDefaultsCache>,
}

/// Decoded row `(row_key, raw_tuple_bytes, decoded_column_values)` from a table scan.
pub(crate) type ScannedRow = (Vec<u8>, Vec<u8>, Vec<RdbValue>);

/// Materialization sink selecting which row buffers a table scan copies per accepted row.
pub(crate) trait ScanOutput: Default {
    fn len(&self) -> usize;
    fn row_bytes(rk: &[u8], raw: &[u8], vals: &[RdbValue]) -> usize;
    fn push(&mut self, rk: &[u8], raw: &[u8], vals: Vec<RdbValue>);
}

impl RdbEngine {
    pub fn open(
        store_router: Arc<dyn RdbStoreRouter>,
        slab: Arc<dyn SlabPort>,
        platform_tables: PlatformTableClient,
        sqs: Option<Arc<dyn SqsPort>>,
        config: RdbConfig,
    ) -> Arc<Self> {
        Self::open_with_clock(
            store_router,
            slab,
            platform_tables,
            sqs,
            config,
            Arc::new(SystemClock),
        )
    }

    pub fn open_with_clock(
        store_router: Arc<dyn RdbStoreRouter>,
        slab: Arc<dyn SlabPort>,
        platform_tables: PlatformTableClient,
        sqs: Option<Arc<dyn SqsPort>>,
        config: RdbConfig,
        clock: Arc<dyn Clock>,
    ) -> Arc<Self> {
        // Keep `open` strictly lazy w.r.t. `_gamja.rdb.*` platform-table creation so idle
        // `gamja-agent` nodes do not allocate local `TableId`s before `gamja-controller`
        // assigns cluster-authoritative IDs. Persisted `commit_seq` recovers immediately from
        // all mounted local shard stores so post-restart commits remain strictly monotonic.
        let outbox = sqs.map(|sqs| OutboxDelivery::new(sqs, Arc::clone(&clock)));
        let tx_manager = Arc::new(TxManager::with_limits(
            config.max_active_txs,
            config.idle_in_transaction_timeout_ms,
            clock,
        ));
        let _ = tx_manager.recover_from_stores(&store_router.all_stores());
        let catalog = Arc::new(RdbCatalog::with_bootstrap_scram_verifier(
            platform_tables,
            config.bootstrap_scram_verifier.clone(),
        ));
        let vector_indexes = Arc::new(VectorIndexRegistry::with_router(Arc::clone(&store_router)));
        Arc::new(Self {
            branch_writer: None,
            store_router,
            slab,
            catalog,
            tx_manager,
            vector_indexes,
            outbox: outbox.map(Arc::new),
            config: Arc::new(config),

            database_lifecycle: Default::default(),
            schema_guard: Default::default(),
            rows_scanned: Arc::new(AtomicU64::new(0)),
            missing_defaults_cache: Arc::new(model::cache::ShardedCache::new(4096)),
        })
    }

    pub fn with_branch_writer(
        mut self: Arc<Self>,
        writer: Arc<dyn contracts::table::decision::BranchWriterPort>,
    ) -> Arc<Self> {
        Arc::make_mut(&mut self).branch_writer = Some(writer);
        self
    }

    pub fn tx_manager(&self) -> &Arc<TxManager> {
        &self.tx_manager
    }

    /// Cumulative table rows visited across scan plans executed on this engine.
    pub fn rows_scanned(&self) -> u64 {
        self.rows_scanned.load(Ordering::Relaxed)
    }

    /// Reap idle-in-transaction abandoned sessions, releasing row locks and TOAST extents.
    pub fn reap_idle_transactions(&self) -> usize {
        self.tx_manager.reap_idle_transactions()
    }

    /// Pin an explicit `AS OF SYSTEM TIME` generation across all mounted shard stores via
    /// canonical `\x82branch_pin/` so subsequent mutations retain pre-image history until unpinned.
    pub fn pin_time_travel(&self, pin_name: &str) -> RdbResult<u64> {
        let seq = self.current_commit_seq();
        for store in self.store_router.all_stores() {
            crate::storage::branch_io::pin_time_travel_point(
                &store,
                self.store_router.durability_for_store(&store)?.as_ref(),
                pin_name,
                seq,
            )
            .map_err(RdbError::from_model_error)?;
        }
        Ok(seq)
    }

    /// Release an explicit time-travel pin created by [`Self::pin_time_travel`] and prune any
    /// unreferenced RDB history entries and their retained TOAST extents.
    pub fn unpin_time_travel(&self, pin_name: &str, commit_seq: u64) -> RdbResult<usize> {
        crate::storage::branch_io::unpin_time_travel_point(
            self.store_router.as_ref(),
            pin_name,
            commit_seq,
            self.slab.as_ref(),
        )
        .map_err(RdbError::from_model_error)
    }

    /// Re-claim and deliver pending or lease-expired SQS outbox entries across all mounted shard
    /// stores through the single [`OutboxDelivery`] authority.
    pub async fn drain_pending_outbox(&self) -> RdbResult<usize> {
        let Some(delivery) = &self.outbox else {
            return Ok(0);
        };
        let mut total = 0usize;
        for store in self.store_router.all_stores() {
            let durability = self
                .store_router
                .durability_for_store(&store)
                .map_err(RdbError::from_model_error)?;
            total += delivery.drain_store(&store, durability.as_ref()).await?;
        }
        Ok(total)
    }

    pub fn catalog(&self) -> &Arc<RdbCatalog> {
        &self.catalog
    }

    /// Resolve once-evaluated immutable missing-column defaults for `tbl`, cached per schema version.
    pub(crate) fn missing_defaults(&self, tbl: &TableMeta) -> Arc<[RdbValue]> {
        let key = (tbl.db_id, tbl.table_oid, tbl.schema_version);
        if let Some(cached) = self.missing_defaults_cache.get(&key) {
            return cached;
        }
        let prepared: Arc<[RdbValue]> = crate::expr::prepare_missing_defaults(tbl).into();
        self.missing_defaults_cache
            .insert(key, Arc::clone(&prepared));
        prepared
    }

    pub fn vector_indexes(&self) -> &Arc<VectorIndexRegistry> {
        &self.vector_indexes
    }

    /// Current monotonic MVCC commit sequence (for `AS OF SYSTEM TIME <seq>` queries).
    pub fn current_commit_seq(&self) -> u64 {
        self.tx_manager.current_commit_seq()
    }

    /// Resolve the single authoritative shard [`Store`] owning root database family `root_db_id`.
    pub(crate) fn store_for_database(&self, root_db_id: u32) -> RdbResult<Arc<Store>> {
        let key = shard_key_for_database(root_db_id);
        self.store_router
            .store_for_shard(&key)
            .map_err(RdbError::from_model_error)
    }

    /// Resolve and durably pin the single authoritative shard [`Store`] owning `root_db_id` for writes.
    pub(crate) fn pin_store_for_database(&self, root_db_id: u32) -> RdbResult<Arc<Store>> {
        let key = shard_key_for_database(root_db_id);
        self.store_router
            .pin_store_for_shard(&key)
            .map_err(RdbError::from_model_error)
    }

    pub(crate) fn resolve_table_and_indexes(
        &self,
        session: &RdbSessionContext,
        schema: Option<&str>,
        table: &str,
    ) -> RdbResult<(DatabaseMeta, TableMeta, Vec<IndexMeta>)> {
        self.catalog.ensure_bootstrap(&session.cluster)?;
        let db = self
            .catalog
            .require_database(&session.cluster, &session.database)?;
        let s = schema.unwrap_or(&session.schema);
        let tbl = self.catalog.get_table(db.db_id, s, table)?.ok_or_else(|| {
            RdbError::undefined_table(format!("relation \"{s}.{table}\" does not exist"))
        })?;
        let indexes = self
            .catalog
            .list_indexes_for_table(db.db_id, tbl.table_oid)?;
        Ok((db, tbl, indexes))
    }

    pub(crate) fn stage_outbox_in_tx(
        &self,
        tx_id: RdbTxId,
        msgs: Vec<RdbOutboxMessage>,
    ) -> RdbResult<()> {
        if msgs.is_empty() {
            return Ok(());
        }
        for m in &msgs {
            crate::mvcc::outbox::validate_outbox_destination(&m.queue_url_or_arn)?;
        }
        self.tx_manager.with_tx_mut(tx_id, |tx| {
            for m in msgs {
                tx.stage_outbox(m);
            }
            Ok(())
        })
    }

    /// Read one key through optional active transaction write-buffer -> COW branch overlay -> base.
    pub(crate) fn read_kv_in_tx(
        &self,
        tx_id: Option<RdbTxId>,
        db: &DatabaseMeta,
        root_db_id: u32,
        key: &[u8],
        as_of: Option<AsOfPoint>,
    ) -> RdbResult<Option<Vec<u8>>> {
        if let Some(tid) = tx_id {
            let buffered = self.tx_manager.with_tx_mut(tid, |tx| {
                tx.record_read_key(key);
                Ok(tx.writes.get(key).cloned())
            })?;
            if let Some(opt_val) = buffered {
                return Ok(opt_val);
            }
        }
        let store = self.store_for_database(root_db_id)?;
        let snap = store.snapshot().map_err(RdbError::from_model_error)?;
        read_key(&snap, db.branch_id.as_deref(), as_of, key).map_err(RdbError::from_model_error)
    }

    async fn exec_statement_inner(
        &self,
        session: &RdbSessionContext,
        sql: &str,
        params: &[RdbValue],
        result_cap: Option<RdbResultCap>,
    ) -> RdbResult<RdbQueryResult> {
        let _ = self.reap_idle_transactions();
        if let Some(cap) = result_cap {
            cap.validate()?;
        }
        let (stmt, set_values) = parse_sql_with_set_values(sql, &session.schema)?;
        match stmt {
            Statement::Empty => Ok(empty_result(RdbCommandTag::Empty, session.tx_id)),
            Statement::Begin {
                isolation,
                read_only,
            } => {
                if let Some(tx_id) = session.tx_id {
                    self.tx_manager.with_tx_mut(tx_id, |_| Ok(()))?;
                    return Ok(empty_result(RdbCommandTag::Begin, Some(tx_id)));
                }
                let iso = isolation.unwrap_or(session.isolation);
                let resp = self.begin_tx_sync(session, iso, read_only)?;
                Ok(empty_result(RdbCommandTag::Begin, Some(resp.tx_id)))
            }
            Statement::Commit => {
                let mut tag = RdbCommandTag::Commit;
                if let Some(tx_id) = session.tx_id {
                    let pending = self
                        .tx_manager
                        .with_tx_mut(tx_id, |tx| Ok(tx.pending_session_timeout_ms))?;
                    self.commit_write(tx_id).await?;
                    if let Some(ms) = pending {
                        tag = RdbCommandTag::CommitWithStatementTimeout(ms);
                    }
                }
                Ok(empty_result(tag, None))
            }
            Statement::Rollback => {
                if let Some(tx_id) = session.tx_id {
                    self.tx_manager.rollback(tx_id)?;
                }
                Ok(empty_result(RdbCommandTag::Rollback, None))
            }
            Statement::Savepoint(name) => {
                let tx_id = session.tx_id.ok_or_else(|| {
                    RdbError::syntax("SAVEPOINT can only be used in transaction blocks")
                })?;
                self.tx_manager.with_tx_mut(tx_id, |tx| {
                    tx.create_savepoint(&name);
                    Ok(())
                })?;
                Ok(empty_result(RdbCommandTag::Savepoint, Some(tx_id)))
            }
            Statement::ReleaseSavepoint(name) => {
                let tx_id = session.tx_id.ok_or_else(|| {
                    RdbError::syntax("RELEASE SAVEPOINT can only be used in transaction blocks")
                })?;
                self.tx_manager
                    .with_tx_mut(tx_id, |tx| tx.release_savepoint(&name))?;
                Ok(empty_result(RdbCommandTag::Release, Some(tx_id)))
            }
            Statement::RollbackToSavepoint(name) => {
                let tx_id = session.tx_id.ok_or_else(|| {
                    RdbError::syntax("ROLLBACK TO SAVEPOINT can only be used in transaction blocks")
                })?;
                self.tx_manager.rollback_to_savepoint(tx_id, &name)?;
                Ok(empty_result(RdbCommandTag::Rollback, Some(tx_id)))
            }
            Statement::SetTransactionReadOnly(read_only) => {
                self.set_transaction_mode(session, read_only)
            }
            Statement::Set { name, value, local }
                if name.eq_ignore_ascii_case("statement_timeout") =>
            {
                self.set_statement_timeout(session, &value, local)
            }
            Statement::Set { name, value, local } => {
                let values = set_values.unwrap_or_else(|| vec![value]);
                Ok(empty_result(
                    RdbCommandTag::Set {
                        name: name.to_ascii_lowercase(),
                        values,
                        local,
                    },
                    session.tx_id,
                ))
            }
            stmt => {
                self.execute_data_statement(session, stmt, params, result_cap)
                    .await
            }
        }
    }

    fn begin_tx_sync(
        &self,
        session: &RdbSessionContext,
        isolation: RdbIsolationLevel,
        read_only: bool,
    ) -> RdbResult<RdbBeginTxResp> {
        let _live = self.database_lifecycle.read();
        self.catalog.ensure_bootstrap(&session.cluster)?;
        let db = self
            .catalog
            .require_database(&session.cluster, &session.database)?;
        let root_db_id = db.parent_db_id.unwrap_or(db.db_id);
        let read_only = read_only || session.read_only;
        let store = if read_only {
            self.store_for_database(root_db_id)?
        } else {
            self.pin_store_for_database(root_db_id)?
        };
        let durability = self
            .store_router
            .durability_for_store(&store)
            .map_err(RdbError::from_model_error)?;
        let tx_id = self.tx_manager.begin(BeginTxParams {
            database: db.name,
            branch: db.branch_id,
            isolation,
            read_only,
            store,
            slab: Arc::clone(&self.slab),
            durability,
        })?;
        self.tx_manager.with_tx_mut(tx_id, |tx| {
            tx.database_identity = Some((db.cluster_id, db.db_id));
            Ok(())
        })?;
        Ok(RdbBeginTxResp { tx_id })
    }
}

impl RdbPort for RdbEngine {
    fn execute_statement_capped<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        sql: &'a str,
        params: &'a [RdbValue],
        result_cap: Option<RdbResultCap>,
    ) -> RdbFuture<'a, RdbQueryResult> {
        Box::pin(self.exec_statement_inner(session, sql, params, result_cap))
    }

    fn batch_execute<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        sql: &'a str,
        param_sets: &'a [Vec<RdbValue>],
    ) -> RdbFuture<'a, RdbBatchExecuteResp> {
        Box::pin(async move {
            let mut results = Vec::with_capacity(param_sets.len());
            for params in param_sets {
                results.push(
                    self.exec_statement_inner(session, sql, params, None)
                        .await?,
                );
            }
            Ok(RdbBatchExecuteResp { results })
        })
    }

    fn begin_tx<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        isolation: RdbIsolationLevel,
        read_only: bool,
    ) -> RdbFuture<'a, RdbBeginTxResp> {
        Box::pin(async move { self.begin_tx_sync(session, isolation, read_only) })
    }

    fn commit_tx<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        tx_id: RdbTxId,
    ) -> RdbFuture<'a, ()> {
        Box::pin(async move {
            let _ = self.reap_idle_transactions();
            self.commit_write(tx_id).await
        })
    }

    fn rollback_tx<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        tx_id: RdbTxId,
    ) -> RdbFuture<'a, ()> {
        Box::pin(async move {
            let _ = self.reap_idle_transactions();
            self.tx_manager.rollback(tx_id)
        })
    }

    fn copy_in<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        sql: &'a str,
        payload: &'a [u8],
    ) -> RdbFuture<'a, RdbQueryResult> {
        Box::pin(async move {
            let stmt = parse_sql_in_schema(sql, &session.schema)?;
            match stmt {
                Statement::Copy {
                    schema,
                    table,
                    columns,
                    from_stdin: true,
                    format,
                    delimiter,
                    header,
                } => {
                    let stmt_session = self.statement_session(session, true, true)?;
                    let result = self
                        .exec_copy_in(
                            &stmt_session,
                            schema,
                            table,
                            columns,
                            format,
                            delimiter,
                            header,
                            payload,
                        )
                        .await;
                    self.abort_on_timeout(session.tx_id, result)
                }
                _ => Err(RdbError::syntax("expected COPY ... FROM STDIN")),
            }
        })
    }

    fn copy_out<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        sql: &'a str,
    ) -> RdbFuture<'a, RdbCopyOutResp> {
        Box::pin(async move {
            let stmt = parse_sql_in_schema(sql, &session.schema)?;
            match stmt {
                Statement::Copy {
                    schema,
                    table,
                    columns,
                    from_stdin: false,
                    format,
                    delimiter,
                    header,
                } => {
                    let stmt_session = self.statement_session(session, false, true)?;
                    let result = self.exec_copy_out(
                        &stmt_session,
                        schema,
                        table,
                        columns,
                        format,
                        delimiter,
                        header,
                    );
                    self.abort_on_timeout(session.tx_id, result)
                }
                _ => Err(RdbError::syntax("expected COPY ... TO STDOUT")),
            }
        })
    }

    fn get_role_auth_info<'a>(
        &'a self,
        cluster: &'a str,
        role_name: &'a str,
    ) -> RdbFuture<'a, RdbRoleAuthInfo> {
        let catalog = Arc::clone(&self.catalog);
        let cluster = cluster.to_owned();
        let role_name = role_name.to_owned();
        Box::pin(transaction::run_write(move || {
            catalog.ensure_bootstrap(&cluster)?;
            let role = catalog.get_role(&cluster, &role_name)?.ok_or_else(|| {
                RdbError::new(
                    contracts::rdb::RdbErrorCode::InvalidPassword,
                    format!("role \"{role_name}\" does not exist"),
                )
            })?;
            Ok(RdbRoleAuthInfo {
                role_name: role.name.clone(),
                can_login: role.can_login,
                is_superuser: role.is_superuser,
                has_rds_iam: role.has_rds_iam(),
                scram_verifier: role.scram_verifier,
            })
        }))
    }
}
