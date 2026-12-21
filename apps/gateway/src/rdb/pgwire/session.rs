//! Per-connection PostgreSQL v3 session loop (Simple Query, Extended Query, COPY IN/OUT).

use super::{
    auth_flow::authenticate_connection,
    codec::{BackendBuf, FormatCodes, FrontendMessage, PgFrame, PgFrameReader},
    extended::{BindError, ExtendedState},
    preauth::{PreAuthLease, PreAuthMemoryBudget, handshake_deadline_expired, run_before_deadline},
    sql_util::{
        CopyDirection, apply_parsed_set, apply_startup_params, classify_copy, is_rollback_or_abort,
        split_sql_statements,
    },
    types::encode_pg_value,
};
use crate::rdb::auth::RdsIamVerifier;
use contracts::rdb::{
    RdbCommandTag, RdbError, RdbErrorCode, RdbPort, RdbQueryResult, RdbResult, RdbSessionContext,
    RdbValue,
};
use gateway_kit::http::BodyByteBudget;
use std::{collections::BTreeMap, net::IpAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    time::Instant,
};

const MAX_COPY_IN_BYTES: usize = 20 * 1024 * 1024;
const SERVER_PARAMS: &[(&str, &str)] = &[
    ("server_version", "16.4 (Gamja RDB)"),
    ("server_encoding", "UTF8"),
    ("client_encoding", "UTF8"),
    ("DateStyle", "ISO, MDY"),
    ("TimeZone", "UTC"),
    ("standard_conforming_strings", "on"),
    ("integer_datetimes", "on"),
    ("is_superuser", "off"),
];

/// Shared immutable context passed into each PostgreSQL v3 connection handler.
pub struct PgConnContext {
    pub backend: Arc<dyn RdbPort>,
    pub iam_verifier: Arc<RdsIamVerifier>,
    pub preauth_memory_budget: Arc<PreAuthMemoryBudget>,
    pub max_frame_bytes: usize,
    pub frame_read_timeout: Duration,
    pub frame_memory_budget: Arc<BodyByteBudget>,
    pub cluster: String,
    pub peer_ip: Option<IpAddr>,
    pub is_tls: bool,
    pub pid: i32,
    pub secret: i32,
}

struct PgSession {
    ctx: PgConnContext,
    session: RdbSessionContext,
    in_failed_tx: bool,
    extended_failed: bool,
    fatal_close: bool,
    is_superuser: bool,
    extended: ExtendedState,
    frame_reader: PgFrameReader,
    out: BackendBuf,
}

/// Run an already-accepted PostgreSQL v3 session after `StartupMessage` has been read,
/// completing authentication before `handshake_deadline` while keeping `startup_lease`
/// accounted until the session transitions past authentication.
pub async fn run_session<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    ctx: PgConnContext,
    mut startup_params: BTreeMap<String, String>,
    startup_lease: PreAuthLease,
    handshake_deadline: Instant,
) {
    let mut sess_ctx = RdbSessionContext {
        cluster: ctx.cluster.clone(),
        ..Default::default()
    };
    // Extract only `user` in-place for authentication; defer full session parameter
    // conversion (and `options` parsing) until authentication succeeds so unauthenticated
    // connections never allocate overlapping map storage or expand `options`.
    if let Some(user) = startup_params.remove("user")
        && !user.is_empty()
    {
        sess_ctx.user = user;
    }

    let frame_reader = PgFrameReader::new(
        ctx.max_frame_bytes,
        ctx.frame_read_timeout,
        Arc::clone(&ctx.frame_memory_budget),
    );
    let mut session = PgSession {
        ctx,
        session: sess_ctx,
        in_failed_tx: false,
        extended_failed: false,
        fatal_close: false,
        is_superuser: false,
        extended: ExtendedState::default(),
        frame_reader,
        out: BackendBuf::new(),
    };

    if handshake_deadline_expired(handshake_deadline) {
        return;
    }

    let Some(auth_res) = run_before_deadline(
        handshake_deadline,
        authenticate_connection(
            &mut stream,
            &session.ctx,
            &session.session,
            &mut session.out,
        ),
    )
    .await
    else {
        return;
    };

    match auth_res {
        Ok(is_su) => session.is_superuser = is_su,
        Err(err) => {
            session.out.error_response(&err);
            let _ =
                run_before_deadline(handshake_deadline, session.out.flush_to(&mut stream)).await;
            return;
        }
    }

    if handshake_deadline_expired(handshake_deadline) {
        return;
    }

    if let Err(err) = apply_startup_params(startup_params, &mut session.session) {
        session.out.error_response(&err);
        let _ = run_before_deadline(handshake_deadline, session.out.flush_to(&mut stream)).await;
        return;
    }
    session.send_startup_ready();
    if !matches!(
        run_before_deadline(handshake_deadline, session.out.flush_to(&mut stream)).await,
        Some(Ok(()))
    ) {
        return;
    }

    if handshake_deadline_expired(handshake_deadline) {
        return;
    }

    drop(startup_lease);

    loop {
        let frame = match session.frame_reader.read_message(&mut stream).await {
            Ok(Some(f)) => f,
            Ok(None) => break,
            Err(err) => {
                let _ = session.fail_fatal_frame_error(&mut stream, err).await;
                break;
            }
        };
        if matches!(frame.message, FrontendMessage::Terminate) {
            break;
        }
        if session.handle_message(&mut stream, frame).await.is_err() {
            break;
        }
    }

    if let Some(tx_id) = session.session.tx_id.take() {
        let _ = session
            .ctx
            .backend
            .rollback_tx(&session.session, tx_id)
            .await;
    }
}

impl PgSession {
    fn send_startup_ready(&mut self) {
        for &(k, v) in SERVER_PARAMS {
            let val = if k == "is_superuser" && self.is_superuser {
                "on"
            } else {
                v
            };
            self.out.parameter_status(k, val);
        }
        self.out.backend_key_data(self.ctx.pid, self.ctx.secret);
        self.out.ready_for_query(self.tx_status_byte());
    }

    fn tx_status_byte(&self) -> u8 {
        if self.in_failed_tx {
            b'E'
        } else if self.session.tx_id.is_some() {
            b'T'
        } else {
            b'I'
        }
    }

    async fn handle_message<S: AsyncRead + AsyncWrite + Unpin>(
        &mut self,
        stream: &mut S,
        frame: PgFrame,
    ) -> RdbResult<()> {
        let msg = frame.message;
        // PostgreSQL discards the rest of a failed extended-query cycle until
        // Sync. In particular, a pipelined Execute must not replace a Describe
        // cancellation with a subsequent failed-transaction error.
        if self.extended_failed && !matches!(msg, FrontendMessage::Sync | FrontendMessage::Flush) {
            return Ok(());
        }
        match msg {
            FrontendMessage::Query(sql) => {
                self.handle_simple_query(stream, &sql).await?;
                self.out.ready_for_query(self.tx_status_byte());
                self.out.flush_to(stream).await?;
            }
            FrontendMessage::Parse {
                name,
                sql,
                param_oids,
            } => match self.extended.parse(name, sql, param_oids) {
                Ok(()) => self.out.parse_complete(),
                Err(err) => self.record_extended_error(&err),
            },
            FrontendMessage::Bind {
                portal,
                statement,
                param_formats,
                params,
                result_formats,
            } => {
                self.handle_bind(portal, &statement, &param_formats, &params, result_formats)
                    .await;
            }
            FrontendMessage::Describe { kind, name } => {
                if let Err(err) = self.handle_describe(kind, &name).await {
                    self.record_extended_error(&err);
                }
            }
            FrontendMessage::Execute { portal, max_rows } => {
                if let Err(err) = self.handle_execute(stream, &portal, max_rows).await {
                    if self.fatal_close {
                        return Err(err);
                    }
                    self.record_extended_error(&err);
                }
            }
            FrontendMessage::Close { kind, name } => match self.extended.close(kind, &name) {
                Ok(()) => self.out.close_complete(),
                Err(err) => self.record_extended_error(&err),
            },
            FrontendMessage::Flush => {
                self.out.flush_to(stream).await?;
            }
            FrontendMessage::Sync => {
                self.extended_failed = false;
                self.out.ready_for_query(self.tx_status_byte());
                self.out.flush_to(stream).await?;
            }
            FrontendMessage::CopyData(_)
            | FrontendMessage::CopyDone
            | FrontendMessage::CopyFail(_)
            | FrontendMessage::Password(_)
            | FrontendMessage::Terminate => {}
        }
        if let Err(err) = self.out.check_overflow() {
            self.out.reset_for_fatal_error(&err);
            let _ = self.out.flush_to(stream).await;
            return Err(err);
        }
        Ok(())
    }

    async fn handle_simple_query<S: AsyncRead + AsyncWrite + Unpin>(
        &mut self,
        stream: &mut S,
        sql: &str,
    ) -> RdbResult<()> {
        let stmts = split_sql_statements(sql);
        if stmts.is_empty() {
            self.out.empty_query_response();
            return Ok(());
        }
        for stmt in stmts {
            if let Err(err) = self.run_single_statement(stream, stmt, &[], &[]).await {
                if self.fatal_close {
                    return Err(err);
                }
                self.record_error(&err);
                break;
            }
        }
        Ok(())
    }

    async fn run_single_statement<S: AsyncRead + AsyncWrite + Unpin>(
        &mut self,
        stream: &mut S,
        sql: &str,
        params: &[RdbValue],
        result_formats: &[i16],
    ) -> RdbResult<()> {
        self.check_failed_tx_gate(sql)?;
        if let Some(dir) = classify_copy(sql) {
            return self.dispatch_copy(stream, sql, dir).await;
        }
        let res = self.execute_and_update_session(sql, params, &[]).await?;
        if !res.columns.is_empty() {
            self.out.row_description(&res.columns, result_formats)?;
            self.out.check_overflow()?;
        }
        emit_query_result(
            &mut self.out,
            stream,
            &res,
            result_formats,
            0,
            res.rows.len(),
        )
        .await
    }

    async fn execute_and_update_session(
        &mut self,
        sql: &str,
        params: &[RdbValue],
        param_oids: &[u32],
    ) -> RdbResult<RdbQueryResult> {
        let res = self
            .ctx
            .backend
            .execute_statement_typed(&self.session, sql, params, param_oids, None)
            .await?;
        self.session.tx_id = res.tx_id;
        match res.command_tag {
            RdbCommandTag::Rollback | RdbCommandTag::Commit => {
                self.in_failed_tx = false;
            }
            RdbCommandTag::CommitWithSettings(ref settings) => {
                self.in_failed_tx = false;
                for (name, values) in settings {
                    self.session.apply_set_assignment(name, values);
                }
            }
            RdbCommandTag::Set {
                ref name,
                ref values,
                local,
            } if res.tx_id.is_none() => {
                apply_parsed_set(name, values, local, &mut self.session);
            }
            _ => {}
        }
        Ok(res)
    }

    async fn dispatch_copy<S: AsyncRead + AsyncWrite + Unpin>(
        &mut self,
        stream: &mut S,
        sql: &str,
        dir: CopyDirection,
    ) -> RdbResult<()> {
        match dir {
            CopyDirection::FromStdin => self.handle_copy_in(stream, sql).await,
            CopyDirection::ToStdout => self.handle_copy_out(sql).await,
        }
    }

    async fn handle_copy_in<S: AsyncRead + AsyncWrite + Unpin>(
        &mut self,
        stream: &mut S,
        sql: &str,
    ) -> RdbResult<()> {
        self.out.copy_in_response(0);
        self.out.flush_to(stream).await?;

        let mut payload = Vec::new();
        loop {
            let frame = match self.frame_reader.read_message(stream).await {
                Ok(Some(frame)) => frame,
                Ok(None) => {
                    self.fatal_close = true;
                    return Err(RdbError::internal("EOF during COPY IN"));
                }
                Err(err) => {
                    return Err(self.fail_fatal_frame_error(stream, err).await);
                }
            };
            match frame.message {
                FrontendMessage::CopyData(chunk) => {
                    if payload.len().saturating_add(chunk.len()) > MAX_COPY_IN_BYTES {
                        return Err(RdbError::invalid_text_rep("COPY IN payload exceeds 20 MiB"));
                    }
                    payload.extend_from_slice(&chunk);
                }
                FrontendMessage::CopyDone => break,
                FrontendMessage::CopyFail(reason) => {
                    return Err(RdbError::invalid_text_rep(format!(
                        "COPY failed by client: {reason}"
                    )));
                }
                // PostgreSQL COPY IN ignores Flush and Sync; abort on any other message.
                FrontendMessage::Flush | FrontendMessage::Sync => {}
                FrontendMessage::Terminate => {
                    self.fatal_close = true;
                    return Err(RdbError::internal("terminated during COPY IN"));
                }
                FrontendMessage::Password(_)
                | FrontendMessage::Query(_)
                | FrontendMessage::Parse { .. }
                | FrontendMessage::Bind { .. }
                | FrontendMessage::Describe { .. }
                | FrontendMessage::Execute { .. }
                | FrontendMessage::Close { .. } => {
                    return Err(RdbError::syntax(
                        "unexpected frontend message during COPY IN",
                    ));
                }
            }
        }
        let res = self
            .ctx
            .backend
            .copy_in(&self.session, sql, &payload)
            .await?;
        self.session.tx_id = res.tx_id;
        self.out.command_complete(&res.command_tag.to_pg_tag());
        Ok(())
    }

    async fn handle_copy_out(&mut self, sql: &str) -> RdbResult<()> {
        let resp = self.ctx.backend.copy_out(&self.session, sql).await?;
        self.out.copy_out_response(0);
        if !resp.payload.is_empty() {
            self.out.copy_data(&resp.payload);
        }
        self.out.copy_done();
        self.out
            .command_complete(&RdbCommandTag::Copy(resp.rows_exported).to_pg_tag());
        Ok(())
    }

    async fn handle_bind(
        &mut self,
        portal: String,
        statement: &str,
        param_formats: &[i16],
        params: &[Option<Vec<u8>>],
        result_formats: Vec<i16>,
    ) {
        let stmt = match self
            .extended
            .bind_preflight(&portal, statement, params.len())
        {
            Ok(stmt) => stmt.clone(),
            Err(err) => return self.record_bind_error(&err),
        };
        if result_formats.len() > 1 {
            if let Err(err) = self.check_failed_tx_gate(&stmt.sql) {
                return self.record_extended_error(&err);
            }
            let desc = match self
                .ctx
                .backend
                .describe_statement(&self.session, &stmt.sql, &stmt.param_oids)
                .await
            {
                Ok(desc) => desc,
                Err(err) => return self.record_extended_error(&err),
            };
            if FormatCodes::resolve(&result_formats, desc.columns.len()).is_none() {
                return self.record_protocol_violation(&format!(
                    "bind message has {} result formats but query has {} columns",
                    result_formats.len(),
                    desc.columns.len()
                ));
            }
        }
        match self
            .extended
            .bind_resolved(portal, stmt, param_formats, params, result_formats)
        {
            Ok(()) => self.out.bind_complete(),
            Err(err) => self.record_extended_error(&err),
        }
    }

    async fn handle_describe(&mut self, kind: u8, name: &str) -> RdbResult<()> {
        match kind {
            b'S' => {
                let stmt = self.extended.get_stmt(name)?;
                let (sql, oids) = (stmt.sql.clone(), stmt.param_oids.clone());
                self.check_failed_tx_gate(&sql)?;
                let desc = self
                    .ctx
                    .backend
                    .describe_statement(&self.session, &sql, &oids)
                    .await?;
                self.out.parameter_description(&desc.param_oids);
                if desc.columns.is_empty() {
                    self.out.no_data();
                } else {
                    self.out.row_description(&desc.columns, &[])?;
                }
                Ok(())
            }
            b'P' => {
                let portal = self.extended.get_portal(name)?;
                let (sql, oids, result_formats) = (
                    portal.sql.clone(),
                    portal.param_oids.clone(),
                    portal.result_formats.clone(),
                );
                self.check_failed_tx_gate(&sql)?;
                let desc = self
                    .ctx
                    .backend
                    .describe_statement(&self.session, &sql, &oids)
                    .await?;
                if desc.columns.is_empty() {
                    self.out.no_data();
                } else {
                    self.out.row_description(&desc.columns, &result_formats)?;
                }
                Ok(())
            }
            _ => Err(RdbError::syntax("invalid Describe target type")),
        }
    }

    async fn handle_execute<S: AsyncRead + AsyncWrite + Unpin>(
        &mut self,
        stream: &mut S,
        portal_name: &str,
        max_rows: i32,
    ) -> RdbResult<()> {
        let mut portal = self.extended.take_portal(portal_name)?;
        self.check_failed_tx_gate(&portal.sql)?;
        let res = match portal.buffered.take() {
            Some(r) => r,
            None => {
                if let Some(dir) = classify_copy(&portal.sql) {
                    return self.dispatch_copy(stream, &portal.sql, dir).await;
                }
                self.execute_and_update_session(&portal.sql, &portal.params, &portal.param_oids)
                    .await?
            }
        };

        let start = portal.cursor;
        let end = if max_rows > 0 {
            start.saturating_add(max_rows as usize).min(res.rows.len())
        } else {
            res.rows.len()
        };
        if end == res.rows.len() {
            return emit_query_result(
                &mut self.out,
                stream,
                &res,
                &portal.result_formats,
                start,
                end,
            )
            .await;
        }
        portal.cursor = end;
        portal.buffered = Some(res);
        self.extended.put_portal(portal_name.to_owned(), portal)?;
        let portal = self.extended.get_portal(portal_name)?;
        let Some(res) = portal.buffered.as_ref() else {
            return Err(RdbError::internal("suspended portal missing result"));
        };
        let emit_res = emit_query_result(
            &mut self.out,
            stream,
            res,
            &portal.result_formats,
            start,
            end,
        )
        .await;
        if emit_res.is_err() {
            let _ = self.extended.close(b'P', portal_name);
        }
        emit_res
    }

    fn check_failed_tx_gate(&self, sql: &str) -> RdbResult<()> {
        if !self.in_failed_tx || is_rollback_or_abort(sql) {
            return Ok(());
        }
        Err(RdbError::new(
            RdbErrorCode::InFailedSqlTransaction,
            "current transaction is aborted, commands ignored until end of transaction block",
        ))
    }

    async fn fail_fatal_frame_error<S: AsyncRead + AsyncWrite + Unpin>(
        &mut self,
        stream: &mut S,
        err: RdbError,
    ) -> RdbError {
        self.fatal_close = true;
        if err.code == RdbErrorCode::OutOfMemory {
            self.out.reset_for_fatal_error(&err);
            let _ = self.out.flush_to(stream).await;
        }
        err
    }

    fn record_bind_error(&mut self, err: &BindError) {
        match err {
            BindError::ProtocolViolation(msg) => self.record_protocol_violation(msg),
            BindError::Rdb(err) => self.record_extended_error(err),
        }
    }

    fn record_extended_error(&mut self, err: &RdbError) {
        self.extended_failed = true;
        self.record_error(err);
    }

    fn record_protocol_violation(&mut self, message: &str) {
        self.extended_failed = true;
        self.mark_tx_failed(false);
        self.out.protocol_error_response("08P01", message);
    }

    fn record_error(&mut self, err: &RdbError) {
        self.mark_tx_failed(err.code == RdbErrorCode::QueryCanceled);
        self.out.error_response(err);
    }

    fn mark_tx_failed(&mut self, cleared_by_cancel: bool) {
        if self.session.tx_id.is_some() {
            self.in_failed_tx = true;
            if cleared_by_cancel {
                // The engine has already rolled back the transaction. Keep
                // the protocol failed-transaction state, not its stale ID.
                self.session.tx_id = None;
            }
        }
    }
}

async fn emit_query_result<S: AsyncWrite + Unpin>(
    out: &mut BackendBuf,
    stream: &mut S,
    res: &RdbQueryResult,
    result_formats: &[i16],
    start_row: usize,
    end: usize,
) -> RdbResult<()> {
    let formats = FormatCodes::resolve(result_formats, res.columns.len())
        .ok_or_else(|| RdbError::internal("result format count does not match column count"))?;
    for row in &res.rows[start_row..end] {
        let cells: Vec<Option<Vec<u8>>> = match formats {
            FormatCodes::Broadcast(fmt) => row
                .values
                .iter()
                .zip(&res.columns)
                .map(|(val, col)| encode_pg_value(val, col, fmt))
                .collect::<RdbResult<_>>()?,
            FormatCodes::PerItem(many) => row
                .values
                .iter()
                .zip(&res.columns)
                .zip(many)
                .map(|((val, col), &fmt)| encode_pg_value(val, col, fmt))
                .collect::<RdbResult<_>>()?,
        };
        out.data_row(&cells);
        out.check_overflow()?;
        out.flush_if_high_water(stream).await?;
    }
    if end < res.rows.len() {
        out.portal_suspended();
    } else if matches!(res.command_tag, RdbCommandTag::Empty) {
        out.empty_query_response();
    } else {
        out.command_complete(&res.command_tag.to_pg_tag());
    }
    out.check_overflow()?;
    Ok(())
}
