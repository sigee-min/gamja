//! Ordered RESP pipeline execution: every decoded frame (valid command, invalid command
//! frame, or protocol error) becomes one [`PipelineEntry`] and replies are produced strictly
//! in entry order. Consecutive engine commands run as one blocking chunk that stops once its
//! encoded replies reach the remaining outbound budget, so buffered output stays bounded.

use super::{
    commands::{handle_auth, handle_hello, handle_publish, handle_subscribe, handle_unsubscribe},
    session::{ConnState, SessionAction},
};
use crate::plane::{classify_resp_plane, resp_rejection_value};
use bytes::Bytes;
use gateway_kit::plane::{PlaneClass, PlanePermit};
use kvstore::{RespValue, RespVersion, encoded_len, engine::ERR_NOAUTH};
use std::{collections::VecDeque, sync::Arc};
use tokio::time::timeout_at;

const ERR_SUBSCRIBED_CONTEXT: &str =
    "ERR only (P)SUBSCRIBE / (P)UNSUBSCRIBE / PING / QUIT allowed in this context";

/// One decoded pipeline frame awaiting its in-order reply.
pub(super) enum PipelineEntry {
    Command {
        args: Vec<Bytes>,
        kind: Option<CommandKind>,
        class: PlaneClass,
    },
    Invalid,
    Fatal(RespValue),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum CommandKind {
    Auth,
    Hello,
    Ping,
    Quit,
    Publish,
    Subscribe,
    Unsubscribe,
    Psubscribe,
    Punsubscribe,
    Engine,
}

fn classify_command(cmd: &[Bytes]) -> Option<CommandKind> {
    let raw = cmd.first()?;
    let name = std::str::from_utf8(raw).ok()?;
    Some(match name.to_ascii_uppercase().as_str() {
        "AUTH" => CommandKind::Auth,
        "HELLO" => CommandKind::Hello,
        "PING" => CommandKind::Ping,
        "QUIT" => CommandKind::Quit,
        "PUBLISH" => CommandKind::Publish,
        "SUBSCRIBE" => CommandKind::Subscribe,
        "UNSUBSCRIBE" => CommandKind::Unsubscribe,
        "PSUBSCRIBE" => CommandKind::Psubscribe,
        "PUNSUBSCRIBE" => CommandKind::Punsubscribe,
        _ => CommandKind::Engine,
    })
}

/// RESP2 subscribed connections are restricted to the Pub/Sub command subset; RESP3
/// connections multiplex pushes with ordinary replies and keep the full command set.
fn resp2_subscribed(conn: &ConnState) -> bool {
    conn.session.sub_count > 0 && conn.session.resp_version == RespVersion::Resp2
}

impl PipelineEntry {
    pub(super) fn command(args: Vec<Bytes>) -> Self {
        Self::Command {
            kind: classify_command(&args),
            class: classify_resp_plane(&args),
            args,
        }
    }

    fn engine_plane(&self) -> Option<PlaneClass> {
        match self {
            Self::Command {
                kind: Some(CommandKind::Engine),
                class,
                ..
            } => Some(*class),
            _ => None,
        }
    }
}

/// Execute the next pipeline step: one maximal same-plane engine chunk or one non-engine entry.
pub(super) async fn run_step(conn: &mut ConnState) -> SessionAction {
    // Authentication and subscription state may change between decoded entries.
    if conn.session.authenticated
        && !resp2_subscribed(conn)
        && let Some(class) = conn.pending.front().and_then(PipelineEntry::engine_plane)
    {
        return run_engine_chunk(conn, class).await;
    }
    let Some(entry) = conn.pending.pop_front() else {
        return SessionAction::Continue;
    };
    match conn.preauth_deadline() {
        Some(deadline) => timeout_at(deadline, dispatch_entry(conn, entry))
            .await
            .unwrap_or(SessionAction::Close),
        None => dispatch_entry(conn, entry).await,
    }
}

async fn run_engine_chunk(conn: &mut ConnState, class: PlaneClass) -> SessionAction {
    let first_permit = match conn.server.plane.try_acquire_post_auth(class) {
        Ok(permit) => permit,
        Err(rej) => {
            let _ = conn.pending.pop_front();
            conn.push_frame(&resp_rejection_value(rej));
            return SessionAction::Continue;
        }
    };
    // Transfer the deque itself. Its head is the resume cursor across output stops.
    let mut pending = std::mem::take(&mut conn.pending);
    let mut remaining = conn
        .server
        .limits
        .max_output_buffer_bytes
        .saturating_sub(conn.write_buf.len());
    // One hash field or list element can exceed the output high-water
    // mark. A standalone page can stream up to one bounded RESP frame.
    // Keep the combined allowance unchanged for buffered/pipelined replies.
    if conn.write_buf.is_empty()
        && pending.len() == 1
        && let Some(PipelineEntry::Command { args, .. }) = pending.front()
        && args.first().is_some_and(|op| {
            op.eq_ignore_ascii_case(b"HSCAN") || op.eq_ignore_ascii_case(b"LRANGE")
        })
    {
        remaining = kvstore::resp::MAX_FRAME_BYTES;
    }
    let version = conn.session.resp_version;
    let engine = Arc::clone(&conn.server.engine);
    let plane = Arc::clone(&conn.server.plane);
    let mut session = conn.session.clone();
    let res = conn
        .server
        .executors
        .run(class, move || {
            let mut initial_permit = Some(first_permit);
            let replies = drain_chunk(&mut pending, class, |cmd| {
                let permit = match initial_permit.take() {
                    Some(p) => Ok(p),
                    None => plane.try_acquire_post_auth(class),
                };
                let reply = match permit {
                    Ok(_permit) => engine.execute_with_budget(&mut session, cmd, &mut remaining),
                    Err(rej) => {
                        let reply = resp_rejection_value(rej);
                        remaining = remaining.saturating_sub(encoded_len(&reply, version));
                        reply
                    }
                };
                (reply, remaining == 0)
            });
            (session, replies, pending)
        })
        .await;

    let Ok((session, replies, rest)) = res else {
        conn.push_frame(&RespValue::error("ERR command worker failed"));
        return SessionAction::Close;
    };
    conn.session = session;
    conn.pending = rest;
    conn.push_replies(replies);
    SessionAction::Continue
}

fn drain_chunk(
    pending: &mut VecDeque<PipelineEntry>,
    class: PlaneClass,
    mut execute: impl FnMut(&[Bytes]) -> (RespValue, bool),
) -> Vec<RespValue> {
    let mut replies = Vec::new();
    while let Some(PipelineEntry::Command { args, .. }) = pending.pop_front_if(|entry| {
        let matched = entry.engine_plane() == Some(class);
        #[cfg(test)]
        if matched {
            tests::POPS.set(tests::POPS.get() + 1);
        }
        matched
    }) {
        let (reply, output_full) = execute(&args);
        replies.push(reply);
        if output_full {
            break;
        }
    }
    replies
}

async fn dispatch_entry(conn: &mut ConnState, entry: PipelineEntry) -> SessionAction {
    if let PipelineEntry::Fatal(err) = entry {
        conn.push_frame(&err);
        return SessionAction::Close;
    }
    if !conn.session.authenticated {
        let _preauth = match conn.server.plane.try_acquire_preauth() {
            Ok(permit) => permit,
            Err(rej) => {
                conn.push_frame(&resp_rejection_value(rej));
                return SessionAction::Continue;
            }
        };
        return match entry {
            PipelineEntry::Invalid => {
                conn.push_frame(&RespValue::error("ERR invalid command frame"));
                SessionAction::Continue
            }
            PipelineEntry::Command { args, kind, .. } => {
                dispatch_command(conn, &args, kind, None).await
            }
            PipelineEntry::Fatal(_) => SessionAction::Close,
        };
    }

    let class = match &entry {
        PipelineEntry::Command { class, .. } => *class,
        PipelineEntry::Invalid | PipelineEntry::Fatal(_) => PlaneClass::default_unclassified(),
    };
    let permit = match conn.server.plane.try_acquire_post_auth(class) {
        Ok(permit) => permit,
        Err(rej) => {
            conn.push_frame(&resp_rejection_value(rej));
            return SessionAction::Continue;
        }
    };
    match entry {
        PipelineEntry::Invalid => {
            conn.push_frame(&RespValue::error("ERR invalid command frame"));
            SessionAction::Continue
        }
        PipelineEntry::Command { args, kind, .. } => {
            dispatch_command(conn, &args, kind, Some(permit)).await
        }
        PipelineEntry::Fatal(_) => SessionAction::Close,
    }
}

fn ping_reply(conn: &ConnState, args: &[Bytes]) -> RespValue {
    if args.len() > 1 {
        return RespValue::error("ERR wrong number of arguments for 'PING' command");
    }
    if resp2_subscribed(conn) {
        let echo = args.first().cloned().unwrap_or_default();
        return RespValue::Array(vec![RespValue::bulk("pong"), RespValue::BulkString(echo)]);
    }
    match args.first() {
        Some(echo) => RespValue::BulkString(echo.clone()),
        None => RespValue::pong(),
    }
}

async fn dispatch_command(
    conn: &mut ConnState,
    cmd: &[Bytes],
    kind: Option<CommandKind>,
    permit: Option<PlanePermit>,
) -> SessionAction {
    let args = cmd.get(1..).unwrap_or(&[]);
    match kind {
        None => conn.push_frame(&RespValue::error("ERR empty or invalid command")),
        Some(kind)
            if resp2_subscribed(conn)
                && !matches!(
                    kind,
                    CommandKind::Auth
                        | CommandKind::Ping
                        | CommandKind::Quit
                        | CommandKind::Subscribe
                        | CommandKind::Psubscribe
                        | CommandKind::Unsubscribe
                        | CommandKind::Punsubscribe
                ) =>
        {
            conn.push_frame(&RespValue::error(ERR_SUBSCRIBED_CONTEXT));
        }
        Some(CommandKind::Quit) => {
            if !args.is_empty() {
                conn.push_frame(&RespValue::error(
                    "ERR wrong number of arguments for 'QUIT' command",
                ));
                return SessionAction::Continue;
            }
            conn.session.quit_requested = true;
            conn.push_frame(&RespValue::ok());
            return SessionAction::Close;
        }
        Some(CommandKind::Ping) => {
            let reply = ping_reply(conn, args);
            conn.push_frame(&reply);
        }
        Some(CommandKind::Auth) => handle_auth(conn, args).await,
        Some(CommandKind::Hello) => handle_hello(conn, args).await,
        Some(_) if !conn.session.authenticated => {
            conn.push_frame(&RespValue::error(ERR_NOAUTH));
        }
        Some(CommandKind::Subscribe) => handle_subscribe(conn, args, false).await,
        Some(CommandKind::Psubscribe) => handle_subscribe(conn, args, true).await,
        Some(CommandKind::Unsubscribe) => handle_unsubscribe(conn, args, false).await,
        Some(CommandKind::Punsubscribe) => handle_unsubscribe(conn, args, true).await,
        Some(CommandKind::Publish) if let Some(permit) = permit => {
            handle_publish(conn, args, permit).await;
        }
        Some(CommandKind::Publish | CommandKind::Engine) => {
            conn.push_frame(&RespValue::error("ERR unexpected engine command state"));
        }
    }
    SessionAction::Continue
}

#[cfg(test)]
mod tests {
    use super::*;

    thread_local! {
        pub(super) static POPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    #[test]
    fn every_output_stop_resumes_without_requeueing() {
        for size in [1, 24, 64] {
            let mut pending: VecDeque<_> = (0..size)
                .map(|i| {
                    PipelineEntry::command(vec![Bytes::from_static(b"GET"), Bytes::from(vec![i])])
                })
                .collect();
            pending.push_back(PipelineEntry::command(vec![
                Bytes::from_static(b"SELECT"),
                Bytes::from_static(b"0"),
            ]));
            let mut executed = 0;
            POPS.set(0);
            for _ in 0..size {
                let replies = drain_chunk(&mut pending, PlaneClass::Data, |args| {
                    assert_eq!(args[1][0], executed);
                    executed += 1;
                    (RespValue::ok(), true)
                });
                assert_eq!(replies.len(), 1);
                assert_eq!(pending.len(), 1 + usize::from(size - executed));
            }
            assert_eq!(executed, size);
            // Each matched pop beyond the executed count would be a requeued command.
            let requeues = POPS.get() - usize::from(executed);
            assert_eq!(requeues, 0);
            assert_eq!(
                pending.front().and_then(PipelineEntry::engine_plane),
                Some(PlaneClass::Control)
            );
        }
    }
}
