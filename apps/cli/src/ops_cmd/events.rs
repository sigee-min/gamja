//! Operational event streaming and outbox polling (`gamja events watch`).

use super::{parse_severity, poll_repeat};
use crate::{ArgCursor, http_client::stream_sse, output::OutputFormat, remote::ConnectionFlags};
use contracts::events::{CloudEvent, EventSeverity, OutboxEventRecord};
use model::{Error, Result};
use serde_json::json;
use std::{ffi::OsString, time::Duration};

pub fn run_events(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let [sub, rest @ ..] = args else {
        return Err(Error::InvalidArgument(
            "usage: gamja events watch [--since-seq <n>] [--limit <n>] [--severity info|warning|critical] [--type <prefix>] [--once] [--sse <url>]".into(),
        ));
    };
    if sub != "watch" {
        return Err(Error::InvalidArgument(
            "usage: gamja events watch [--since-seq <n>] [--limit <n>] [--severity info|warning|critical] [--type <prefix>] [--once] [--sse <url>]".into(),
        ));
    }

    let mut since_seq: u64 = 0;
    let mut limit: usize = 64;
    let mut min_severity: Option<EventSeverity> = None;
    let mut type_prefix: Option<String> = None;
    let mut once = false;
    let mut sse_url: Option<String> = None;
    let mut interval_ms: u64 = 1000;
    let mut max_polls: usize = 1;
    let mut cursor = ArgCursor::new(rest);
    while let Some(flag) = cursor.next_flag()? {
        match flag {
            "--since-seq" => since_seq = cursor.next_num("--since-seq requires a number")?,
            "--limit" => limit = cursor.next_num("--limit requires a number")?,
            "--severity" => {
                min_severity = Some(
                    cursor
                        .next_parsed("--severity requires info|warning|critical", parse_severity)?,
                );
            }
            "--type" => {
                type_prefix = Some(cursor.next_string("--type requires an event prefix")?);
            }
            "--once" => once = true,
            "--interval-ms" => interval_ms = cursor.next_num("--interval-ms requires ms")?,
            "--max-polls" => max_polls = cursor.next_num("--max-polls requires count")?,
            "--sse" => sse_url = Some(cursor.next_string("--sse requires an http:// URL")?),
            _ => return Err(Error::InvalidArgument("unknown events watch flag".into())),
        }
    }

    if let Some(url) = sse_url {
        let max_events = if once { limit.max(1) } else { limit };
        let mut collected = Vec::new();
        stream_sse(&url, &[], Duration::from_secs(5), max_events, |sse| {
            if let Ok(evt) = serde_json::from_str::<CloudEvent>(&sse.data) {
                if event_matches(&evt, min_severity, type_prefix.as_deref()) {
                    collected.push(evt);
                }
            } else if !sse.data.is_empty() {
                collected.push(CloudEvent::new(
                    sse.id.unwrap_or_else(|| "sse".into()),
                    "sse",
                    sse.event.unwrap_or_else(|| "message".into()),
                    0,
                    "",
                    EventSeverity::Info,
                    json!({ "raw": sse.data }),
                ));
            }
            Ok(true)
        })?;
        return format.present(&collected);
    }

    let ctrl = conn.connect_controller()?;
    let polls = if once { 1 } else { max_polls.max(1) };
    let emitted = collect_outbox_events(
        &OutboxQuery {
            polls,
            interval_ms,
            since_seq,
            limit,
            min_severity,
            type_prefix: type_prefix.as_deref(),
        },
        |cursor_seq, batch_limit| ctrl.list_outbox_events(cursor_seq, batch_limit),
    )?;
    format.present(&emitted)
}

struct OutboxQuery<'a> {
    polls: usize,
    interval_ms: u64,
    since_seq: u64,
    limit: usize,
    min_severity: Option<EventSeverity>,
    type_prefix: Option<&'a str>,
}

fn collect_outbox_events(
    query: &OutboxQuery<'_>,
    mut fetch_outbox: impl FnMut(u64, usize) -> Result<Vec<OutboxEventRecord>>,
) -> Result<Vec<OutboxEventRecord>> {
    let mut cursor_seq = query.since_seq;
    let mut emitted = Vec::new();
    poll_repeat(query.polls, query.interval_ms, || {
        let records = fetch_outbox(cursor_seq, query.limit)?;
        for rec in records {
            cursor_seq = cursor_seq.max(rec.seq);
            if event_matches(&rec.event, query.min_severity, query.type_prefix) {
                emitted.push(rec);
            }
        }
        Ok(())
    })?;
    Ok(emitted)
}

fn event_matches(
    event: &CloudEvent,
    min_severity: Option<EventSeverity>,
    type_prefix: Option<&str>,
) -> bool {
    if let Some(min) = min_severity
        && event.severity < min
    {
        return false;
    }
    if let Some(prefix) = type_prefix
        && !event.event_type.starts_with(prefix)
    {
        return false;
    }
    true
}
