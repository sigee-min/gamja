//! `gamja kvstore` CLI management subcommands (`create`, `list`, `get`, `delete`)
//! calling the Gamja native `/v1/kvstore/clusters` JSON API.

use crate::{
    ArgCursor,
    command_spec::{CliCommandSpec, CommandCategory, CommandHandler},
    http_client::{HttpResponse, http_post_json, http_request},
    output::{OutputFormat, print_output},
    text,
};
use model::{Error, Result, encoding::uri_encode};
use serde_json::{Map, Value, json};
use std::{
    collections::BTreeMap, env, ffi::OsString, fmt::Write as _, process::ExitCode, time::Duration,
};

const BASE_PATH: &str = "/v1/kvstore/clusters";
const DEFAULT_ADDR: &str = "https://localhost";
const HTTP_TIMEOUT: Duration = Duration::from_secs(15);

pub(crate) const SPEC: CliCommandSpec = CliCommandSpec {
    name: "kvstore",
    category: CommandCategory::ClusterAdmin,
    summary: "Manage KVStore clusters (RESP sessions namespace-scoped until #1452)",
    usage_lines: &[
        "kvstore create <cluster-id> [--engine <kvstore|valkey>] [--tls <true|false>] [--tag <k=v>...] [--addr <url>] [--token <tok>]",
        "kvstore list [--limit <1..100>] [--next-token <token>] [--addr <url>] [--token <tok>]",
        "kvstore get <cluster-id> [--addr <url>] [--token <tok>]",
        "kvstore delete <cluster-id> [--addr <url>] [--token <tok>]",
    ],
    subcommands: &["create", "list", "get", "delete"],
    default_output: OutputFormat::Json,
    handler: CommandHandler::Direct(|c| {
        run(c.args, c.format)?;
        Ok(ExitCode::SUCCESS)
    }),
};

enum Op<'a> {
    Create(
        Option<&'a str>,
        Option<&'a str>,
        Option<bool>,
        BTreeMap<&'a str, &'a str>,
    ),
    List(Option<usize>, Option<&'a str>),
    Id(&'static str, Option<&'a str>),
}

type Parsed<'a> = (Option<&'a str>, Option<&'a str>, Op<'a>);

pub fn run(args: &[OsString], format: OutputFormat) -> Result<()> {
    let Some(cmd) = parse(args)? else {
        println!("{}", usage());
        return Ok(());
    };
    dispatch(cmd, format)
}

fn invalid(msg: impl Into<String>) -> Error {
    Error::InvalidArgument(msg.into().into())
}

fn usage() -> String {
    format!(
        "Usage:\n  gamja {}\nRESP uses the configured shared Edge endpoint and sessions are namespace-scoped until per-cluster binding lands (https://github.com/sigee-hub/gamja/issues/1452). Use the returned next_token for the next list page.",
        SPEC.usage_lines.join("\n  gamja ")
    )
}

fn parse(args: &[OsString]) -> Result<Option<Parsed<'_>>> {
    let [sub_os, rest @ ..] = args else {
        return Err(invalid(usage()));
    };
    let sub = text(sub_os)?;
    if matches!(sub, "-h" | "--help" | "help") {
        return Ok(None);
    }
    let Some(idx) = SPEC.subcommands.iter().position(|&v| v == sub) else {
        return Err(invalid(format!(
            "unknown kvstore subcommand `{sub}`\n{}",
            usage()
        )));
    };
    let mut op = match idx {
        0 => Op::Create(None, None, None, BTreeMap::new()),
        1 => Op::List(None, None),
        2 => Op::Id("GET", None),
        _ => Op::Id("DELETE", None),
    };
    let (mut addr, mut token, mut c) = (None, None, ArgCursor::new(rest));
    while let Some(arg) = c.next_flag()? {
        match (arg, &mut op) {
            ("--addr", _) => addr = Some(c.next_str("--addr requires a value")?),
            ("--token", _) => token = Some(c.next_str("--token requires a value")?),
            ("--engine", Op::Create(_, e, _, _)) => {
                *e = Some(c.next_str("--engine requires a value")?);
            }
            ("--tls", Op::Create(_, _, t, _)) => {
                *t = Some(match c.next_str("--tls requires a value")? {
                    "true" | "1" => true,
                    "false" | "0" => false,
                    _ => return Err(invalid("--tls must be 'true' or 'false'")),
                });
            }
            ("--tag", Op::Create(_, _, _, tags)) => {
                let raw = c.next_str("--tag requires a value")?;
                let (k, v) = raw
                    .split_once('=')
                    .ok_or_else(|| invalid("--tag must be formatted as k=v"))?;
                tags.insert(k, v);
            }
            ("--limit", Op::List(l, _)) if l.is_none() => {
                *l = Some(
                    c.next_str("--limit requires a value")?
                        .parse()
                        .map_err(|_| invalid("invalid --limit"))?,
                );
            }
            ("--next-token", Op::List(_, t)) if t.is_none() => {
                *t = Some(c.next_str("--next-token requires a value")?);
            }
            (s, Op::Create(id, ..) | Op::Id(_, id)) if !s.starts_with('-') && id.is_none() => {
                *id = Some(s);
            }
            (other, _) => return Err(invalid(format!("unexpected argument `{other}`"))),
        }
    }
    match &op {
        Op::Create(None, ..) | Op::Id(_, None) => {
            return Err(invalid(format!("kvstore {sub} requires <cluster-id>")));
        }
        Op::Id(_, Some(id)) if id.contains('/') || id.contains("..") => {
            return Err(invalid("invalid cluster-id"));
        }
        _ => {}
    }
    Ok(Some((addr, token, op)))
}

fn dispatch((addr, token, op): Parsed<'_>, format: OutputFormat) -> Result<()> {
    let base = addr
        .map(str::to_owned)
        .or_else(|| env::var("GAMJA_KVSTORE_API_URL").ok())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_ADDR.to_owned());
    let auth = token
        .map(str::to_owned)
        .or_else(|| env::var("GAMJA_KVSTORE_TOKEN").ok())
        .or_else(|| env::var("GAMJA_TOKEN").ok())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .map(|tok| {
            if tok.starts_with("Bearer ") || tok.starts_with("bearer ") {
                tok
            } else {
                format!("Bearer {tok}")
            }
        });
    let auth_hdr = auth.as_deref().map(|v| [("Authorization", v)]);
    let headers = auth_hdr.as_ref().map_or(&[][..], |h| &h[..]);
    let mut url = format!("{}{BASE_PATH}", base.trim_end_matches('/'));
    let resp = match op {
        Op::Create(Some(id), engine, tls, tags) => {
            let mut payload = Map::from_iter([("cluster_id".into(), json!(id))]);
            if let Some(v) = engine {
                payload.insert("engine".into(), json!(v));
            }
            if let Some(v) = tls {
                payload.insert("tls_enabled".into(), json!(v));
            }
            if !tags.is_empty() {
                payload.insert("tags".into(), json!(tags));
            }
            http_post_json(&url, headers, &Value::Object(payload), HTTP_TIMEOUT)?
        }
        Op::List(limit, next_token) => {
            let mut sep = '?';
            if let Some(n) = limit {
                let _ = write!(url, "{sep}limit={n}");
                sep = '&';
            }
            if let Some(t) = next_token {
                let _ = write!(url, "{sep}next_token={}", uri_encode(t.as_bytes()));
            }
            http_request("GET", &url, headers, &[], HTTP_TIMEOUT)?
        }
        Op::Id(method, Some(id)) => {
            let _ = write!(url, "/{id}");
            http_request(method, &url, headers, &[], HTTP_TIMEOUT)?
        }
        _ => return Err(invalid("kvstore requires <cluster-id>")),
    };
    render_api_response(resp, format)
}

fn render_api_response(resp: HttpResponse, format: OutputFormat) -> Result<()> {
    let parsed: Value = serde_json::from_slice(&resp.body).unwrap_or_else(
        |_| json!({ "status": resp.status, "body": String::from_utf8_lossy(&resp.body) }),
    );
    if resp.status >= 400 {
        let msg = parsed["error"]["message"]
            .as_str()
            .unwrap_or("kvstore API request failed")
            .to_owned();
        return match resp.status {
            401 | 403 => Err(Error::Unauthorized),
            404 => Err(Error::NotFound),
            409 => Err(Error::Conflict(msg.into())),
            400 => Err(invalid(msg)),
            _ => Err(Error::backend_message(format!(
                "kvstore API returned HTTP {}: {msg}",
                resp.status
            ))),
        };
    }
    print_output(format, &parsed)
}
