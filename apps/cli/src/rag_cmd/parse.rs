//! Single-pass argument parsing for `gamja rag ...` into typed execution decisions.

use crate::{ArgCursor, output::OutputFormat, text};
use contracts::{
    auto_rag::{
        CreateAutoRagPolicyReq, DEFAULT_CHUNK_TOKENS, DEFAULT_MAX_BYTES, DEFAULT_OVERLAP,
        PutBucketAutoIndexReq, rpc::AutoRagRpcReq, validate_policy_id,
    },
    embedding::{EmbeddingProviderSpec, ProviderRequest, validate_provider_id},
    validation::validate_bucket_name,
};
use model::{Error, Result};
use serde::Serialize;
use std::ffi::OsString;

pub const RAG_USAGE: &str = "Usage:
  gamja rag create --id <id> --bucket <bucket> --table <table> [--prefix <pfx>] [--chunk-tokens 512] [--overlap 64] [--provider-id <id>] [--no-bm25] [--max-object-bytes <n>] [--disabled] [--json]
  gamja rag provider create --spec <JSON> [--json]
  gamja rag provider get <id> [--json]
  gamja rag provider list [--json]
  gamja rag provider delete <id> [--json]
  gamja rag list [--bucket <bucket>] [--json]
  gamja rag status <id> [--json]
  gamja rag delete <id> [--json]
  gamja rag bucket enable <bucket> [--table <table>] [--provider-id <id>] [--include-prefix <pfx>]... [--include-suffix <sfx>]... [--max-object-bytes <n>] [--json]
  gamja rag bucket disable <bucket> [--json]
  gamja rag bucket status <bucket> [--json]
  gamja rag bucket reconcile <bucket> [--json]
  gamja rag bucket delete <bucket> [--json]

Provider commands and dense policy writes use GAMJA_CONSOLE_URL (HTTPS), GAMJA_CONSOLE_SESSION and GAMJA_CONSOLE_CSRF.
Target Flags (Cluster mTLS):
  --controller <https://host:7443> --pki-dir <dir>   Discover cluster agents via controller mTLS
  --agent <host:port> --tls-dir <dir>                Connect directly to an agent :7000 over mTLS";

pub(super) enum RagCommand {
    Console(&'static str, Vec<u8>),
    Rpc(AutoRagRpcReq),
    Create(CreateAutoRagPolicyReq),
    List(Option<String>),
}

const F_CREATE_ONLY: u16 = 1 << 0; // --prefix, --chunk-tokens, --overlap, --disabled
const F_POLICY: u16 = 1 << 1; // --table, --provider-id, --no-bm25, --max-object-bytes
const F_FILTERS: u16 = 1 << 2; // --include-prefix, --include-suffix
const F_ID: u16 = 1 << 3; // --id, positional id
const F_BUCKET: u16 = 1 << 4; // --bucket
const F_POS_BUCKET: u16 = 1 << 5; // positional bucket

fn usage() -> Error {
    Error::InvalidArgument(RAG_USAGE.into())
}

fn bind_once(slot: &mut Option<String>, val: String) -> Result<()> {
    if slot.is_some() {
        return Err(usage());
    }
    *slot = Some(val);
    Ok(())
}

fn json_cmd<T: Serialize>(
    fmt: OutputFormat,
    path: &'static str,
    val: &T,
) -> Result<(OutputFormat, RagCommand)> {
    Ok((
        fmt,
        RagCommand::Console(path, serde_json::to_vec(val).map_err(Error::backend)?),
    ))
}

fn take_sub(args: &[OsString], mut json: bool) -> Result<Option<(&str, &[OsString], bool)>> {
    for (i, a) in args.iter().enumerate() {
        match text(a)? {
            "--json" => json = true,
            s if !s.starts_with('-') => return Ok(Some((s, &args[i + 1..], json))),
            _ => return Err(usage()),
        }
    }
    Ok(None)
}

pub(super) fn parse_args(
    args: &[OsString],
    fmt: OutputFormat,
) -> Result<Option<(OutputFormat, RagCommand)>> {
    let mut seen = false;
    for a in args {
        let s = text(a)?;
        if matches!(s, "--help" | "-h") || (!seen && s == "help") {
            println!("{RAG_USAGE}");
            return Ok(None);
        }
        seen |= s != "--json" && !s.starts_with('-');
    }
    let Some((sub, rest, json)) = take_sub(args, false)? else {
        println!("{RAG_USAGE}");
        return Ok(None);
    };
    if sub == "provider" {
        return parse_provider(rest, fmt, json).map(Some);
    }
    let (sub, bsub, rest, mut json) = match sub {
        "bucket" => {
            let Some((b, brest, bjson)) = take_sub(rest, json)? else {
                return Err(usage());
            };
            (sub, b, brest, bjson)
        }
        _ => (sub, "", rest, json),
    };
    let allow = match (sub, bsub) {
        ("create", "") => F_ID | F_BUCKET | F_POLICY | F_CREATE_ONLY,
        ("list", "") => F_BUCKET,
        ("status" | "delete", "") => F_ID,
        ("bucket", "enable") => F_BUCKET | F_POS_BUCKET | F_POLICY | F_FILTERS,
        ("bucket", "disable" | "status" | "reconcile" | "delete") => F_BUCKET | F_POS_BUCKET,
        _ => return Err(usage()),
    };
    let (mut pfx_cap, mut sfx_cap) = (0usize, 0usize);
    if allow & F_FILTERS != 0 {
        for a in rest {
            pfx_cap += usize::from(a == "--include-prefix");
            sfx_cap += usize::from(a == "--include-suffix");
        }
    }
    let (mut id, mut bucket, mut table, mut provider_id) = (None, None, None, None);
    let (mut prefix_filter, mut chunk_tokens, mut chunk_overlap) =
        (String::new(), DEFAULT_CHUNK_TOKENS, DEFAULT_OVERLAP);
    let (mut sparse_bm25, mut max_object_bytes, mut enabled) = (None, None, true);
    let (mut pfxs, mut sfxs) = (Vec::with_capacity(pfx_cap), Vec::with_capacity(sfx_cap));
    let mut c = ArgCursor::new(rest);
    while let Some(f) = c.next_flag()? {
        let has = |bit: u16| allow & bit != 0;
        match f {
            "--json" => json = true,
            "--id" if has(F_ID) => bind_once(&mut id, c.next_string("--id requires a policy id")?)?,
            "--bucket" if has(F_BUCKET) => bind_once(
                &mut bucket,
                c.next_string("--bucket requires a bucket name")?,
            )?,
            "--table" if has(F_POLICY) => {
                table = Some(c.next_string("--table requires a table name")?)
            }
            "--prefix" if has(F_CREATE_ONLY) => {
                prefix_filter = c.next_string("--prefix requires an object prefix")?
            }
            "--chunk-tokens" if has(F_CREATE_ONLY) => {
                chunk_tokens = c.next_num("--chunk-tokens requires a token count")?
            }
            "--overlap" if has(F_CREATE_ONLY) => {
                chunk_overlap = c.next_num("--overlap requires a token overlap count")?
            }
            "--provider-id" if has(F_POLICY) => {
                provider_id = Some(c.next_string("--provider-id requires an ID")?)
            }
            "--no-bm25" if has(F_POLICY) => sparse_bm25 = Some(false),
            "--max-object-bytes" if has(F_POLICY) => {
                max_object_bytes = Some(c.next_num("--max-object-bytes requires a byte size")?)
            }
            "--disabled" if has(F_CREATE_ONLY) => enabled = false,
            "--include-prefix" if has(F_FILTERS) => {
                pfxs.push(c.next_string("--include-prefix requires a prefix")?)
            }
            "--include-suffix" if has(F_FILTERS) => {
                sfxs.push(c.next_string("--include-suffix requires a suffix")?)
            }
            s if !s.starts_with('-') && has(F_ID) => bind_once(&mut id, s.to_owned())?,
            s if !s.starts_with('-') && has(F_POS_BUCKET) => bind_once(&mut bucket, s.to_owned())?,
            _ => return Err(usage()),
        }
    }
    let fmt = if json { OutputFormat::Json } else { fmt };
    let req_arg =
        |v: Option<String>, msg: &'static str| v.ok_or(Error::InvalidArgument(msg.into()));
    let cmd = match (sub, bsub) {
        ("list", "") => RagCommand::List(bucket),
        ("status" | "delete", "") => {
            let req = if sub == "status" {
                let p = req_arg(id, "rag status requires <id>")?;
                validate_policy_id(&p)?;
                AutoRagRpcReq::GetStatus { policy_id: p }
            } else {
                let p = req_arg(id, "rag delete requires <id>")?;
                validate_policy_id(&p)?;
                AutoRagRpcReq::DeletePolicy { policy_id: p }
            };
            RagCommand::Rpc(req)
        }
        ("create", "") => {
            let req = CreateAutoRagPolicyReq {
                policy_id: req_arg(id, "rag create requires --id <id>")?,
                source_bucket: req_arg(bucket, "rag create requires --bucket <bucket>")?,
                prefix_filter,
                target_table: req_arg(table, "rag create requires --table <table>")?,
                vector_index_name: None,
                sparse_index_name: None,
                chunk_tokens,
                chunk_overlap,
                sparse_bm25: sparse_bm25.unwrap_or(true),
                provider_id,
                max_object_bytes: max_object_bytes.unwrap_or(DEFAULT_MAX_BYTES),
                enabled,
            };
            req.validate()?;
            if req.provider_id.is_some() {
                return json_cmd(fmt, "upsert", &req).map(Some);
            }
            RagCommand::Create(req)
        }
        ("bucket", "enable" | "disable") => {
            let enable = bsub == "enable";
            let bucket = req_arg(
                bucket,
                if enable {
                    "rag bucket enable requires <bucket>"
                } else {
                    "rag bucket subcommand requires <bucket>"
                },
            )?;
            let put = PutBucketAutoIndexReq {
                bucket,
                enabled: enable,
                target_table: table,
                provider_id,
                sparse_bm25,
                include_prefixes: (!pfxs.is_empty()).then_some(pfxs),
                include_suffixes: (!sfxs.is_empty()).then_some(sfxs),
                max_object_bytes,
            };
            if enable {
                put.validate()?;
            } else {
                validate_bucket_name(&put.bucket)?;
            }
            RagCommand::Rpc(AutoRagRpcReq::PutBucketAutoIndex(put))
        }
        ("bucket", op) => {
            let bucket = req_arg(bucket, "rag bucket subcommand requires <bucket>")?;
            validate_bucket_name(&bucket)?;
            RagCommand::Rpc(match op {
                "status" => AutoRagRpcReq::GetBucketAutoIndex { bucket },
                "reconcile" => AutoRagRpcReq::ReconcileBucketAutoIndex { bucket },
                _ => AutoRagRpcReq::DeleteBucketAutoIndex { bucket },
            })
        }
        _ => unreachable!(),
    };
    Ok(Some((fmt, cmd)))
}

fn parse_provider(
    args: &[OsString],
    fmt: OutputFormat,
    mut json: bool,
) -> Result<(OutputFormat, RagCommand)> {
    use ProviderRequest::*;
    let (mut t, mut n) = ([""; 3], 0);
    for a in args {
        match text(a)? {
            "--json" => json = true,
            s if n < 3 => {
                t[n] = s;
                n += 1;
            }
            _ => return Err(usage()),
        }
    }
    let fmt = if json { OutputFormat::Json } else { fmt };
    let (path, req) = match &t[..n] {
        ["list"] => ("provider/list", ListEmbeddingProviders),
        ["get", id] | ["delete", id] => {
            validate_provider_id(id)?;
            let provider_id = (*id).to_owned();
            if t[0] == "get" {
                ("provider/get", GetEmbeddingProvider { provider_id })
            } else {
                ("provider/delete", DeleteEmbeddingProvider { provider_id })
            }
        }
        ["create", "--spec", raw] => {
            let spec: EmbeddingProviderSpec = serde_json::from_str(raw)
                .map_err(|_| Error::InvalidArgument("invalid embedding provider spec".into()))?;
            let ns = spec.credentials().map(|c| c.namespace()).transpose()?;
            spec.validate(ns.as_deref().unwrap_or("local"))?;
            ("provider/create", CreateEmbeddingProvider(spec))
        }
        _ => return Err(usage()),
    };
    json_cmd(fmt, path, &req)
}
