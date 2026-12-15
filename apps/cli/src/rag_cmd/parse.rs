//! Argument parsing and policy ID validation for `gamja rag ...`.

use crate::{ArgCursor, output::OutputFormat, text};
use contracts::{
    auto_rag::{
        CreateAutoRagPolicyReq, DEFAULT_CHUNK_TOKENS, DEFAULT_MAX_BYTES, DEFAULT_OVERLAP,
        PutBucketAutoIndexReq, validate_policy_id,
    },
    validation::validate_bucket_name,
};
use model::{Error, Result};
use std::ffi::OsString;

use contracts::embedding::{ProviderRequest, validate_provider_id};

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

pub(super) enum RagAction {
    Provider(Box<ProviderRequest>),
    Create(Box<CreateAutoRagPolicyReq>),
    List { bucket: Option<String> },
    Status { policy_id: String },
    Delete { policy_id: String },
    BucketPut(Box<PutBucketAutoIndexReq>),
    BucketStatus { bucket: String },
    BucketReconcile { bucket: String },
    BucketDelete { bucket: String },
}

pub(super) struct ParsedRagCommand {
    pub(super) format: OutputFormat,
    pub(super) action: RagAction,
}

pub(super) fn parse_args(
    args: &[OsString],
    format: OutputFormat,
) -> Result<Option<ParsedRagCommand>> {
    let mut sub_os: Option<&OsString> = None;
    let mut rest: Vec<OsString> = Vec::with_capacity(args.len());
    let mut top_json = false;
    for arg in args {
        let s = text(arg)?;
        if sub_os.is_none() && (s == "--help" || s == "-h" || s == "help") {
            println!("{RAG_USAGE}");
            return Ok(None);
        }
        if sub_os.is_none() && s == "--json" {
            top_json = true;
            continue;
        }
        if sub_os.is_none() && !s.starts_with('-') {
            sub_os = Some(arg);
        } else {
            rest.push(arg.clone());
        }
    }
    let Some(sub) = sub_os else {
        println!("{RAG_USAGE}");
        return Ok(None);
    };
    let sub_str = text(sub)?;
    if rest.iter().any(|a| a == "--help" || a == "-h") {
        println!("{RAG_USAGE}");
        return Ok(None);
    }
    let effective_fmt = if top_json { OutputFormat::Json } else { format };
    let cmd = match sub_str {
        "provider" => parse_provider(&rest, effective_fmt)?,
        "create" => parse_create(&rest, effective_fmt)?,
        "list" => parse_list(&rest, effective_fmt)?,
        "status" => parse_id_command(&rest, effective_fmt, true)?,
        "delete" => parse_id_command(&rest, effective_fmt, false)?,
        "bucket" => parse_bucket_command(&rest, effective_fmt)?,
        _ => return Err(Error::InvalidArgument(RAG_USAGE.into())),
    };
    Ok(Some(cmd))
}

fn effective_format(json_flag: bool, default_fmt: OutputFormat) -> OutputFormat {
    if json_flag {
        OutputFormat::Json
    } else {
        default_fmt
    }
}

fn parse_provider(args: &[OsString], format: OutputFormat) -> Result<ParsedRagCommand> {
    use ProviderRequest::*;
    let mut args = args.iter().map(text).collect::<Result<Vec<_>>>()?;
    let format = effective_format(args.contains(&"--json"), format);
    args.retain(|a| *a != "--json");
    let request = match args.as_slice() {
        ["list"] => ListEmbeddingProviders,
        ["get", id] | ["delete", id] => {
            validate_provider_id(id)?;
            let provider_id = id.to_string();
            if args[0] == "get" {
                GetEmbeddingProvider { provider_id }
            } else {
                DeleteEmbeddingProvider { provider_id }
            }
        }
        ["create", "--spec", raw] => {
            let spec: contracts::embedding::EmbeddingProviderSpec = serde_json::from_str(raw)
                .map_err(|_| Error::InvalidArgument("invalid embedding provider spec".into()))?;
            let account = spec.credentials().map(|c| c.namespace()).transpose()?;
            spec.validate(account.as_deref().unwrap_or("local"))?;
            CreateEmbeddingProvider(spec)
        }
        _ => return Err(Error::InvalidArgument(RAG_USAGE.into())),
    };
    Ok(ParsedRagCommand {
        format,
        action: RagAction::Provider(Box::new(request)),
    })
}

fn parse_create(args: &[OsString], format: OutputFormat) -> Result<ParsedRagCommand> {
    let mut json_flag = false;
    let mut id_raw: Option<String> = None;
    let mut bucket_raw: Option<String> = None;
    let mut table_raw: Option<String> = None;
    let mut prefix_filter = String::new();
    let mut chunk_tokens = DEFAULT_CHUNK_TOKENS;
    let mut chunk_overlap = DEFAULT_OVERLAP;
    let mut provider_id = None;
    let mut sparse_bm25 = true;
    let mut max_object_bytes = DEFAULT_MAX_BYTES;
    let mut enabled = true;

    let mut cursor = ArgCursor::new(args);
    while let Some(flag) = cursor.next_flag()? {
        match flag {
            "--json" => json_flag = true,
            "--id" => id_raw = Some(cursor.next_string("--id requires a policy id")?),
            "--bucket" => bucket_raw = Some(cursor.next_string("--bucket requires a bucket name")?),
            "--table" => table_raw = Some(cursor.next_string("--table requires a table name")?),
            "--prefix" => {
                prefix_filter = cursor.next_string("--prefix requires an object prefix")?;
            }
            "--chunk-tokens" => {
                chunk_tokens = cursor.next_num("--chunk-tokens requires a token count")?;
            }
            "--overlap" => {
                chunk_overlap = cursor.next_num("--overlap requires a token overlap count")?;
            }
            "--provider-id" => {
                provider_id = Some(cursor.next_string("--provider-id requires an ID")?)
            }
            "--no-bm25" => sparse_bm25 = false,
            "--max-object-bytes" => {
                max_object_bytes = cursor.next_num("--max-object-bytes requires a byte size")?;
            }
            "--disabled" => enabled = false,
            other if !other.starts_with('-') && id_raw.is_none() => {
                id_raw = Some(other.to_owned());
            }
            _ => return Err(Error::InvalidArgument(RAG_USAGE.into())),
        }
    }

    let policy_id = id_raw.ok_or(Error::InvalidArgument(
        "rag create requires --id <id>".into(),
    ))?;
    let source_bucket = bucket_raw.ok_or(Error::InvalidArgument(
        "rag create requires --bucket <bucket>".into(),
    ))?;
    let target_table = table_raw.ok_or(Error::InvalidArgument(
        "rag create requires --table <table>".into(),
    ))?;

    let req = CreateAutoRagPolicyReq {
        policy_id,
        source_bucket,
        prefix_filter,
        target_table,
        vector_index_name: None,
        sparse_index_name: None,
        chunk_tokens,
        chunk_overlap,
        sparse_bm25,
        provider_id,
        max_object_bytes,
        enabled,
    };
    req.validate()?;

    Ok(ParsedRagCommand {
        format: effective_format(json_flag, format),
        action: RagAction::Create(Box::new(req)),
    })
}

fn parse_list(args: &[OsString], format: OutputFormat) -> Result<ParsedRagCommand> {
    let mut json_flag = false;
    let mut bucket: Option<String> = None;

    let mut cursor = ArgCursor::new(args);
    while let Some(flag) = cursor.next_flag()? {
        match flag {
            "--json" => json_flag = true,
            "--bucket" => bucket = Some(cursor.next_string("--bucket requires a bucket name")?),
            _ => return Err(Error::InvalidArgument(RAG_USAGE.into())),
        }
    }

    Ok(ParsedRagCommand {
        format: effective_format(json_flag, format),
        action: RagAction::List { bucket },
    })
}

fn parse_id_command(
    args: &[OsString],
    format: OutputFormat,
    is_status: bool,
) -> Result<ParsedRagCommand> {
    let mut json_flag = false;
    let mut id_raw: Option<String> = None;

    let mut cursor = ArgCursor::new(args);
    while let Some(flag) = cursor.next_flag()? {
        match flag {
            "--json" => json_flag = true,
            "--id" => id_raw = Some(cursor.next_string("--id requires a policy id")?),
            other if !other.starts_with('-') && id_raw.is_none() => {
                id_raw = Some(other.to_owned());
            }
            _ => return Err(Error::InvalidArgument(RAG_USAGE.into())),
        }
    }

    let missing_err = if is_status {
        "rag status requires <id>"
    } else {
        "rag delete requires <id>"
    };
    let policy_id = id_raw.ok_or(Error::InvalidArgument(missing_err.into()))?;
    validate_policy_id(&policy_id)?;

    let action = if is_status {
        RagAction::Status { policy_id }
    } else {
        RagAction::Delete { policy_id }
    };
    Ok(ParsedRagCommand {
        format: effective_format(json_flag, format),
        action,
    })
}

fn parse_bucket_command(args: &[OsString], format: OutputFormat) -> Result<ParsedRagCommand> {
    let mut sub_os: Option<&OsString> = None;
    let mut rest: Vec<OsString> = Vec::with_capacity(args.len());
    let mut json_flag = false;
    for arg in args {
        let s = text(arg)?;
        if sub_os.is_none() && s == "--json" {
            json_flag = true;
            continue;
        }
        if sub_os.is_none() && !s.starts_with('-') {
            sub_os = Some(arg);
        } else {
            rest.push(arg.clone());
        }
    }
    let Some(sub) = sub_os else {
        return Err(Error::InvalidArgument(RAG_USAGE.into()));
    };
    let effective = effective_format(json_flag, format);
    match text(sub)? {
        "enable" => parse_bucket_enable(&rest, effective),
        "disable" => parse_bucket_simple(&rest, effective, BucketSimpleOp::Disable),
        "status" => parse_bucket_simple(&rest, effective, BucketSimpleOp::Status),
        "reconcile" => parse_bucket_simple(&rest, effective, BucketSimpleOp::Reconcile),
        "delete" => parse_bucket_simple(&rest, effective, BucketSimpleOp::Delete),
        _ => Err(Error::InvalidArgument(RAG_USAGE.into())),
    }
}

enum BucketSimpleOp {
    Disable,
    Status,
    Reconcile,
    Delete,
}

fn parse_bucket_simple(
    args: &[OsString],
    format: OutputFormat,
    op: BucketSimpleOp,
) -> Result<ParsedRagCommand> {
    let mut json_flag = false;
    let mut bucket_raw: Option<String> = None;
    let mut cursor = ArgCursor::new(args);
    while let Some(flag) = cursor.next_flag()? {
        match flag {
            "--json" => json_flag = true,
            "--bucket" => bucket_raw = Some(cursor.next_string("--bucket requires a bucket name")?),
            other if !other.starts_with('-') && bucket_raw.is_none() => {
                bucket_raw = Some(other.to_owned());
            }
            _ => return Err(Error::InvalidArgument(RAG_USAGE.into())),
        }
    }
    let bucket = bucket_raw.ok_or(Error::InvalidArgument(
        "rag bucket subcommand requires <bucket>".into(),
    ))?;
    validate_bucket_name(&bucket)?;
    let action = match op {
        BucketSimpleOp::Disable => RagAction::BucketPut(Box::new(PutBucketAutoIndexReq {
            bucket,
            enabled: false,
            target_table: None,
            provider_id: None,
            sparse_bm25: None,
            include_prefixes: None,
            include_suffixes: None,
            max_object_bytes: None,
        })),
        BucketSimpleOp::Status => RagAction::BucketStatus { bucket },
        BucketSimpleOp::Reconcile => RagAction::BucketReconcile { bucket },
        BucketSimpleOp::Delete => RagAction::BucketDelete { bucket },
    };
    Ok(ParsedRagCommand {
        format: effective_format(json_flag, format),
        action,
    })
}

fn parse_bucket_enable(args: &[OsString], format: OutputFormat) -> Result<ParsedRagCommand> {
    let mut json_flag = false;
    let mut bucket_raw: Option<String> = None;
    let mut target_table: Option<String> = None;
    let mut provider_id: Option<String> = None;
    let mut include_prefixes: Vec<String> = Vec::new();
    let mut include_suffixes: Vec<String> = Vec::new();
    let mut max_object_bytes: Option<u64> = None;
    let mut sparse_bm25: Option<bool> = None;
    let mut cursor = ArgCursor::new(args);
    while let Some(flag) = cursor.next_flag()? {
        match flag {
            "--json" => json_flag = true,
            "--bucket" => bucket_raw = Some(cursor.next_string("--bucket requires a bucket name")?),
            "--table" => target_table = Some(cursor.next_string("--table requires a table name")?),
            "--provider-id" => {
                provider_id = Some(cursor.next_string("--provider-id requires a provider id")?);
            }
            "--include-prefix" => {
                include_prefixes.push(cursor.next_string("--include-prefix requires a prefix")?);
            }
            "--include-suffix" => {
                include_suffixes.push(cursor.next_string("--include-suffix requires a suffix")?);
            }
            "--max-object-bytes" => {
                max_object_bytes =
                    Some(cursor.next_num("--max-object-bytes requires a byte size")?);
            }
            "--no-bm25" => sparse_bm25 = Some(false),
            other if !other.starts_with('-') && bucket_raw.is_none() => {
                bucket_raw = Some(other.to_owned());
            }
            _ => return Err(Error::InvalidArgument(RAG_USAGE.into())),
        }
    }

    let bucket = bucket_raw.ok_or(Error::InvalidArgument(
        "rag bucket enable requires <bucket>".into(),
    ))?;
    let req = PutBucketAutoIndexReq {
        bucket,
        enabled: true,
        target_table,
        provider_id,
        sparse_bm25,
        include_prefixes: (!include_prefixes.is_empty()).then_some(include_prefixes),
        include_suffixes: (!include_suffixes.is_empty()).then_some(include_suffixes),
        max_object_bytes,
    };
    req.validate()?;
    Ok(ParsedRagCommand {
        format: effective_format(json_flag, format),
        action: RagAction::BucketPut(Box::new(req)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn provider_commands_and_policy_hard_cut() -> Result<()> {
        let spec = r#"{"provider_id":"offline","kind":{"Deterministic":{"version":"V1","seed":7}},"dims":384,"max_input_tokens":4096}"#;
        for args in [
            os(&["provider", "create", "--spec", spec]),
            os(&["provider", "get", "offline"]),
            os(&["provider", "list"]),
            os(&["provider", "delete", "offline"]),
        ] {
            assert!(matches!(
                parse_args(&args, OutputFormat::Table)?.unwrap().action,
                RagAction::Provider(_)
            ));
        }
        assert!(
            parse_args(
                &os(&[
                    "create",
                    "--id",
                    "test",
                    "--bucket",
                    "docs",
                    "--table",
                    "chunks",
                    "--embed-url",
                    "https://example.com"
                ]),
                OutputFormat::Table
            )
            .is_err()
        );
        Ok(())
    }

    // Keep the engine fixture identical to the requests emitted by both published commands.
    #[test]
    fn website_rag_create_requests() -> Result<()> {
        let guide = include_str!("../../../website/content/docs/tables-vector-rag.mdx")
            .replace("\\\n", " ");
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../../../website/tests/rag-guide.json")).unwrap();
        let expected: [CreateAutoRagPolicyReq; 2] =
            serde_json::from_value(fixture["policies"].clone()).unwrap();
        let mut commands = guide
            .lines()
            .filter_map(|line| line.strip_prefix("gamja rag "));
        for request in expected {
            let args: Vec<_> = commands
                .next()
                .unwrap()
                .split_whitespace()
                .map(OsString::from)
                .collect();
            let cmd = parse_args(&args, OutputFormat::Table)?.unwrap();
            let RagAction::Create(actual) = cmd.action else {
                panic!("expected a create command");
            };
            assert_eq!(*actual, request);
        }
        Ok(())
    }

    #[test]
    fn parses_rag_bucket_subcommands() -> Result<()> {
        let cmd = parse_args(
            &os(&[
                "bucket",
                "enable",
                "docs",
                "--table",
                "docs_idx",
                "--provider-id",
                "openai-v3",
                "--include-prefix",
                "kb/",
                "--include-suffix",
                ".md",
                "--json",
            ]),
            OutputFormat::Table,
        )?
        .expect("parsed");
        assert!(matches!(cmd.format, OutputFormat::Json));
        match cmd.action {
            RagAction::BucketPut(req) => {
                assert_eq!(req.bucket, "docs");
                assert!(req.enabled);
                assert_eq!(req.target_table.as_deref(), Some("docs_idx"));
                assert_eq!(req.provider_id.as_deref(), Some("openai-v3"));
                assert_eq!(
                    req.include_prefixes.as_deref(),
                    Some(&["kb/".to_owned()][..])
                );
                assert_eq!(
                    req.include_suffixes.as_deref(),
                    Some(&[".md".to_owned()][..])
                );
            }
            _ => panic!("expected BucketPut"),
        }

        let disable =
            parse_args(&os(&["bucket", "disable", "docs"]), OutputFormat::Table)?.expect("parsed");
        assert!(matches!(
            disable.action,
            RagAction::BucketPut(ref r) if r.bucket == "docs" && !r.enabled
        ));
        let status =
            parse_args(&os(&["bucket", "status", "docs"]), OutputFormat::Table)?.expect("parsed");
        assert!(
            matches!(status.action, RagAction::BucketStatus { ref bucket } if bucket == "docs")
        );
        let reconcile = parse_args(&os(&["bucket", "reconcile", "docs"]), OutputFormat::Table)?
            .expect("parsed");
        assert!(matches!(
            reconcile.action,
            RagAction::BucketReconcile { ref bucket } if bucket == "docs"
        ));
        let delete =
            parse_args(&os(&["bucket", "delete", "docs"]), OutputFormat::Table)?.expect("parsed");
        assert!(
            matches!(delete.action, RagAction::BucketDelete { ref bucket } if bucket == "docs")
        );
        Ok(())
    }
}
