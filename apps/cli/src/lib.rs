#![forbid(unsafe_code)]
//! Slim Gamja Operator CLI (`gamja`).
//!
//! Monolithic all-in-one server mode (`gamja native serve` / `gamja native block serve` /
//! `gamja native check-config`) has been hard-cut removed in Gamja MSA. Run standalone
//! `gamja-controller`, `gamja-agent`, `gamja-gw-{s3,nfs,registry,webdav,table}`,
//! `gamja-console-user`, `gamja-console-admin`, `gamja-autopilot`, and `gamja-csi` binaries instead.
//!
//! This binary provides:
//! - Remote cluster & agent administration (`status`, `nodes`, `join-token`, `audit`, `node`,
//!   `repl`, `gc`, `topology`, `placement`, `table`, `probe`) over `ControllerClient` (`:7443`)
//!   and `AgentClient` (`:7000`).
//! - Day-2 operability, DX & lifecycle (`context`, `completions`, `preflight`, `doctor`, `diag`,
//!   `top`, `events`, `hook`, `backup`, `quota`, `ilm`, `upgrade`, `ask`).
//! - Offline local storage maintenance (`storage ...`) over `pool` & `volume`.

mod authz;
mod branch;
mod command_spec;
mod completions;
mod context;
mod diag;
mod function_schedule;
mod http_client;
mod iam;
mod kvstore;
mod lifecycle_cmd;
mod mount_cmd;
mod ops_cmd;
mod output;
mod probe;
mod rag_cmd;
mod remote;
mod shield_cmd;
mod stack_cmd;
mod storage;
mod table_cmd;
mod up;
mod vault_cmd;

use command_spec::CliCall;
use model::{Error, Result};
use output::{OutputFormat, extract_global_flags};
use std::{
    env,
    ffi::OsString,
    path::{Path, PathBuf},
    process::ExitCode,
    str::FromStr,
};

pub(crate) const HARD_CUT_SERVE_ERROR: &str = "monolithic embedded server (`gamja native serve` / `gamja native check-config`) has been hard-cut removed in Gamja MSA; run standalone `gamja-controller`, `gamja-agent`, `gamja-gw-{s3,nfs,registry,webdav,table}`, `gamja-console-user`, `gamja-console-admin`, `gamja-autopilot`, and `gamja-csi` binaries instead";

pub fn cli_main() -> ExitCode {
    match run_args(&env::args_os().skip(1).collect::<Vec<_>>()) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("gamja: {error}");
            ExitCode::FAILURE
        }
    }
}

pub(crate) fn text(value: &OsString) -> Result<&str> {
    value
        .to_str()
        .ok_or(Error::InvalidArgument("argument must be UTF-8".into()))
}

pub(crate) fn number<T: FromStr>(value: &OsString) -> Result<T>
where
    T::Err: std::fmt::Display,
{
    text(value)?
        .parse()
        .map_err(|e| Error::invalid_input("invalid numeric argument", e))
}

/// Sequential CLI flag and option-value reader.
pub(crate) struct ArgCursor<'a> {
    args: &'a [OsString],
    pos: usize,
}

impl<'a> ArgCursor<'a> {
    pub(crate) fn new(args: &'a [OsString]) -> Self {
        Self { args, pos: 0 }
    }

    pub(crate) fn next_flag(&mut self) -> Result<Option<&'a str>> {
        let Some(raw) = self.args.get(self.pos) else {
            return Ok(None);
        };
        self.pos += 1;
        Ok(Some(text(raw)?))
    }

    pub(crate) fn next_os(&mut self, err: &'static str) -> Result<&'a OsString> {
        let val = self
            .args
            .get(self.pos)
            .ok_or(Error::InvalidArgument(err.into()))?;
        self.pos += 1;
        Ok(val)
    }

    pub(crate) fn next_str(&mut self, err: &'static str) -> Result<&'a str> {
        text(self.next_os(err)?)
    }

    pub(crate) fn next_string(&mut self, err: &'static str) -> Result<String> {
        Ok(self.next_str(err)?.to_owned())
    }

    pub(crate) fn next_path(&mut self, err: &'static str) -> Result<PathBuf> {
        Ok(PathBuf::from(self.next_os(err)?))
    }

    pub(crate) fn next_num<T: FromStr>(&mut self, err: &'static str) -> Result<T>
    where
        T::Err: std::fmt::Display,
    {
        number(self.next_os(err)?)
    }

    pub(crate) fn next_parsed<T>(
        &mut self,
        err: &'static str,
        parse: impl FnOnce(&str) -> Result<T>,
    ) -> Result<T> {
        parse(self.next_str(err)?)
    }
}

pub(crate) fn read_tls_dir(dir: &Path) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    use contracts::validation::MAX_PEM_BYTES;
    Ok((
        model::fs::read_bounded(&dir.join("ca.crt"), MAX_PEM_BYTES)?,
        model::fs::read_bounded(&dir.join("tls.crt"), MAX_PEM_BYTES)?,
        model::fs::read_bounded(&dir.join("tls.key"), MAX_PEM_BYTES)?,
    ))
}

pub(crate) use model::hex::{decode_array as decode_hex, encode as encode_hex};

pub(crate) use model::text::split_csv;

pub(crate) fn block_on<T>(future: impl std::future::Future<Output = Result<T>>) -> Result<T> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(future)
}

fn edge_client(
    endpoint: &str,
    ca_file: Option<&Path>,
) -> Result<transport::public_client::PublicClient> {
    edge_client_for(endpoint, None, ca_file)
}

fn edge_client_for(
    endpoint: &str,
    context: Option<&str>,
    ca_file: Option<&Path>,
) -> Result<transport::public_client::PublicClient> {
    use auth::sigv4::SigV4Signer;
    use std::{env, sync::Arc};
    use transport::public_client::{
        PublicClient,
        credentials::{ProfileProvider, default_provider},
        public_http_client,
    };
    let region = env::var("AWS_REGION")
        .or_else(|_| env::var("AWS_DEFAULT_REGION"))
        .unwrap_or_else(|_| "us-east-1".into());
    let client = public_http_client(endpoint, ca_file)?;
    let credentials = default_provider(
        client.clone(),
        endpoint,
        ProfileProvider::default_context(context.map(str::to_owned)),
    )
    .map_err(Error::backend)?;
    PublicClient::new(
        endpoint,
        region,
        Arc::new(credentials),
        Arc::new(SigV4Signer),
        client,
    )
    .map_err(Error::backend)
}

/// Extract the first subcommand while honoring `--help`/`-h`/`help` and top-level `--json`.
/// Returns `Ok(None)` after printing `usage` when help is requested or no subcommand is given.
pub(crate) fn extract_subcommand(
    args: &[OsString],
    usage: &str,
    format: OutputFormat,
) -> Result<Option<(String, Vec<OsString>, OutputFormat)>> {
    let mut sub_os: Option<&OsString> = None;
    let mut rest: Vec<OsString> = Vec::with_capacity(args.len());
    let mut top_json = false;
    for arg in args {
        let s = text(arg)?;
        if sub_os.is_none() && (s == "--help" || s == "-h" || s == "help") {
            println!("{usage}");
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
        println!("{usage}");
        return Ok(None);
    };
    let sub_str = text(sub)?.to_owned();
    if rest.iter().any(|a| a == "--help" || a == "-h") {
        println!("{usage}");
        return Ok(None);
    }
    let effective_fmt = if top_json { OutputFormat::Json } else { format };
    Ok(Some((sub_str, rest, effective_fmt)))
}

pub fn run_args(args: &[OsString]) -> Result<ExitCode> {
    let (global, positional) = extract_global_flags(args)?;
    let ctx_output = resolve_context_output(global.context.as_deref())?;

    let [cmd_os, rest @ ..] = positional.as_slice() else {
        println!("{}", command_spec::usage_text());
        return Ok(ExitCode::SUCCESS);
    };
    let cmd = text(cmd_os)?;
    if matches!(cmd, "--help" | "-h" | "help") && rest.is_empty() {
        println!("{}", command_spec::usage_text());
        return Ok(ExitCode::SUCCESS);
    }

    let Some(spec) = command_spec::find_command(cmd) else {
        return Err(Error::InvalidArgument(command_spec::usage_text().into()));
    };
    let format = global.output.or(ctx_output).unwrap_or(spec.default_output);
    spec.invoke(&CliCall {
        args: rest,
        global: &global,
        format,
    })
}

fn resolve_context_output(ctx_name: Option<&str>) -> Result<Option<OutputFormat>> {
    let file = context::ContextsFile::load_default()?;
    let Some((_, profile)) = file.resolve(ctx_name)? else {
        return Ok(None);
    };
    profile
        .output
        .as_deref()
        .map(OutputFormat::parse)
        .transpose()
}
