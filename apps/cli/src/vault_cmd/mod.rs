//! `gamja vault` CLI commands: `init`, `unseal`, `login`, `get`, `put`, and
//! zero-disk child process env injection (`run -- <cmd>`).

use crate::{
    ArgCursor,
    http_client::{http_post_json, http_request},
    invalid,
    output::{self, OutputFormat, env_non_empty},
    text,
};
use model::{
    Error, Result,
    env::{ID_VAULT_URL, VAULT_ADDR, VAULT_TOKEN},
    fs::{atomic_write, read_text},
};
use serde_json::{Map, Value, json};
use std::{
    collections::BTreeMap, env, ffi::OsString, path::PathBuf, process::Command, time::Duration,
};
use zeroize::Zeroizing;

/// `gamja-id` `:8084` serves cluster mTLS peers only (#646); operators reach it through the public
/// ingress origin (Compose default `https://localhost`).
const DEFAULT_VAULT_ADDR: &str = "https://localhost";
const HTTP_TIMEOUT: Duration = Duration::from_secs(15);
const USAGE: &str = "Usage:\n  gamja vault init [--threshold <k>] [--shares <n>] [--addr <url>] [--token <tok>]\n  gamja vault unseal <idx:b64_share> [--addr <url>] [--token <tok>]\n  gamja vault login [--role <role> --jwt <token> | --username <u> --password <p>] [--no-save] [--addr <url>]\n  gamja vault get <path> [--key <field>] [--addr <url>] [--token <tok>]\n  gamja vault put <path> <k=v>... [--json <json>] [--addr <url>] [--token <tok>]\n  gamja vault run --path <path> [--path <path>...] [--addr <url>] [--token <tok>] -- <cmd> [args...]";

pub fn run(args: &[OsString], format: OutputFormat) -> Result<()> {
    let [sub_os, rest @ ..] = args else {
        return Err(invalid(USAGE));
    };
    match text(sub_os)? {
        "init" => cmd_init(rest, format),
        "unseal" => cmd_unseal(rest, format),
        "login" => cmd_login(rest, format),
        "get" => cmd_get(rest, format),
        "put" => cmd_put(rest, format),
        "run" => cmd_run(rest),
        "-h" | "--help" | "help" => {
            println!("{USAGE}");
            Ok(())
        }
        other => Err(invalid(format!(
            "unknown vault subcommand `{other}`\n{USAGE}"
        ))),
    }
}

#[derive(Default)]
struct VaultEndpointOpts {
    addr: Option<String>,
    token: Option<Zeroizing<String>>,
}

impl VaultEndpointOpts {
    fn resolve_addr(&self) -> String {
        self.addr
            .clone()
            .or_else(|| env_non_empty(VAULT_ADDR))
            .or_else(|| env_non_empty(ID_VAULT_URL))
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_VAULT_ADDR.to_owned())
            .trim_end_matches('/')
            .to_owned()
    }

    fn resolve_token(&self) -> Result<Zeroizing<String>> {
        if let Some(tok) = &self.token {
            return Ok(tok.clone());
        }
        if let Some(tok) = env_non_empty(VAULT_TOKEN) {
            return Ok(Zeroizing::new(tok));
        }
        if let Some(path) = token_file_path()
            && path.is_file()
        {
            let raw = Zeroizing::new(read_text(&path, 16 * 1024)?);
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return Ok(Zeroizing::new(trimmed.to_owned()));
            }
        }
        Err(Error::Unauthorized)
    }

    fn send(&self, path: &str, authed: bool, body: Option<&Value>) -> Result<Value> {
        let token = authed.then(|| self.resolve_token()).transpose()?;
        let header = token.as_ref().map(|t| [("X-Vault-Token", t.as_str())]);
        let headers = header.as_ref().map_or(&[][..], |h| &h[..]);
        let url = format!("{}{path}", self.resolve_addr());
        let resp = match body {
            Some(payload) => http_post_json(&url, headers, payload, HTTP_TIMEOUT)?,
            None => http_request("GET", &url, headers, &[], HTTP_TIMEOUT)?,
        };
        let parsed: Value = serde_json::from_slice(&resp.body)
            .unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&resp.body) }));
        resp.check_status(false, true, |s| {
            Error::backend_message(format!("vault HTTP {s}: {parsed}"))
        })?;
        Ok(parsed)
    }

    fn get_secret(&self, secret_path: &str) -> Result<Value> {
        self.send(&format!("/v1/secret/data/{secret_path}"), true, None)
    }

    fn parse(
        args: &[OsString],
        mut on_arg: impl FnMut(&str, &mut ArgCursor<'_>) -> Result<()>,
    ) -> Result<Self> {
        let mut opts = Self::default();
        let mut cursor = ArgCursor::new(args);
        while let Some(s) = cursor.next_flag()? {
            match s {
                "--addr" => opts.addr = Some(cursor.next_string("--addr requires a value")?),
                "--token" => {
                    opts.token = Some(Zeroizing::new(
                        cursor.next_string("--token requires a value")?,
                    ));
                }
                other => on_arg(other, &mut cursor)?,
            }
        }
        Ok(opts)
    }
}

fn token_file_path() -> Option<PathBuf> {
    env::var_os("HOME").map(|h| PathBuf::from(h).join(".gamja").join("vault-token"))
}

fn cmd_init(args: &[OsString], format: OutputFormat) -> Result<()> {
    let (mut threshold, mut shares) = (1u8, 1u8);
    let opts = VaultEndpointOpts::parse(args, |s, cur| {
        match s {
            "--threshold" => threshold = cur.next_num("--threshold requires a value")?,
            "--shares" => shares = cur.next_num("--shares requires a value")?,
            _ => return Err(invalid(format!("unexpected argument `{s}`"))),
        }
        Ok(())
    })?;
    let val = opts.send(
        "/v1/sys/init",
        true,
        Some(&json!({ "secret_threshold": threshold, "secret_shares": shares })),
    )?;
    print_value(&val, format)
}

fn cmd_unseal(args: &[OsString], format: OutputFormat) -> Result<()> {
    let mut share_key = None;
    let opts = VaultEndpointOpts::parse(args, |s, cur| {
        if s == "--share" {
            share_key = Some(cur.next_string("--share requires a value")?);
        } else if !s.starts_with('-') && share_key.is_none() {
            share_key = Some(s.to_owned());
        } else {
            return Err(invalid(format!("unexpected argument `{s}`")));
        }
        Ok(())
    })?;
    let key = share_key.ok_or_else(|| invalid("unseal requires <idx:b64_share>"))?;
    print_value(
        &opts.send("/v1/sys/unseal", true, Some(&json!({ "key": key })))?,
        format,
    )
}

fn cmd_login(args: &[OsString], format: OutputFormat) -> Result<()> {
    let (mut role, mut jwt, mut username, mut password, mut no_save) =
        (None, None, None, None, false);
    let opts = VaultEndpointOpts::parse(args, |s, cur| {
        match s {
            "--role" => role = Some(cur.next_string("--role requires a value")?),
            "--jwt" => jwt = Some(Zeroizing::new(cur.next_string("--jwt requires a value")?)),
            "--username" => username = Some(cur.next_string("--username requires a value")?),
            "--password" => {
                password = Some(Zeroizing::new(
                    cur.next_string("--password requires a value")?,
                ));
            }
            "--no-save" => no_save = true,
            _ => return Err(invalid(format!("unexpected argument `{s}`"))),
        }
        Ok(())
    })?;

    let (path, payload, token_ptr, missing) = if let Some(jwt_tok) = jwt {
        (
            "/v1/auth/jwt/login",
            json!({ "role": role.unwrap_or_else(|| "default".into()), "jwt": jwt_tok.as_str() }),
            "/auth/client_token",
            "missing auth.client_token in login reply",
        )
    } else if let (Some(user), Some(pass)) = (username, password) {
        (
            "/v1/idp/token",
            json!({ "grant_type": "password", "username": user, "password": pass.as_str() }),
            "/access_token",
            "missing access_token in login reply",
        )
    } else {
        return Err(invalid(
            "login requires either --jwt <token> or --username <u> --password <p>",
        ));
    };

    let val = opts.send(path, false, Some(&payload))?;
    let token = val
        .pointer(token_ptr)
        .and_then(Value::as_str)
        .map(|s| Zeroizing::new(s.to_owned()))
        .ok_or_else(|| Error::backend_message(missing))?;

    if !no_save && let Some(path) = token_file_path() {
        atomic_write(&path, token.as_bytes(), Some(0o600))?;
    }
    print_value(&val, format)
}

fn cmd_get(args: &[OsString], format: OutputFormat) -> Result<()> {
    let (mut path_arg, mut field_key) = (None, None);
    let opts = VaultEndpointOpts::parse(args, |s, cur| {
        if s == "--key" {
            field_key = Some(cur.next_string("--key requires a value")?);
        } else if !s.starts_with('-') && path_arg.is_none() {
            path_arg = Some(s.trim_start_matches('/').to_owned());
        } else {
            return Err(invalid(format!("unexpected argument `{s}`")));
        }
        Ok(())
    })?;
    let secret_path = path_arg.ok_or_else(|| invalid("get requires <secret_path>"))?;
    let val = opts.get_secret(&secret_path)?;
    if let Some(k) = field_key {
        let data = val.pointer("/data/data").unwrap_or(&val);
        let field = data.get(&k).ok_or(Error::NotFound)?;
        match field.as_str() {
            Some(s) => println!("{s}"),
            None => println!("{field}"),
        }
        return Ok(());
    }
    print_value(&val, format)
}

fn cmd_put(args: &[OsString], format: OutputFormat) -> Result<()> {
    let (mut path_arg, mut raw_json, mut pairs) = (None, None, Map::new());
    let opts = VaultEndpointOpts::parse(args, |s, cur| {
        if s == "--json" {
            raw_json = Some(cur.next_string("--json requires a value")?);
        } else if !s.starts_with('-') && path_arg.is_none() {
            path_arg = Some(s.trim_start_matches('/').to_owned());
        } else if let Some((k, v)) = s.split_once('=') {
            pairs.insert(k.to_owned(), Value::String(v.to_owned()));
        } else {
            return Err(invalid(format!("unexpected argument `{s}`")));
        }
        Ok(())
    })?;
    let secret_path = path_arg.ok_or_else(|| invalid("put requires <secret_path>"))?;
    let payload_data: Value = if let Some(j) = raw_json {
        serde_json::from_str(&j).map_err(|_| invalid("invalid --json object"))?
    } else if !pairs.is_empty() {
        Value::Object(pairs)
    } else {
        return Err(invalid(
            "put requires at least one key=value pair or --json",
        ));
    };

    let val = opts.send(
        &format!("/v1/secret/data/{secret_path}"),
        true,
        Some(&json!({ "data": payload_data })),
    )?;
    print_value(&val, format)
}

fn cmd_run(args: &[OsString]) -> Result<()> {
    let split = args
        .iter()
        .position(|a| a == "--")
        .ok_or_else(|| invalid("vault run requires `-- <command> [args...]`"))?;
    let (flag_args, cmd_args) = (&args[..split], &args[split + 1..]);
    if cmd_args.is_empty() {
        return Err(invalid("missing command after `--`"));
    }

    let mut paths = Vec::new();
    let opts = VaultEndpointOpts::parse(flag_args, |s, cur| {
        if s == "--path" {
            paths.push(
                cur.next_str("--path requires a value")?
                    .trim_start_matches('/')
                    .to_owned(),
            );
        } else if !s.starts_with('-') {
            paths.push(s.trim_start_matches('/').to_owned());
        } else {
            return Err(invalid(format!("unexpected flag `{s}`")));
        }
        Ok(())
    })?;
    if paths.is_empty() {
        return Err(invalid(
            "vault run requires at least one --path <secret_path>",
        ));
    }

    // Zero-disk child process env injection: hold decrypted secret values exclusively in `Zeroizing`.
    let injected = collect_secret_env(&opts, &paths)?;
    let mut child = Command::new(&cmd_args[0]);
    child.args(&cmd_args[1..]);
    for (k, v) in &injected {
        child.env(k, v.as_str());
    }
    let status = child.status().map_err(Error::backend)?;
    drop(injected);
    if status.success() {
        Ok(())
    } else {
        Err(invalid(format!(
            "child command exited with status {}",
            status.code().unwrap_or(-1)
        )))
    }
}

fn collect_secret_env(
    opts: &VaultEndpointOpts,
    paths: &[String],
) -> Result<BTreeMap<String, Zeroizing<String>>> {
    let mut out = BTreeMap::new();
    for path in paths {
        let val = opts.get_secret(path)?;
        let Some(obj) = val.pointer("/data/data").and_then(Value::as_object) else {
            return Err(Error::backend_message(format!(
                "secret at `{path}` did not contain an object at data.data"
            )));
        };
        for (k, v) in obj {
            let s = match v {
                Value::String(s) => s.clone(),
                Value::Null => String::new(),
                other => other.to_string(),
            };
            out.insert(k.clone(), Zeroizing::new(s));
        }
    }
    Ok(out)
}

fn print_value(val: &Value, format: OutputFormat) -> Result<()> {
    if format == OutputFormat::Yaml {
        println!("{}", serde_json::to_string(val).map_err(Error::backend)?);
        return Ok(());
    }
    output::print_value(OutputFormat::Json, val)
}
