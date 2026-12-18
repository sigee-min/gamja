//! `gamja vault` CLI commands: `init`, `unseal`, `login`, `get`, `put`, and
//! zero-disk child process env injection (`run -- <cmd>`).

use crate::{
    http_client::{http_post_json, http_request},
    output::OutputFormat,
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

pub fn run(args: &[OsString], format: OutputFormat) -> Result<()> {
    let [sub_os, rest @ ..] = args else {
        return Err(Error::InvalidArgument(usage().into()));
    };
    match text(sub_os)? {
        "init" => cmd_init(rest, format),
        "unseal" => cmd_unseal(rest, format),
        "login" => cmd_login(rest, format),
        "get" => cmd_get(rest, format),
        "put" => cmd_put(rest, format),
        "run" => cmd_run(rest),
        "-h" | "--help" | "help" => {
            println!("{}", usage());
            Ok(())
        }
        other => Err(Error::InvalidArgument(
            format!("unknown vault subcommand `{other}`\n{}", usage()).into(),
        )),
    }
}

fn usage() -> &'static str {
    "Usage:\n  gamja vault init [--threshold <k>] [--shares <n>] [--addr <url>] [--token <tok>]\n  gamja vault unseal <idx:b64_share> [--addr <url>] [--token <tok>]\n  gamja vault login [--role <role> --jwt <token> | --username <u> --password <p>] [--no-save] [--addr <url>]\n  gamja vault get <path> [--key <field>] [--addr <url>] [--token <tok>]\n  gamja vault put <path> <k=v>... [--json <json>] [--addr <url>] [--token <tok>]\n  gamja vault run --path <path> [--path <path>...] [--addr <url>] [--token <tok>] -- <cmd> [args...]"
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
            .or_else(|| env::var(VAULT_ADDR).ok())
            .or_else(|| env::var(ID_VAULT_URL).ok())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_VAULT_ADDR.to_owned())
            .trim_end_matches('/')
            .to_owned()
    }

    fn resolve_token(&self) -> Result<Zeroizing<String>> {
        if let Some(tok) = &self.token {
            return Ok(tok.clone());
        }
        if let Ok(tok) = env::var(VAULT_TOKEN)
            && !tok.trim().is_empty()
        {
            return Ok(Zeroizing::new(tok.trim().to_owned()));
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
}

fn token_file_path() -> Option<PathBuf> {
    env::var_os("HOME").map(|h| PathBuf::from(h).join(".gamja").join("vault-token"))
}

fn consume_common_opt(
    flag: &str,
    args: &[OsString],
    idx: &mut usize,
    opts: &mut VaultEndpointOpts,
) -> Result<bool> {
    match flag {
        "--addr" => {
            *idx += 1;
            let val = args
                .get(*idx)
                .ok_or_else(|| Error::InvalidArgument("--addr requires a value".into()))?;
            opts.addr = Some(text(val)?.to_owned());
            Ok(true)
        }
        "--token" => {
            *idx += 1;
            let val = args
                .get(*idx)
                .ok_or_else(|| Error::InvalidArgument("--token requires a value".into()))?;
            opts.token = Some(Zeroizing::new(text(val)?.to_owned()));
            Ok(true)
        }
        _ => Ok(false),
    }
}

fn cmd_init(args: &[OsString], format: OutputFormat) -> Result<()> {
    let mut opts = VaultEndpointOpts::default();
    let mut threshold: u8 = 1;
    let mut shares: u8 = 1;
    let mut i = 0;
    while i < args.len() {
        let s = text(&args[i])?;
        if consume_common_opt(s, args, &mut i, &mut opts)? {
            i += 1;
            continue;
        }
        match s {
            "--threshold" => {
                i += 1;
                threshold = parse_u8_arg(args.get(i), "--threshold")?;
            }
            "--shares" => {
                i += 1;
                shares = parse_u8_arg(args.get(i), "--shares")?;
            }
            other => {
                return Err(Error::InvalidArgument(
                    format!("unexpected argument `{other}`").into(),
                ));
            }
        }
        i += 1;
    }
    let token = opts.resolve_token()?;
    let url = format!("{}/v1/sys/init", opts.resolve_addr());
    let resp = http_post_json(
        &url,
        &[("X-Vault-Token", token.as_str())],
        &json!({ "secret_threshold": threshold, "secret_shares": shares }),
        HTTP_TIMEOUT,
    )?;
    let val = parse_vault_json_resp(&resp)?;
    print_value(&val, format)
}

fn cmd_unseal(args: &[OsString], format: OutputFormat) -> Result<()> {
    let mut opts = VaultEndpointOpts::default();
    let mut share_key: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        let s = text(&args[i])?;
        if consume_common_opt(s, args, &mut i, &mut opts)? {
            i += 1;
            continue;
        }
        if s == "--share" {
            i += 1;
            let val = args
                .get(i)
                .ok_or_else(|| Error::InvalidArgument("--share requires a value".into()))?;
            share_key = Some(text(val)?.to_owned());
        } else if !s.starts_with('-') && share_key.is_none() {
            share_key = Some(s.to_owned());
        } else {
            return Err(Error::InvalidArgument(
                format!("unexpected argument `{s}`").into(),
            ));
        }
        i += 1;
    }
    let key = share_key
        .ok_or_else(|| Error::InvalidArgument("unseal requires <idx:b64_share>".into()))?;
    let token = opts.resolve_token()?;
    let url = format!("{}/v1/sys/unseal", opts.resolve_addr());
    let resp = http_post_json(
        &url,
        &[("X-Vault-Token", token.as_str())],
        &json!({ "key": key }),
        HTTP_TIMEOUT,
    )?;
    let val = parse_vault_json_resp(&resp)?;
    print_value(&val, format)
}

fn cmd_login(args: &[OsString], format: OutputFormat) -> Result<()> {
    let mut opts = VaultEndpointOpts::default();
    let mut role: Option<String> = None;
    let mut jwt: Option<Zeroizing<String>> = None;
    let mut username: Option<String> = None;
    let mut password: Option<Zeroizing<String>> = None;
    let mut no_save = false;
    let mut i = 0;
    while i < args.len() {
        let s = text(&args[i])?;
        if consume_common_opt(s, args, &mut i, &mut opts)? {
            i += 1;
            continue;
        }
        match s {
            "--role" => {
                i += 1;
                role = Some(req_text(args.get(i), "--role")?.to_owned());
            }
            "--jwt" => {
                i += 1;
                jwt = Some(Zeroizing::new(req_text(args.get(i), "--jwt")?.to_owned()));
            }
            "--username" => {
                i += 1;
                username = Some(req_text(args.get(i), "--username")?.to_owned());
            }
            "--password" => {
                i += 1;
                password = Some(Zeroizing::new(
                    req_text(args.get(i), "--password")?.to_owned(),
                ));
            }
            "--no-save" => no_save = true,
            other => {
                return Err(Error::InvalidArgument(
                    format!("unexpected argument `{other}`").into(),
                ));
            }
        }
        i += 1;
    }

    let addr = opts.resolve_addr();
    let (val, token): (Value, Zeroizing<String>) = if let Some(jwt_tok) = jwt {
        let role = role.unwrap_or_else(|| "default".into());
        let url = format!("{addr}/v1/auth/jwt/login");
        let resp = http_post_json(
            &url,
            &[],
            &json!({ "role": role, "jwt": jwt_tok.as_str() }),
            HTTP_TIMEOUT,
        )?;
        let val = parse_vault_json_resp(&resp)?;
        let tok = val
            .get("auth")
            .and_then(|a| a.get("client_token"))
            .and_then(Value::as_str)
            .map(|s| Zeroizing::new(s.to_owned()))
            .ok_or_else(|| Error::backend_message("missing auth.client_token in login reply"))?;
        (val, tok)
    } else if let (Some(user), Some(pass)) = (username, password) {
        let url = format!("{addr}/v1/idp/token");
        let resp = http_post_json(
            &url,
            &[],
            &json!({
                "grant_type": "password",
                "username": user,
                "password": pass.as_str(),
            }),
            HTTP_TIMEOUT,
        )?;
        let val = parse_vault_json_resp(&resp)?;
        let tok = val
            .get("access_token")
            .and_then(Value::as_str)
            .map(|s| Zeroizing::new(s.to_owned()))
            .ok_or_else(|| Error::backend_message("missing access_token in login reply"))?;
        (val, tok)
    } else {
        return Err(Error::InvalidArgument(
            "login requires either --jwt <token> or --username <u> --password <p>".into(),
        ));
    };

    if !no_save && let Some(path) = token_file_path() {
        atomic_write(&path, token.as_bytes(), Some(0o600))?;
    }
    print_value(&val, format)
}

fn cmd_get(args: &[OsString], format: OutputFormat) -> Result<()> {
    let mut opts = VaultEndpointOpts::default();
    let mut path_arg: Option<String> = None;
    let mut field_key: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        let s = text(&args[i])?;
        if consume_common_opt(s, args, &mut i, &mut opts)? {
            i += 1;
            continue;
        }
        if s == "--key" {
            i += 1;
            field_key = Some(req_text(args.get(i), "--key")?.to_owned());
        } else if !s.starts_with('-') && path_arg.is_none() {
            path_arg = Some(s.trim_start_matches('/').to_owned());
        } else {
            return Err(Error::InvalidArgument(
                format!("unexpected argument `{s}`").into(),
            ));
        }
        i += 1;
    }
    let secret_path =
        path_arg.ok_or_else(|| Error::InvalidArgument("get requires <secret_path>".into()))?;
    let val = fetch_secret_data(&opts, &secret_path)?;
    let data = val.get("data").and_then(|d| d.get("data")).unwrap_or(&val);
    if let Some(k) = field_key {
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
    let mut opts = VaultEndpointOpts::default();
    let mut path_arg: Option<String> = None;
    let mut raw_json: Option<String> = None;
    let mut pairs: Map<String, Value> = Map::new();
    let mut i = 0;
    while i < args.len() {
        let s = text(&args[i])?;
        if consume_common_opt(s, args, &mut i, &mut opts)? {
            i += 1;
            continue;
        }
        if s == "--json" {
            i += 1;
            raw_json = Some(req_text(args.get(i), "--json")?.to_owned());
        } else if !s.starts_with('-') && path_arg.is_none() {
            path_arg = Some(s.trim_start_matches('/').to_owned());
        } else if let Some((k, v)) = s.split_once('=') {
            pairs.insert(k.to_owned(), Value::String(v.to_owned()));
        } else {
            return Err(Error::InvalidArgument(
                format!("unexpected argument `{s}`").into(),
            ));
        }
        i += 1;
    }
    let secret_path =
        path_arg.ok_or_else(|| Error::InvalidArgument("put requires <secret_path>".into()))?;
    let payload_data: Value = if let Some(j) = raw_json {
        serde_json::from_str(&j)
            .map_err(|_| Error::InvalidArgument("invalid --json object".into()))?
    } else if !pairs.is_empty() {
        Value::Object(pairs)
    } else {
        return Err(Error::InvalidArgument(
            "put requires at least one key=value pair or --json".into(),
        ));
    };

    let token = opts.resolve_token()?;
    let url = format!("{}/v1/secret/data/{}", opts.resolve_addr(), secret_path);
    let resp = http_post_json(
        &url,
        &[("X-Vault-Token", token.as_str())],
        &json!({ "data": payload_data }),
        HTTP_TIMEOUT,
    )?;
    let val = parse_vault_json_resp(&resp)?;
    print_value(&val, format)
}

fn cmd_run(args: &[OsString]) -> Result<()> {
    let split = args.iter().position(|a| a == "--").ok_or_else(|| {
        Error::InvalidArgument("vault run requires `-- <command> [args...]`".into())
    })?;
    let (flag_args, cmd_args) = (&args[..split], &args[split + 1..]);
    if cmd_args.is_empty() {
        return Err(Error::InvalidArgument("missing command after `--`".into()));
    }

    let mut opts = VaultEndpointOpts::default();
    let mut paths: Vec<String> = Vec::new();
    let mut i = 0;
    while i < flag_args.len() {
        let s = text(&flag_args[i])?;
        if consume_common_opt(s, flag_args, &mut i, &mut opts)? {
            i += 1;
            continue;
        }
        if s == "--path" {
            i += 1;
            paths.push(
                req_text(flag_args.get(i), "--path")?
                    .trim_start_matches('/')
                    .to_owned(),
            );
        } else if !s.starts_with('-') {
            paths.push(s.trim_start_matches('/').to_owned());
        } else {
            return Err(Error::InvalidArgument(
                format!("unexpected flag `{s}`").into(),
            ));
        }
        i += 1;
    }
    if paths.is_empty() {
        return Err(Error::InvalidArgument(
            "vault run requires at least one --path <secret_path>".into(),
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
        Err(Error::InvalidArgument(
            format!(
                "child command exited with status {}",
                status.code().unwrap_or(-1)
            )
            .into(),
        ))
    }
}

fn collect_secret_env(
    opts: &VaultEndpointOpts,
    paths: &[String],
) -> Result<BTreeMap<String, Zeroizing<String>>> {
    let mut out = BTreeMap::new();
    for path in paths {
        let val = fetch_secret_data(opts, path)?;
        let Some(obj) = val
            .get("data")
            .and_then(|d| d.get("data"))
            .and_then(Value::as_object)
        else {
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

fn fetch_secret_data(opts: &VaultEndpointOpts, secret_path: &str) -> Result<Value> {
    let token = opts.resolve_token()?;
    let url = format!("{}/v1/secret/data/{}", opts.resolve_addr(), secret_path);
    let resp = http_request(
        "GET",
        &url,
        &[("X-Vault-Token", token.as_str())],
        &[],
        HTTP_TIMEOUT,
    )?;
    parse_vault_json_resp(&resp)
}

fn parse_vault_json_resp(resp: &crate::http_client::HttpResponse) -> Result<Value> {
    let body: Value = serde_json::from_slice(&resp.body)
        .unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&resp.body) }));
    if (200..300).contains(&resp.status) {
        return Ok(body);
    }
    if resp.status == 401 || resp.status == 403 {
        return Err(Error::Unauthorized);
    }
    if resp.status == 404 {
        return Err(Error::NotFound);
    }
    Err(Error::backend_message(format!(
        "vault HTTP {}: {}",
        resp.status, body
    )))
}

fn print_value(val: &Value, format: OutputFormat) -> Result<()> {
    match format {
        OutputFormat::Json | OutputFormat::Table => {
            println!(
                "{}",
                serde_json::to_string_pretty(val).map_err(Error::backend)?
            );
        }
        OutputFormat::Yaml => {
            println!("{}", serde_json::to_string(val).map_err(Error::backend)?);
        }
    }
    Ok(())
}

fn parse_u8_arg(raw: Option<&OsString>, flag: &str) -> Result<u8> {
    let s = req_text(raw, flag)?;
    s.parse::<u8>()
        .map_err(|_| Error::InvalidArgument(format!("invalid integer for {flag}: {s}").into()))
}

fn req_text<'a>(raw: Option<&'a OsString>, flag: &str) -> Result<&'a str> {
    let os =
        raw.ok_or_else(|| Error::InvalidArgument(format!("{flag} requires a value").into()))?;
    text(os)
}
