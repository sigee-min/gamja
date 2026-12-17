//! `gamja authz` CLI subcommands (`apply` and `explain` — role-only IAM model)
//! over cluster mTLS `PlatformTableClient` (`AuthzStore` / `Authorizer`) or
//! `gamja-id` IAM SigV4 / Vault-token API (`POST /v1/sys/authz/manifest`) via the public ingress
//! origin (`gamja-id:8084` itself accepts cluster mTLS peers only).

use crate::{
    ArgCursor,
    http_client::{http_request, origin_of},
    output::{OutputFormat, env_non_empty},
    remote::ConnectionFlags,
};
use auth::{
    authz::{
        ActorAuthority, Authorizer, AuthzRequest, AuthzStore, DEFAULT_DENIAL_EVENT_TTL_SECS,
        DEFAULT_EFFECTIVE_CACHE_BYTES, DEFAULT_SECURITY_MAX_STALENESS_SECS, DenialEmitter,
        apply_manifest, resolve_explain_principal,
    },
    sigv4::{SigV4Credentials, sha256_hex, sign_v4},
};
use contracts::{
    QuarantineSet,
    authz::{
        AuthzManifest, AuthzQuotas, LintSeverity, PolicyKind, compile_policy, lint_policy,
        validate_namespace, validate_policy_name, validate_role_name,
    },
};
use model::{Error, Result};
use serde::Serialize;
use serde_json::Value;
use std::{
    collections::BTreeMap, ffi::OsString, net::IpAddr, path::PathBuf, sync::Arc, time::Duration,
};
use transport::http_client::parse_http_url;

const AUTHZ_HTTP_TIMEOUT: Duration = Duration::from_secs(15);

const AUTHZ_USAGE: &str = "Usage:
  gamja authz apply -f <manifest> [--validate] [--dry-run] [--addr <https://public-host>] [--token <tok>]
  gamja authz explain [--role <arn> | --principal <arn>] [--session-name <name>] --action <act> --resource <arn> [--source-ip <ip>] [--secure-transport <true|false>] [--tag k=v]... [--claim k=v]...

Target Flags:
  --controller <https://host:7443> --pki-dir <dir>   Cluster mTLS via controller discovery (GAMJA_CONTROLLER)
  --agent <host:port> --tls-dir <dir>                Direct agent :7000 mTLS (GAMJA_AGENT)
  --addr <https://public-host>                       gamja-id IAM API for `apply` via AWS SigV4 or --token (GAMJA_ID_VAULT_URL)";

/// Dispatch `gamja authz <apply|explain>`.
pub fn run(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let [sub, rest @ ..] = args else {
        return Err(Error::InvalidArgument(AUTHZ_USAGE.into()));
    };
    let Some(sub_str) = sub.to_str() else {
        return Err(Error::InvalidArgument("subcommand must be UTF-8".into()));
    };
    if matches!(sub_str, "--help" | "-h" | "help") {
        println!("{AUTHZ_USAGE}");
        return Ok(());
    }
    match sub_str {
        "apply" => run_apply(conn, rest, format),
        "explain" => run_explain(conn, rest, format),
        _ => Err(Error::InvalidArgument(
            "unknown authz subcommand; expected `apply` or `explain`".into(),
        )),
    }
}

#[derive(Serialize)]
struct ApplySummary {
    namespaces_applied: usize,
    policies_applied: usize,
    roles_applied: usize,
    resource_policies_applied: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    skipped_unchanged: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    epoch: Option<u64>,
    dry_run: bool,
    warnings: Vec<Value>,
}

fn validate_and_lint_manifest(manifest: &AuthzManifest, strict: bool) -> Result<Vec<Value>> {
    let mut warnings = Vec::new();
    for ns in &manifest.namespaces {
        validate_namespace(&ns.namespace)?;
        if let Some(boundary) = &ns.boundary_policy {
            let json = boundary.to_json_string()?;
            lint_one(&json, PolicyKind::Boundary, strict, &mut warnings)?;
        }
    }
    for pol in &manifest.policies {
        validate_namespace(&pol.namespace)?;
        validate_policy_name(&pol.name)?;
        let json = pol.policy.to_json_string()?;
        lint_one(&json, PolicyKind::Managed, strict, &mut warnings)?;
    }
    for role in &manifest.roles {
        validate_namespace(&role.namespace)?;
        validate_role_name(&role.name)?;
        let trust = role.trust_policy.to_json_string()?;
        lint_one(&trust, PolicyKind::RoleTrust, strict, &mut warnings)?;
        if let Some(inline) = &role.inline_policy {
            let json = inline.to_json_string()?;
            lint_one(&json, PolicyKind::Inline, strict, &mut warnings)?;
        }
    }
    for rp in &manifest.resource_policies {
        validate_namespace(&rp.authoring_namespace)?;
        let json = rp.policy.to_json_string()?;
        lint_one(&json, PolicyKind::Resource, strict, &mut warnings)?;
    }
    Ok(warnings)
}

fn lint_one(
    policy_json: &str,
    kind: PolicyKind,
    strict: bool,
    warnings: &mut Vec<Value>,
) -> Result<()> {
    let _ = compile_policy(policy_json, kind)?;
    let report = lint_policy(policy_json, kind);
    for issue in report.issues {
        if strict && issue.severity == LintSeverity::Error {
            return Err(Error::InvalidArgument(
                format!("policy lint error ({}): {}", issue.code, issue.message).into(),
            ));
        }
        warnings.push(serde_json::to_value(issue).map_err(Error::backend)?);
    }
    Ok(())
}

fn run_apply(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let mut file_path: Option<PathBuf> = None;
    let mut validate = false;
    let mut dry_run = false;
    let mut id_vault_addr: Option<String> = None;
    let mut token = conn.token.clone();
    let mut cursor = ArgCursor::new(args);
    while let Some(flag) = cursor.next_flag()? {
        match flag {
            "--help" | "-h" => {
                println!("{AUTHZ_USAGE}");
                return Ok(());
            }
            "-f" | "--file" => file_path = Some(cursor.next_path("-f/--file requires a path")?),
            "--validate" => validate = true,
            "--dry-run" => dry_run = true,
            "--addr" | "--id-vault-url" => {
                id_vault_addr = Some(cursor.next_string("--addr requires an HTTP/HTTPS URL")?);
            }
            "--token" => token = Some(cursor.next_string("--token requires a value")?),
            _ => return Err(Error::InvalidArgument("unknown authz apply flag".into())),
        }
    }
    let path = file_path
        .ok_or_else(|| Error::InvalidArgument("missing required `-f <manifest>`".into()))?;
    let manifest = AuthzManifest::from_file(&path)?;
    let warnings = validate_and_lint_manifest(&manifest, validate)?;

    if conn.has_controller() || conn.has_agent() {
        let pool = conn.connect_agent_pool()?;
        let store = AuthzStore::new(pool.platform_tables(), AuthzQuotas::default())?;
        if dry_run {
            let epoch = store.epoch()?;
            return format.present(&ApplySummary {
                namespaces_applied: manifest.namespaces.len(),
                policies_applied: manifest.policies.len(),
                roles_applied: manifest.roles.len(),
                resource_policies_applied: manifest.resource_policies.len(),
                skipped_unchanged: None,
                epoch: Some(epoch),
                dry_run: true,
                warnings,
            });
        }
        let report = apply_manifest(&store, &ActorAuthority::root(), manifest)?;
        return format.present(&ApplySummary {
            namespaces_applied: report.namespaces_applied,
            policies_applied: report.policies_applied,
            roles_applied: report.roles_applied,
            resource_policies_applied: report.resource_policies_applied,
            skipped_unchanged: Some(report.skipped_unchanged),
            epoch: Some(report.epoch),
            dry_run: false,
            warnings,
        });
    }

    let resolved_addr = id_vault_addr
        .or_else(|| env_non_empty(model::env::ID_VAULT_URL))
        .or_else(|| env_non_empty(model::env::VAULT_ADDR))
        .ok_or_else(|| {
            Error::InvalidArgument(
                "gamja authz apply requires --controller <https://host:7443> --pki-dir <dir> (GAMJA_CONTROLLER), --agent <host:port> --tls-dir <dir> (GAMJA_AGENT), or --addr <https://public-host> (GAMJA_ID_VAULT_URL)"
                    .into(),
            )
        })?;

    if !dry_run {
        apply_via_id_vault(&resolved_addr, token.as_deref(), &manifest)?;
    }

    format.present(&ApplySummary {
        namespaces_applied: manifest.namespaces.len(),
        policies_applied: manifest.policies.len(),
        roles_applied: manifest.roles.len(),
        resource_policies_applied: manifest.resource_policies.len(),
        skipped_unchanged: None,
        epoch: None,
        dry_run,
        warnings,
    })
}

fn apply_via_id_vault(addr: &str, token: Option<&str>, manifest: &AuthzManifest) -> Result<()> {
    let origin = origin_of(addr)?;
    let path = "/v1/sys/authz/manifest";
    let url = format!("{origin}{path}");
    let body = serde_json::to_vec(manifest).map_err(Error::backend)?;

    let effective_token = token
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| env_non_empty(model::env::VAULT_TOKEN));

    let resp = if let Some(tok) = effective_token {
        http_request(
            "POST",
            &url,
            &[
                ("Content-Type", "application/json"),
                ("X-Vault-Token", tok.as_str()),
            ],
            &body,
            AUTHZ_HTTP_TIMEOUT,
        )?
    } else {
        let access_key = env_non_empty("AWS_ACCESS_KEY_ID").ok_or_else(|| {
            Error::InvalidArgument(
                "gamja-id authz apply requires AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY (SigV4) or --token/GAMJA_VAULT_TOKEN"
                    .into(),
            )
        })?;
        let secret_key = env_non_empty("AWS_SECRET_ACCESS_KEY").ok_or_else(|| {
            Error::InvalidArgument(
                "gamja-id authz apply requires AWS_SECRET_ACCESS_KEY for SigV4 signing".into(),
            )
        })?;
        let session_token = env_non_empty("AWS_SESSION_TOKEN");
        let region = env_non_empty("AWS_REGION")
            .or_else(|| env_non_empty("AWS_DEFAULT_REGION"))
            .unwrap_or_else(|| "us-east-1".to_owned());
        let parsed = parse_http_url(&url)?;
        let host = parsed.authority;
        let amz_date = model::time::format_amz_date_utc(model::time::now_secs());
        let payload_hash = sha256_hex(&body);

        let mut signed_headers: Vec<(&str, &str)> = vec![
            ("host", host.as_str()),
            (
                contracts::headers::amz::CONTENT_SHA256,
                payload_hash.as_str(),
            ),
            (contracts::headers::amz::DATE, amz_date.as_str()),
        ];
        if let Some(st) = session_token.as_deref() {
            signed_headers.push((contracts::headers::amz::SECURITY_TOKEN, st));
        }
        signed_headers.sort_by_key(|(k, _)| *k);

        let authorization = sign_v4(
            SigV4Credentials {
                access_key: &access_key,
                secret_key: &secret_key,
                region: &region,
                service: "iam",
            },
            "POST",
            path,
            "",
            &signed_headers,
            &amz_date,
            &payload_hash,
        );

        let mut hdrs: Vec<(&str, &str)> = vec![
            ("Content-Type", "application/json"),
            ("X-Amz-Date", &amz_date),
            ("X-Amz-Content-Sha256", &payload_hash),
            ("Authorization", &authorization),
        ];
        if let Some(st) = session_token.as_deref() {
            hdrs.push(("X-Amz-Security-Token", st));
        }
        http_request("POST", &url, &hdrs, &body, AUTHZ_HTTP_TIMEOUT)?
    };

    match resp.status {
        200..=299 => Ok(()),
        401 | 403 => Err(Error::Unauthorized),
        404 => Err(Error::NotFound),
        409 => Err(Error::Conflict(
            String::from_utf8_lossy(&resp.body).into_owned().into(),
        )),
        400 => Err(Error::InvalidArgument(
            String::from_utf8_lossy(&resp.body).into_owned().into(),
        )),
        status => Err(Error::backend_message(format!(
            "gamja-id returned HTTP {status}: {}",
            String::from_utf8_lossy(&resp.body)
        ))),
    }
}

fn run_explain(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let mut role_arn: Option<String> = None;
    let mut principal_arn: Option<String> = None;
    let mut session_name: Option<String> = None;
    let mut action: Option<String> = None;
    let mut resource: Option<String> = None;
    let mut source_ip: Option<IpAddr> = None;
    let mut secure_transport: Option<bool> = None;
    let mut tags = BTreeMap::new();
    let mut claims: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut cursor = ArgCursor::new(args);
    while let Some(flag) = cursor.next_flag()? {
        match flag {
            "--help" | "-h" => {
                println!("{AUTHZ_USAGE}");
                return Ok(());
            }
            "--role" | "--role-arn" => {
                role_arn = Some(cursor.next_string("--role requires an ARN")?);
            }
            "--principal" | "--principal-arn" => {
                principal_arn = Some(cursor.next_string("--principal requires an ARN")?);
            }
            "--session-name" => {
                session_name = Some(cursor.next_string("--session-name requires a value")?);
            }
            "--action" => action = Some(cursor.next_string("--action requires an IAM action")?),
            "--resource" => resource = Some(cursor.next_string("--resource requires an ARN")?),
            "--source-ip" => {
                source_ip = Some(cursor.next_parsed("--source-ip requires an IP", |s| {
                    s.parse()
                        .map_err(|e| Error::invalid_input("invalid --source-ip", e))
                })?);
            }
            "--secure-transport" => {
                secure_transport = Some(cursor.next_parsed(
                    "--secure-transport requires true|false",
                    |s| {
                        s.parse::<bool>()
                            .map_err(|e| Error::invalid_input("invalid --secure-transport bool", e))
                    },
                )?);
            }
            "--tag" => {
                let kv = cursor.next_string("--tag requires key=value")?;
                let (k, v) = kv
                    .split_once('=')
                    .ok_or_else(|| Error::InvalidArgument("--tag expects key=value".into()))?;
                tags.insert(k.to_owned(), v.to_owned());
            }
            "--claim" => {
                let kv = cursor.next_string("--claim requires key=value")?;
                let (k, v) = kv
                    .split_once('=')
                    .ok_or_else(|| Error::InvalidArgument("--claim expects key=value".into()))?;
                claims.entry(k.to_owned()).or_default().push(v.to_owned());
            }
            _ => return Err(Error::InvalidArgument("unknown authz explain flag".into())),
        }
    }
    let action = action.ok_or_else(|| Error::InvalidArgument("missing --action".into()))?;
    let resource = resource.ok_or_else(|| Error::InvalidArgument("missing --resource".into()))?;

    let pool = conn.connect_agent_pool()?;
    let store = Arc::new(AuthzStore::new(
        pool.platform_tables(),
        AuthzQuotas::default(),
    )?);
    let authorizer = Authorizer::new(
        store,
        Arc::new(QuarantineSet::default()),
        Arc::new(DenialEmitter::new(
            Duration::from_secs(DEFAULT_DENIAL_EVENT_TTL_SECS),
            None,
        )),
        DEFAULT_SECURITY_MAX_STALENESS_SECS.saturating_mul(1000),
        DEFAULT_EFFECTIVE_CACHE_BYTES,
    );
    let principal = resolve_explain_principal(
        None,
        role_arn.as_deref(),
        principal_arn.as_deref(),
        session_name.as_deref(),
        tags,
        claims,
    )?;
    let mut req = AuthzRequest::new(&action, &resource);
    req.source_ip = source_ip;
    req.secure_transport = secure_transport;
    let explained = authorizer.explain(&principal, &req)?;
    format.present(&explained)
}
