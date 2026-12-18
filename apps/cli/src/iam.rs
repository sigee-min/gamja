//! Access denial queries over the authenticated Console HTTP API.

use crate::{
    ArgCursor,
    http_client::{http_request, origin_of},
    output::{OutputFormat, env_non_empty, print_json_bytes},
};
use model::{Error, Result, encoding::uri_encode};
use std::{ffi::OsString, time::Duration};

const USAGE: &str = "Usage:
  gamja iam denials list --addr <https://console-host> [--principal-arn <arn>] [--action <name>] [--since-ms <ms>] [--limit <count>] [--page <cursor>]
  gamja iam denials get <request-id> --addr <https://console-host>

Set GAMJA_CONSOLE_SESSION to the value of the gamja_session cookie.
GAMJA_CONSOLE_URL supplies the default Console origin.";

fn request_target(args: &[OsString], default_origin: Option<String>) -> Result<String> {
    let [group, subcommand, rest @ ..] = args else {
        return Err(Error::InvalidArgument(USAGE.into()));
    };
    let (mut path, flags, list) = match (group.to_str(), subcommand.to_str(), rest) {
        (Some("denials"), Some("list"), flags) => ("/auth/v1/denials".to_owned(), flags, true),
        (Some("denials"), Some("get"), [id, flags @ ..]) => {
            let id = id
                .to_str()
                .ok_or_else(|| Error::InvalidArgument("request ID must be UTF-8".into()))?;
            if id.is_empty()
                || id.len() > 128
                || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                return Err(Error::InvalidArgument("invalid denial request ID".into()));
            }
            (format!("/auth/v1/denials/{id}"), flags, false)
        }
        _ => return Err(Error::InvalidArgument(USAGE.into())),
    };
    let mut cursor = ArgCursor::new(flags);
    let mut origin = default_origin;
    let mut query = Vec::new();
    while let Some(flag) = cursor.next_flag()? {
        let key = match flag {
            "--addr" => {
                origin = Some(cursor.next_string("--addr requires a Console origin")?);
                continue;
            }
            "--principal-arn" if list => "principal_arn",
            "--action" if list => "action",
            "--since-ms" if list => "since_ms",
            "--limit" if list => "limit",
            "--page" if list => "page",
            _ => return Err(Error::InvalidArgument(USAGE.into())),
        };
        query.push(format!(
            "{key}={}",
            uri_encode(
                cursor
                    .next_str("denial filter requires a value")?
                    .as_bytes()
            )
        ));
    }
    if !query.is_empty() {
        path.push('?');
        path.push_str(&query.join("&"));
    }
    let origin = origin.ok_or_else(|| Error::InvalidArgument("missing Console origin".into()))?;
    let origin = origin_of(&origin)?;
    if !origin.starts_with("https://") {
        return Err(Error::InvalidArgument(
            "Console origin must use HTTPS".into(),
        ));
    }
    Ok(format!("{origin}{path}"))
}

pub fn run(args: &[OsString], format: OutputFormat) -> Result<()> {
    if args.is_empty()
        || args
            .iter()
            .any(|arg| arg == "--help" || arg == "-h" || arg == "help")
    {
        println!("{USAGE}");
        return Ok(());
    }
    let url = request_target(args, env_non_empty("GAMJA_CONSOLE_URL"))?;
    let session = env_non_empty("GAMJA_CONSOLE_SESSION")
        .ok_or_else(|| Error::InvalidArgument("missing GAMJA_CONSOLE_SESSION".into()))?;
    let cookie = format!("gamja_session={session}");
    let response = http_request(
        "GET",
        &url,
        &[("Cookie", &cookie)],
        &[],
        Duration::from_secs(15),
    )?;
    match response.status {
        200 => print_json_bytes(format, &response.body, "invalid access-denial response"),
        401 | 403 => Err(Error::Unauthorized),
        404 => Err(Error::NotFound),
        status => Err(Error::backend_message(format!(
            "Console denial API returned HTTP {status}"
        ))),
    }
}
