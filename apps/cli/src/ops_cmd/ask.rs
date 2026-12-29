//! Natural-language cluster question dispatch (`gamja ask`) strictly over
//! `:8082` `gamja-autopilot` HTTP/1.1-over-mTLS (`PeerRole::CliAdmin`).

use crate::{
    ArgCursor,
    http_client::{mtls_http_post_json, origin_of},
    output::{OutputFormat, print_json_bytes},
    remote::ConnectionFlags,
};
use model::{Error, Result};
use serde_json::json;
use std::{ffi::OsString, time::Duration};

const ASK_USAGE: &str =
    "usage: gamja ask \"<question>\" --autopilot-url <https://host:8082> [--pki-dir <dir>]";

pub fn run_ask(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let mut autopilot_url = conn.autopilot_url.clone();
    let mut question_parts = Vec::new();

    let mut cursor = ArgCursor::new(args);
    while let Some(arg) = cursor.next_flag()? {
        match arg {
            "--autopilot-url" => {
                autopilot_url =
                    Some(cursor.next_string("--autopilot-url requires an https:// URL")?);
            }
            other if other.starts_with('-') => {
                return Err(Error::InvalidArgument(ASK_USAGE.into()));
            }
            other => question_parts.push(other.to_owned()),
        }
    }

    let question = question_parts.join(" ").trim().to_owned();
    if question.is_empty() {
        return Err(Error::InvalidArgument(ASK_USAGE.into()));
    }
    let Some(autopilot) = autopilot_url else {
        return Err(Error::InvalidArgument(
            "gamja ask requires --autopilot-url <https://host:8082>, GAMJA_AUTOPILOT_URL, or context autopilot_url"
                .into(),
        ));
    };

    let origin = origin_of(&autopilot)?;
    let url = format!("{origin}/v1/autopilot/ask");
    let tls_dir = conn.mtls_dir();
    let resp = mtls_http_post_json(
        &url,
        &tls_dir,
        &json!({ "question": question }),
        Duration::from_secs(30),
    )?;

    resp.check_status(false, false, |status| {
        Error::backend_message(format!(
            "gamja-autopilot returned HTTP {status}: {}",
            String::from_utf8_lossy(&resp.body)
        ))
    })?;

    print_json_bytes(format, &resp.body, "invalid autopilot JSON response")
}
