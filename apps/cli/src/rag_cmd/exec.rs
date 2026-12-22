//! Authenticated Console and cluster mTLS execution for `gamja rag ...`.

use super::parse::RagCommand;
use crate::{
    http_client::{HttpResponse, http_request, origin_of},
    output::{OutputFormat, env_non_empty, print_json_bytes},
    remote::ConnectionFlags,
};
use contracts::auto_rag::{
    AutoRagPolicy, AutoRagStatusReply,
    rpc::{AutoRagRpcReq, AutoRagRpcResp},
};
use model::{Error, Result, time::now_ms};
use serde_json::json;
use std::time::Duration;
use transport::AutoRagClient;

fn bad_reply(expected: &'static str) -> Error {
    Error::Corruption(format!("unexpected Auto-RAG RPC reply (expected {expected})").into())
}

fn console_request(
    path: &'static str,
    body: &[u8],
    url: &str,
    session: &str,
    csrf: &str,
    post: impl FnOnce(&str, &str, &[(&str, &str)], &[u8], Duration) -> Result<HttpResponse>,
) -> Result<HttpResponse> {
    let origin = origin_of(url)?;
    if !origin.starts_with("https://") || session.is_empty() || csrf.is_empty() {
        return Err(Error::Unauthorized);
    }
    let cookie = format!("{}={session}", contracts::headers::CONSOLE_SESSION_COOKIE);
    post(
        "POST",
        &format!("{origin}/console/api/user/autorag/{path}"),
        &[
            ("Origin", &origin),
            ("Cookie", &cookie),
            ("X-CSRF-Token", csrf),
            ("Content-Type", "application/json"),
        ],
        body,
        Duration::from_secs(15),
    )
}

fn get_status(
    client: &AutoRagClient,
    policy_id: String,
) -> Result<Option<Box<AutoRagStatusReply>>> {
    match client.call(&AutoRagRpcReq::GetStatus { policy_id })? {
        AutoRagRpcResp::Status(st) => Ok(st),
        _ => Err(bad_reply("Status")),
    }
}

fn expect_unit(resp: AutoRagRpcResp) -> Result<()> {
    matches!(resp, AutoRagRpcResp::Unit)
        .then_some(())
        .ok_or_else(|| bad_reply("Unit"))
}

fn status_or_policy(client: &AutoRagClient, policy: &AutoRagPolicy) -> Result<serde_json::Value> {
    match get_status(client, policy.policy_id.clone())? {
        Some(st) => serde_json::to_value(st).map_err(Error::backend),
        None => Ok(json!({ "policy": policy })),
    }
}

pub(super) fn execute(conn: &ConnectionFlags, fmt: OutputFormat, cmd: RagCommand) -> Result<()> {
    let connect = || conn.connect_agent_pool()?.autorag_client();
    match cmd {
        RagCommand::Console(path, body) => {
            let env = |k: &str| {
                env_non_empty(k)
                    .ok_or_else(|| Error::InvalidArgument(format!("missing {k}").into()))
            };
            let reply = console_request(
                path,
                &body,
                &env("GAMJA_CONSOLE_URL")?,
                &env("GAMJA_CONSOLE_SESSION")?,
                &env("GAMJA_CONSOLE_CSRF")?,
                http_request,
            )?;
            match reply.status {
                200 => print_json_bytes(fmt, &reply.body, "invalid Auto-RAG response"),
                401 | 403 => Err(Error::Unauthorized),
                s => Err(Error::backend_message(format!(
                    "Console Auto-RAG returned HTTP {s}"
                ))),
            }
        }
        RagCommand::Create(req) => {
            let client = connect()?;
            let policy = req.into_policy(now_ms())?;
            expect_unit(client.call(&AutoRagRpcReq::UpsertPolicy(policy.clone()))?)?;
            fmt.present(&status_or_policy(&client, &policy)?)
        }
        RagCommand::List(bucket) => {
            let client = connect()?;
            let AutoRagRpcResp::Policies(policies) = client.call(&AutoRagRpcReq::ListPolicies)?
            else {
                return Err(bad_reply("Policies"));
            };
            let mut out = Vec::new();
            for policy in policies {
                if bucket.as_deref().is_some_and(|f| policy.source_bucket != f) {
                    continue;
                }
                out.push(status_or_policy(&client, &policy)?);
            }
            fmt.present(&json!({ "policies": out }))
        }
        RagCommand::Rpc(req) => {
            let client = connect()?;
            let resp = client.call(&req)?;
            match req {
                AutoRagRpcReq::GetStatus { .. } => match resp {
                    AutoRagRpcResp::Status(Some(s)) => fmt.present(&s),
                    AutoRagRpcResp::Status(None) => Err(Error::NotFound),
                    _ => Err(bad_reply("Status")),
                },
                AutoRagRpcReq::DeletePolicy { policy_id } => {
                    expect_unit(resp)?;
                    fmt.present(&json!({ "deleted": true, "policy_id": policy_id }))
                }
                AutoRagRpcReq::DeleteBucketAutoIndex { bucket } => {
                    expect_unit(resp)?;
                    fmt.present(&json!({ "deleted": true, "bucket": bucket }))
                }
                AutoRagRpcReq::PutBucketAutoIndex(_) | AutoRagRpcReq::GetBucketAutoIndex { .. } => {
                    match resp {
                        AutoRagRpcResp::BucketAutoIndexStatus(s) => fmt.present(&s),
                        _ => Err(bad_reply("BucketAutoIndexStatus")),
                    }
                }
                AutoRagRpcReq::ReconcileBucketAutoIndex { .. } => match resp {
                    AutoRagRpcResp::ReconcileBucketAutoIndex(r) => fmt.present(&r),
                    _ => Err(bad_reply("ReconcileBucketAutoIndex")),
                },
                _ => Err(Error::InvalidArgument("unsupported Auto-RAG RPC".into())),
            }
        }
    }
}

#[test]
fn console_provider_policy_uses_authenticated_https_and_exact_policy() -> Result<()> {
    let body = br#"{"policy_id":"rag","source_bucket":"docs","target_table":"chunks","provider_id":"offline"}"#;
    let url = "https://console.example.com";
    assert!(
        console_request(
            "upsert",
            body,
            "http://example.com",
            "sid",
            "csrf",
            |_, _, _, _, _| unreachable!()
        )
        .is_err()
    );
    let err = console_request("upsert", body, url, "sid", "csrf", |m, u, h, b, _| {
        assert_eq!(
            (m, u),
            (
                "POST",
                "https://console.example.com/console/api/user/autorag/upsert"
            )
        );
        assert!(h.contains(&("Cookie", "gamja_session=sid")) && h.contains(&("Origin", url)));
        assert!(h.contains(&("X-CSRF-Token", "csrf")));
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(b).unwrap()["provider_id"],
            "offline"
        );
        Err(Error::Unauthorized)
    });
    assert!(matches!(err, Err(Error::Unauthorized)));
    Ok(())
}
