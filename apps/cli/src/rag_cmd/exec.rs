//! Authenticated Console and cluster mTLS operations for `gamja rag ...`.

use super::parse::{ParsedRagCommand, RagAction};
use crate::remote::ConnectionFlags;
use contracts::auto_rag::rpc::{AutoRagRpcReq, AutoRagRpcResp};
use model::{Error, Result, time::now_ms};
use serde_json::json;

fn unexpected_reply(expected: &'static str) -> Error {
    Error::Corruption(format!("unexpected Auto-RAG RPC reply (expected {expected})").into())
}

fn console_request(
    req: &RagAction,
    url: &str,
    session: &str,
    csrf: &str,
    post: impl FnOnce(
        &str,
        &str,
        &[(&str, &str)],
        &[u8],
        std::time::Duration,
    ) -> Result<crate::http_client::HttpResponse>,
) -> Result<crate::http_client::HttpResponse> {
    use contracts::embedding::ProviderRequest::*;
    let (path, body) = match req {
        RagAction::Provider(request) => {
            let path = match request.as_ref() {
                CreateEmbeddingProvider(_) => "provider/create",
                GetEmbeddingProvider { .. } => "provider/get",
                ListEmbeddingProviders => "provider/list",
                DeleteEmbeddingProvider { .. } => "provider/delete",
            };
            (path, serde_json::to_vec(request))
        }
        RagAction::Create(p) => {
            p.validate()?;
            ("upsert", serde_json::to_vec(p))
        }
        _ => return Err(Error::InvalidArgument("invalid Console operation".into())),
    };
    let origin = crate::http_client::origin_of(url)?;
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
        &body.map_err(Error::backend)?,
        std::time::Duration::from_secs(15),
    )
}

pub(super) fn execute(conn: &ConnectionFlags, cmd: ParsedRagCommand) -> Result<()> {
    let format = cmd.format;
    if matches!(&cmd.action, RagAction::Provider(_))
        || matches!(&cmd.action,RagAction::Create(req) if req.provider_id.is_some())
    {
        use crate::output::{env_non_empty, print_json_bytes};
        let required = |name: &str| {
            env_non_empty(name)
                .ok_or_else(|| Error::InvalidArgument(format!("missing {name}").into()))
        };
        let reply = console_request(
            &cmd.action,
            &required("GAMJA_CONSOLE_URL")?,
            &required("GAMJA_CONSOLE_SESSION")?,
            &required("GAMJA_CONSOLE_CSRF")?,
            crate::http_client::http_request,
        )?;
        return match reply.status {
            200 => print_json_bytes(format, &reply.body, "invalid Auto-RAG response"),
            401 | 403 => Err(Error::Unauthorized),
            status => Err(Error::backend_message(format!(
                "Console Auto-RAG returned HTTP {status}"
            ))),
        };
    }
    let client = conn.connect_agent_pool()?.autorag_client()?;
    match cmd.action {
        RagAction::Provider(_) => unreachable!("handled over HTTPS"),
        RagAction::Create(req) => {
            let policy = req.into_policy(now_ms())?;
            let policy_id = policy.policy_id.clone();
            match client.call(&AutoRagRpcReq::UpsertPolicy(policy.clone()))? {
                AutoRagRpcResp::Unit => {}
                _ => return Err(unexpected_reply("Unit")),
            }
            match client.call(&AutoRagRpcReq::GetStatus { policy_id })? {
                AutoRagRpcResp::Status(Some(status)) => format.present(&status),
                AutoRagRpcResp::Status(None) => format.present(&json!({
                    "policy": policy,
                })),
                _ => Err(unexpected_reply("Status")),
            }
        }
        RagAction::List { bucket } => match client.call(&AutoRagRpcReq::ListPolicies)? {
            AutoRagRpcResp::Policies(policies) => {
                let mut out = Vec::new();
                for policy in policies {
                    if let Some(ref filter) = bucket
                        && policy.source_bucket != *filter
                    {
                        continue;
                    }

                    let status = match client.call(&AutoRagRpcReq::GetStatus {
                        policy_id: policy.policy_id.clone(),
                    })? {
                        AutoRagRpcResp::Status(Some(st)) => {
                            serde_json::to_value(st).map_err(Error::backend)?
                        }
                        _ => json!({ "policy": policy }),
                    };
                    out.push(status);
                }
                format.present(&json!({ "policies": out }))
            }
            _ => Err(unexpected_reply("Policies")),
        },
        RagAction::Status { policy_id } => {
            match client.call(&AutoRagRpcReq::GetStatus { policy_id })? {
                AutoRagRpcResp::Status(Some(status)) => format.present(&status),
                AutoRagRpcResp::Status(None) => Err(Error::NotFound),
                _ => Err(unexpected_reply("Status")),
            }
        }
        RagAction::Delete { policy_id } => match client.call(&AutoRagRpcReq::DeletePolicy {
            policy_id: policy_id.clone(),
        })? {
            AutoRagRpcResp::Unit => format.present(&json!({
                "deleted": true,
                "policy_id": policy_id,
            })),
            _ => Err(unexpected_reply("Unit")),
        },
        RagAction::BucketPut(req) => {
            match client.call(&AutoRagRpcReq::PutBucketAutoIndex(*req))? {
                AutoRagRpcResp::BucketAutoIndexStatus(status) => format.present(&status),
                _ => Err(unexpected_reply("BucketAutoIndexStatus")),
            }
        }
        RagAction::BucketStatus { bucket } => {
            match client.call(&AutoRagRpcReq::GetBucketAutoIndex { bucket })? {
                AutoRagRpcResp::BucketAutoIndexStatus(status) => format.present(&status),
                _ => Err(unexpected_reply("BucketAutoIndexStatus")),
            }
        }
        RagAction::BucketReconcile { bucket } => {
            match client.call(&AutoRagRpcReq::ReconcileBucketAutoIndex { bucket })? {
                AutoRagRpcResp::ReconcileBucketAutoIndex(report) => format.present(&report),
                _ => Err(unexpected_reply("ReconcileBucketAutoIndex")),
            }
        }
        RagAction::BucketDelete { bucket } => {
            match client.call(&AutoRagRpcReq::DeleteBucketAutoIndex {
                bucket: bucket.clone(),
            })? {
                AutoRagRpcResp::Unit => format.present(&json!({
                    "deleted": true,
                    "bucket": bucket,
                })),
                _ => Err(unexpected_reply("Unit")),
            }
        }
    }
}

#[test]
fn console_provider_policy_uses_authenticated_https_and_exact_policy() -> Result<()> {
    let policy=serde_json::from_value(json!({"policy_id":"rag","source_bucket":"docs","target_table":"chunks","provider_id":"offline"})).map_err(Error::backend)?;
    let req = RagAction::Create(Box::new(policy));
    assert!(
        console_request(
            &req,
            "http://example.com",
            "sid",
            "csrf",
            |_, _, _, _, _| unreachable!()
        )
        .is_err()
    );
    console_request(
        &req,
        "https://console.example.com",
        "sid",
        "csrf",
        |method, url, headers, body, _| {
            assert_eq!(method, "POST");
            assert_eq!(
                url,
                "https://console.example.com/console/api/user/autorag/upsert"
            );
            assert!(headers.contains(&("Cookie", "gamja_session=sid")));
            assert!(headers.contains(&("Origin", "https://console.example.com")));
            assert!(headers.contains(&("X-CSRF-Token", "csrf")));
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(body).unwrap()["provider_id"],
                "offline"
            );
            Err(Error::Unauthorized)
        },
    )
    .expect_err("a Console denial must propagate");
    Ok(())
}
