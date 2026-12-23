//! Layers 3 & 4 of 4-Layer Guarded Admin Ops:
//! - Layer 3: 2-step confirmation (`POST /console/api/admin/ops/preview` returns an HMAC-SHA256
//!   60s `confirmation_token` bound to `(session_id, actor, canonical_command, cluster)`, plus the
//!   action, the target and a typed `impact` that the console words in the reader's language;
//!   `POST /console/api/admin/ops` verifies token signature, expiry, typed target confirmation,
//!   and that the controller still reports the previewed cluster).
//! - Layer 4: Immutable BLAKE3 hash-chained audit log via `gamja-controller:7443/v1/ctrl/admin/execute`
//!   in Cluster mode (or direct mTLS agent execution with local hash-chained audit ring strictly
//!   when booted in controller-less `ActiveBootstrapMode::DirectAgent`).

pub mod ops;
pub mod pipeline;
pub mod shield;

pub use ops::{AdminOpExecuteRequest, AdminOpPreviewReply, AdminOpPreviewRequest};

use contracts::controller::{AdminOpReply, AuditListReply, AuditListRequest};
use model::Result;
use parking_lot::Mutex;
use pipeline::{ConfirmationSigner, DirectAuditRing, GuardedOpPipeline};
use transport::{AgentPool, ControllerClient};

/// 2-step confirmation signer/verifier and audited admin executor for `gamja-console`.
pub struct AdminGuard {
    signer: ConfirmationSigner,
    pool: AgentPool,
    controller: Option<ControllerClient>,
    direct_audit: Mutex<DirectAuditRing>,
}

impl AdminGuard {
    pub fn new(pool: AgentPool, controller: Option<ControllerClient>) -> Result<Self> {
        Ok(Self {
            signer: ConfirmationSigner::generate()?,
            pool,
            controller,
            direct_audit: Mutex::new(DirectAuditRing::default()),
        })
    }

    fn pipeline(&self) -> GuardedOpPipeline<'_> {
        GuardedOpPipeline {
            signer: &self.signer,
            pool: &self.pool,
            controller: self.controller.as_ref(),
            direct_audit: &self.direct_audit,
        }
    }

    /// Step 1 (`POST /console/api/admin/ops/preview`): validate command, summarize impact, and
    /// mint a 60s HMAC-SHA256 `confirmation_token` bound to
    /// `(session_id, actor, canonical_command, cluster)`.
    pub fn preview(
        &self,
        actor: &str,
        session_id: &str,
        req: AdminOpPreviewRequest,
    ) -> Result<AdminOpPreviewReply> {
        self.pipeline().run_preview(actor, session_id, req.op)
    }

    /// Step 2 (`POST /console/api/admin/ops`): verify HMAC token, expiry, typed target
    /// confirmation, and the current cluster, then execute via `gamja-controller`
    /// (or direct `AgentAdmin` when enabled).
    pub fn execute(
        &self,
        actor: &str,
        session_id: &str,
        req: AdminOpExecuteRequest,
    ) -> Result<AdminOpReply> {
        self.pipeline().run_execute(actor, session_id, req)
    }

    pub fn list_audit(&self, after_seq: u64, limit: usize) -> Result<AuditListReply> {
        let req = AuditListRequest { after_seq, limit };
        req.validate()?;
        if let Some(controller) = &self.controller {
            return controller.list_audit(&req);
        }
        let guard = self.direct_audit.lock();
        Ok(guard.list(after_seq, limit))
    }
}

#[cfg(test)]
mod tests {
    use super::{ops::ConsoleAdminOp, *};
    use serde_json::{Value, json};

    #[test]
    fn confirmation_holds_only_for_the_previewed_controller_cluster() {
        let pki = pki::test_support::TestPki::generate("confirm-test").unwrap();
        let ca = pki.ca_bytes();
        let (cc, ck) = pki.issue_bytes(pki::PeerRole::Controller, "ctrl").unwrap();
        let (nc, nk) = pki.issue_bytes(pki::PeerRole::Console, "console").unwrap();
        // The controller's current snapshot reply (`null` fails) and its [reads, mutations].
        let state = std::sync::Arc::new(Mutex::new((Value::Null, [0u32; 2])));
        let shared = std::sync::Arc::clone(&state);
        let handler = std::sync::Arc::new(move |req: transport::ControllerHttpRequest| {
            let mut state = shared.lock();
            let write = req.path.ends_with("/admin/execute");
            state.1[usize::from(write)] += 1;
            let reply = if write {
                json!({"ok":true,"audit_seq":1,"audit_hash":"00".repeat(32),"outcome":"ok","detail":""})
            } else {
                state.0.clone()
            };
            let code = if reply.is_null() { 500 } else { 200 };
            let body = serde_json::to_vec(&reply).unwrap();
            Box::pin(async move { transport::ControllerHttpResponse::json(code, body) }) as _
        });
        let services = transport::MultiplexServices::default().with_controller_api(handler);
        let listen = transport::ServerConfig::mtls("127.0.0.1:0".parse().unwrap());
        let srv = transport::start_controller_tls(listen, services, &cc, &ck, ca).unwrap();
        let url = vec![format!("https://{}", srv.address())];
        let ctrl = ControllerClient::connect_mtls(url, ca, &nc, &nk).unwrap();
        let config = transport::AgentPoolConfig::mtls(ca, &nc, &nk).unwrap();
        let pool = AgentPool::new(vec![], config).unwrap();
        let guard = AdminGuard::new(pool.clone(), Some(ctrl)).unwrap();
        let cluster = |id: &str, pin: &str| {
            json!({"cluster_id": id, "ca_sha256_pin": pin.repeat(32), "revision": 1, "term": 1,
                "committed_order": 1, "applied_order": 1, "leader_id": "01".repeat(16),
                "leader_addr": "", "quorum_size": 1, "active_join_tokens": 0,
                "issued_certs_count": 1, "audit_head_seq": 1, "audit_head_hash": "00".repeat(32),
                "captured_at_ms": 1})
        };
        let (a, b, mut unnamed) = (cluster("a", "11"), cluster("b", "22"), cluster("a", "11"));
        unnamed.as_object_mut().unwrap().remove("cluster_id");
        let target_node_id = "node-1".to_owned();
        let op = ConsoleAdminOp::ReplReconcile { target_node_id };
        let preview = |guard: &AdminGuard, now: &Value| {
            state.lock().0 = now.clone();
            let req = AdminOpPreviewRequest { op: op.clone() };
            let reply = guard.preview("ops", "sid", req);
            reply.map(|r| r.confirmation_token)
        };
        // Execute while the controller reports `now`: HTTP status, then reads and mutations made.
        let run = |guard: &AdminGuard, who: [&str; 3], token: &str, now: &Value| {
            *state.lock() = (now.clone(), [0; 2]);
            let req = AdminOpExecuteRequest {
                op: op.clone(),
                confirm_target: who[2].into(),
                confirmation_token: token.into(),
            };
            let reply = guard.execute(who[0], who[1], req);
            let status = reply.map_or_else(|e| e.http_status(), |_| 200);
            (status, state.lock().1)
        };
        let (me, token) = (["ops", "sid", "node-1"], preview(&guard, &a).unwrap());
        for (case, now, want) in [
            ("switched cluster", &b, (401, [1, 0])),
            ("same cluster", &a, (200, [1, 1])),
            ("rebuilt cluster", &cluster("a", "33"), (401, [1, 0])),
            ("lookup failed", &Value::Null, (503, [1, 0])),
            ("identity missing", &unnamed, (503, [1, 0])),
            ("identity empty", &cluster("", "11"), (503, [1, 0])),
            ("no CA pin", &cluster("a", "00"), (503, [1, 0])),
        ] {
            assert_eq!(run(&guard, me, &token, now), want, "{case}");
            assert_eq!(preview(&guard, now).is_err(), want.0 == 503, "{case}");
        }
        let fresh = preview(&guard, &b).unwrap();
        assert_eq!(run(&guard, me, &fresh, &b), (200, [1, 1]));
        // Everything the request and token prove by themselves is refused without a lookup.
        let mut parts: Vec<&str> = token.split('.').collect();
        parts[3] = fresh.split('.').nth(3).unwrap();
        let relabeled = parts.join(".");
        parts[1] = "1";
        for (who, token, status) in [
            (me, relabeled, 401),
            (me, parts.join("."), 401),
            (me, "garbage".into(), 401),
            (["ops", "other", "node-1"], token.clone(), 401),
            (["other", "sid", "node-1"], token.clone(), 401),
            (["ops", "sid", "node-2"], token.clone(), 400),
        ] {
            assert_eq!(run(&guard, who, &token, &b), (status, [0, 0]), "{token}");
        }
        let direct = AdminGuard::new(pool, None).unwrap();
        let token = preview(&direct, &Value::Null).unwrap();
        assert_eq!(run(&direct, me, &token, &Value::Null), (429, [0, 0]));
    }
}
