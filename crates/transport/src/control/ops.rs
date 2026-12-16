#![forbid(unsafe_code)]
//! Events, hooks, telemetry, doctor/preflight, quota, ILM, backup, and upgrade
//! JSON-over-mTLS client methods and DTOs for `gamja-controller:7443`.

use crate::control::ControllerClient;
use contracts::{
    events::{
        CloudEvent, HookConfig, HookDeliveryRecord, HookDlqPage, HookDlqQuery, HookUpsertRequest,
        OutboxEventRecord, OutboxReplayRequest,
    },
    ops::{
        ClusterTelemetrySummary, ControllerExternalAuthUpsertReq, DoctorReport, ExternalAuthConfig,
        ExternalAuthRuntimeConfig, IlmPolicy, PreflightReport, RollupWindow, ScimRotateTokenResp,
        SnapshotSchedule, TenantQuota, TopologyPlanReport, UpgradePlanReport, UpgradeVerifyReport,
    },
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};

const MAX_OUTBOX_LIST_LIMIT: usize = 4096;

/// Paginated request for `POST /v1/ctrl/events/outbox`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutboxListRequest {
    #[serde(default)]
    pub since_seq: u64,
    #[serde(default = "default_outbox_limit")]
    pub limit: usize,
    /// Select the newest matching records. Results always ascend by sequence.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub newest: bool,
}

const fn default_outbox_limit() -> usize {
    128
}

impl Default for OutboxListRequest {
    fn default() -> Self {
        Self {
            since_seq: 0,
            limit: default_outbox_limit(),
            newest: false,
        }
    }
}

impl OutboxListRequest {
    pub fn validate(&self) -> Result<()> {
        if self.limit == 0 || self.limit > MAX_OUTBOX_LIST_LIMIT {
            return Err(Error::InvalidArgument(
                "outbox list limit must be within 1..=4096".into(),
            ));
        }
        Ok(())
    }
}

/// Selector for `POST /v1/ctrl/hooks/delete`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HookIdRequest {
    pub hook_id: String,
}

impl HookIdRequest {
    pub fn validate(&self) -> Result<()> {
        if self.hook_id.is_empty()
            || self.hook_id.len() > contracts::validation::MAX_IDENTIFIER_BYTES
        {
            return Err(Error::InvalidArgument("invalid hook_id".into()));
        }
        Ok(())
    }
}

/// Saved registration and optional event for `POST /v1/ctrl/hooks/test`.
#[derive(Debug, Serialize, Deserialize)]
pub struct HookTestRequest {
    pub hook_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event: Option<CloudEvent>,
}

/// Selector for `POST /v1/ctrl/hooks/dlq/replay`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HookDlqReplayRequest {
    pub entry_id: String,
}

impl HookDlqReplayRequest {
    pub fn validate(&self) -> Result<()> {
        contracts::events::validate_hook_dlq_entry_id(&self.entry_id)
    }
}

/// Window selector for `POST /v1/ctrl/ops/telemetry`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelemetryQueryRequest {
    #[serde(default)]
    pub window: RollupWindow,
}

/// Target version selector for upgrade planning and verification RPCs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpgradeTargetRequest {
    pub target_version: String,
}

/// Persisted per-node scrub IOPS runtime limit stored in controller `OPS_STATE`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScrubIopsLimitRecord {
    pub target_node_id: String,
    pub iops_limit: u32,
    pub updated_at_ms: u64,
}

/// Persisted rebalance throttle bandwidth limit stored in controller `OPS_STATE`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RebalanceThrottleRecord {
    pub target: String,
    pub mbps: u32,
    pub updated_at_ms: u64,
}

/// Runtime operational limits persisted by `gamja-controller` (`POST /v1/ctrl/ops/runtime-limits`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeLimitsReply {
    #[serde(default)]
    pub scrub_iops_limits: Vec<ScrubIopsLimitRecord>,
    #[serde(default)]
    pub rebalance_throttles: Vec<RebalanceThrottleRecord>,
}

impl UpgradeTargetRequest {
    pub fn validate(&self) -> Result<()> {
        if self.target_version.is_empty() || self.target_version.len() > 64 {
            return Err(Error::InvalidArgument("invalid target_version".into()));
        }
        Ok(())
    }
}

impl ControllerClient {
    pub fn list_outbox_events(
        &self,
        since_seq: u64,
        limit: usize,
    ) -> Result<Vec<OutboxEventRecord>> {
        self.query_outbox(OutboxListRequest {
            since_seq,
            limit,
            newest: false,
        })
    }

    /// Read up to `limit` newest retained records in ascending sequence order.
    pub fn list_newest_outbox_events(&self, limit: usize) -> Result<Vec<OutboxEventRecord>> {
        self.query_outbox(OutboxListRequest {
            limit,
            newest: true,
            ..Default::default()
        })
    }

    /// Read only the latest committed outbox sequence number (`0` when empty).
    ///
    /// Uses the exact `newest=true, since_seq=0, limit=1` query authorized on
    /// `/v1/ctrl/events/outbox` for registered `PeerRole::Autopilot` peers.
    /// Ongoing event subscription (`list_outbox_events` / `After` polling) and
    /// broader outbox reads remain unauthorized for Autopilot peers.
    pub fn latest_outbox_seq(&self) -> Result<u64> {
        let req = OutboxListRequest {
            since_seq: 0,
            limit: 1,
            newest: true,
        };
        req.validate()?;
        self.query_json("/v1/ctrl/events/outbox", &req, None)
    }

    fn query_outbox(&self, req: OutboxListRequest) -> Result<Vec<OutboxEventRecord>> {
        req.validate()?;
        self.query_json("/v1/ctrl/events/outbox", &req, None)
    }

    pub fn replay_outbox(&self, request: &OutboxReplayRequest) -> Result<Vec<OutboxEventRecord>> {
        request.validate()?;
        self.post_json("/v1/ctrl/events/replay", request, None)
    }

    /// Persist a data-plane or security-shield `CloudEvent` into Controller `OUTBOX_EVENTS_TABLE`
    /// so SSE subscribers and registered tenant/admin webhooks fire end-to-end.
    pub fn ingest_outbox_event(&self, event: &CloudEvent) -> Result<OutboxEventRecord> {
        event.validate()?;
        self.post_json(contracts::events::OUTBOX_INGEST_PATH, event, None)
    }

    pub fn list_hooks(&self) -> Result<Vec<HookConfig>> {
        self.query_json("/v1/ctrl/hooks/list", &serde_json::json!({}), None)
    }

    pub fn upsert_hook(&self, request: &HookUpsertRequest) -> Result<HookConfig> {
        self.upsert_hook_with_loopback(request, false)
    }

    pub fn upsert_hook_with_loopback(
        &self,
        request: &HookUpsertRequest,
        allow_loopback: bool,
    ) -> Result<HookConfig> {
        request.validate_with_loopback(allow_loopback)?;
        self.post_json("/v1/ctrl/hooks/upsert", request, None)
    }

    pub fn delete_hook(&self, hook_id: &str) -> Result<()> {
        let req = HookIdRequest {
            hook_id: hook_id.to_owned(),
        };
        req.validate()?;
        let _: serde_json::Value = self.post_json("/v1/ctrl/hooks/delete", &req, None)?;
        Ok(())
    }

    pub fn list_hook_dlq(&self, query: HookDlqQuery) -> Result<HookDlqPage> {
        self.query_json("/v1/ctrl/hooks/dlq/list", &query, None)
    }

    pub fn replay_hook_dlq(&self, entry_id: &str) -> Result<HookDeliveryRecord> {
        let req = HookDlqReplayRequest {
            entry_id: entry_id.to_owned(),
        };
        req.validate()?;
        self.post_json("/v1/ctrl/hooks/dlq/replay", &req, None)
    }

    pub fn test_hook(&self, hook_id: &str) -> Result<HookDeliveryRecord> {
        self.test_hook_with_event(hook_id, None)
    }

    pub fn test_hook_with_event(
        &self,
        hook_id: &str,
        event: Option<CloudEvent>,
    ) -> Result<HookDeliveryRecord> {
        let id = HookIdRequest {
            hook_id: hook_id.to_owned(),
        };
        id.validate()?;
        let req = HookTestRequest {
            hook_id: id.hook_id,
            event,
        };
        self.post_json("/v1/ctrl/hooks/test", &req, None)
    }

    pub fn cluster_telemetry(&self, window: RollupWindow) -> Result<ClusterTelemetrySummary> {
        let req = TelemetryQueryRequest { window };
        self.query_json("/v1/ctrl/ops/telemetry", &req, None)
    }

    pub fn doctor_report(&self) -> Result<DoctorReport> {
        self.query_json("/v1/ctrl/ops/doctor", &serde_json::json!({}), None)
    }

    pub fn preflight_report(&self) -> Result<PreflightReport> {
        self.query_json("/v1/ctrl/ops/preflight", &serde_json::json!({}), None)
    }

    pub fn upsert_tenant_quota(&self, quota: &TenantQuota) -> Result<TenantQuota> {
        quota.validate()?;
        self.post_json("/v1/ctrl/ops/quotas/upsert", quota, None)
    }

    pub fn list_tenant_quotas(&self) -> Result<Vec<TenantQuota>> {
        self.query_json("/v1/ctrl/ops/quotas/list", &serde_json::json!({}), None)
    }

    pub fn upsert_ilm_policy(&self, policy: &IlmPolicy) -> Result<IlmPolicy> {
        policy.validate()?;
        self.post_json("/v1/ctrl/ops/ilm/upsert", policy, None)
    }

    pub fn list_ilm_policies(&self) -> Result<Vec<IlmPolicy>> {
        self.query_json("/v1/ctrl/ops/ilm/list", &serde_json::json!({}), None)
    }

    pub fn upsert_snapshot_schedule(
        &self,
        schedule: &SnapshotSchedule,
    ) -> Result<SnapshotSchedule> {
        schedule.validate()?;
        self.post_json("/v1/ctrl/ops/backups/schedule/upsert", schedule, None)
    }

    pub fn list_snapshot_schedules(&self) -> Result<Vec<SnapshotSchedule>> {
        self.query_json(
            "/v1/ctrl/ops/backups/schedule/list",
            &serde_json::json!({}),
            None,
        )
    }

    pub fn upgrade_plan(&self, target_version: &str) -> Result<UpgradePlanReport> {
        let req = UpgradeTargetRequest {
            target_version: target_version.to_owned(),
        };
        req.validate()?;
        self.query_json("/v1/ctrl/ops/upgrade/plan", &req, None)
    }

    pub fn upgrade_verify(&self, target_version: &str) -> Result<UpgradeVerifyReport> {
        let req = UpgradeTargetRequest {
            target_version: target_version.to_owned(),
        };
        req.validate()?;
        self.post_json("/v1/ctrl/ops/upgrade/verify", &req, None)
    }

    pub fn topology_plan(&self) -> Result<TopologyPlanReport> {
        self.query_json("/v1/ctrl/ops/topology/plan", &serde_json::json!({}), None)
    }

    pub fn get_external_auth(&self) -> Result<ExternalAuthConfig> {
        self.query_json("/v1/ctrl/ops/auth/get", &serde_json::json!({}), None)
    }

    pub fn get_external_auth_runtime(&self) -> Result<ExternalAuthRuntimeConfig> {
        self.query_json("/v1/ctrl/ops/auth/runtime", &serde_json::json!({}), None)
    }

    pub fn upsert_external_auth(
        &self,
        request: &ControllerExternalAuthUpsertReq,
    ) -> Result<ExternalAuthConfig> {
        request.validate()?;
        self.post_json("/v1/ctrl/ops/auth/upsert", request, None)
    }

    pub fn rotate_scim_token(&self) -> Result<ScimRotateTokenResp> {
        self.post_json(
            "/v1/ctrl/ops/auth/scim/rotate",
            &serde_json::json!({}),
            None,
        )
    }

    pub fn get_runtime_limits(&self) -> Result<RuntimeLimitsReply> {
        self.query_json("/v1/ctrl/ops/runtime-limits", &serde_json::json!({}), None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outbox_list_defaults_to_forward_pagination_on_the_wire() {
        let old_request = serde_json::json!({"since_seq": 12, "limit": 16});
        let request: OutboxListRequest = serde_json::from_value(old_request.clone()).unwrap();
        assert!(!request.newest);
        assert_eq!(serde_json::to_value(request).unwrap(), old_request);
    }

    #[test]
    fn control_ops_request_validation() {
        assert!(OutboxListRequest::default().validate().is_ok());
        assert!(
            OutboxListRequest {
                since_seq: 0,
                limit: 0,
                newest: true,
            }
            .validate()
            .is_err()
        );
        assert!(
            OutboxListRequest {
                since_seq: 0,
                limit: 5000,
                newest: false,
            }
            .validate()
            .is_err()
        );
        assert!(HookIdRequest { hook_id: "".into() }.validate().is_err());
        assert!(
            HookIdRequest {
                hook_id: "slack-1".into()
            }
            .validate()
            .is_ok()
        );
        assert!(
            HookDlqReplayRequest {
                entry_id: "dlq-1".into()
            }
            .validate()
            .is_ok()
        );
        assert!(
            UpgradeTargetRequest {
                target_version: "0.2.0".into()
            }
            .validate()
            .is_ok()
        );
        assert!(
            UpgradeTargetRequest {
                target_version: "".into()
            }
            .validate()
            .is_err()
        );
    }

    #[test]
    fn latest_outbox_seq_sends_exact_request_and_never_coerces_errors_to_zero() -> Result<()> {
        use crate::{
            ControllerHandler, ControllerHttpResponse, MultiplexServices, ServerConfig, http_json,
            start_controller_tls, tests::mtls_pair,
        };
        use parking_lot::Mutex;
        use pki::PeerRole;
        use std::{
            collections::VecDeque,
            net::{Ipv4Addr, SocketAddr},
            sync::Arc,
        };

        let replies = Arc::new(Mutex::new(VecDeque::from([
            ControllerHttpResponse::json(200, b"0".to_vec()),
            ControllerHttpResponse::json(200, b"42".to_vec()),
            ControllerHttpResponse::json(403, http_json::encode_status_error_body(403, "denied")),
            ControllerHttpResponse::json(
                503,
                http_json::encode_status_error_body(503, "unavailable"),
            ),
            ControllerHttpResponse::json(200, b"[]".to_vec()),
            ControllerHttpResponse::json(200, b"null".to_vec()),
            ControllerHttpResponse::json(200, br#"{"seq":7}"#.to_vec()),
        ])));
        let seen = Arc::new(Mutex::new(Vec::<serde_json::Value>::new()));
        let (r_h, s_h) = (Arc::clone(&replies), Arc::clone(&seen));
        let handler: Arc<ControllerHandler> = Arc::new(move |req| {
            assert_eq!(req.path, "/v1/ctrl/events/outbox");
            s_h.lock()
                .push(serde_json::from_slice(&req.body).expect("valid JSON request"));
            let resp = r_h.lock().pop_front().expect("queued response");
            Box::pin(async move { resp })
        });
        let tls = mtls_pair("outbox-seq", PeerRole::Controller, PeerRole::Autopilot)?;
        let srv = start_controller_tls(
            ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
            MultiplexServices::default().with_controller_api(handler),
            &tls.srv_cert,
            &tls.srv_key,
            &tls.ca_pem,
        )?;
        let client = ControllerClient::connect_mtls(
            vec![format!("https://{}", srv.address())],
            &tls.ca_pem,
            &tls.cli_cert,
            &tls.cli_key,
        )?;

        assert_eq!(client.latest_outbox_seq()?, 0);
        assert_eq!(client.latest_outbox_seq()?, 42);
        assert!(matches!(
            client.latest_outbox_seq(),
            Err(Error::Unauthorized)
        ));
        assert!(client.latest_outbox_seq().is_err());
        assert!(matches!(
            client.latest_outbox_seq(),
            Err(Error::Corruption(_))
        ));
        assert!(matches!(
            client.latest_outbox_seq(),
            Err(Error::Corruption(_))
        ));
        assert!(matches!(
            client.latest_outbox_seq(),
            Err(Error::Corruption(_))
        ));

        let expected = serde_json::json!({"since_seq": 0, "limit": 1, "newest": true});
        assert_eq!(seen.lock().len(), 7);
        assert!(seen.lock().iter().all(|req| req == &expected));
        srv.shutdown()
    }
}
