//! Controller and fail-closed unavailable implementations of the segregated [`OpsBackend`] sub-traits.

use super::ports::{OpsEventsBackend, OpsPolicyBackend, OpsTelemetryBackend};

use super::ErasureSummaryReply;
use crate::shared::controller_unavailable;
use contracts::{
    events::OutboxEventRecord,
    ops::{
        ClusterTelemetrySummary, DoctorReport, IlmPolicy, PreflightReport, RollupWindow,
        SnapshotSchedule, TenantQuota,
    },
};
use model::Result;
#[cfg(test)]
use std::sync::Arc;
use transport::ControllerClient;

/// Controller-backed ops strategy forwarding control-plane ops to `ControllerClient`.
pub struct ControllerOpsBackend {
    controller: ControllerClient,
}

impl ControllerOpsBackend {
    pub fn new(controller: ControllerClient) -> Self {
        Self { controller }
    }
}

impl OpsPolicyBackend for ControllerOpsBackend {
    fn list_quotas(&self) -> Result<Vec<TenantQuota>> {
        self.controller.list_tenant_quotas()
    }

    fn upsert_quota(&self, quota: TenantQuota) -> Result<TenantQuota> {
        self.controller.upsert_tenant_quota(&quota)
    }

    fn list_ilm(&self) -> Result<Vec<IlmPolicy>> {
        self.controller.list_ilm_policies()
    }

    fn upsert_ilm(&self, policy: IlmPolicy) -> Result<IlmPolicy> {
        self.controller.upsert_ilm_policy(&policy)
    }

    fn list_backup_schedules(&self) -> Result<Vec<SnapshotSchedule>> {
        self.controller.list_snapshot_schedules()
    }

    fn upsert_backup_schedule(&self, schedule: SnapshotSchedule) -> Result<SnapshotSchedule> {
        self.controller.upsert_snapshot_schedule(&schedule)
    }
}

impl OpsEventsBackend for ControllerOpsBackend {
    fn list_outbox(&self, since_seq: u64, limit: usize) -> Result<Vec<OutboxEventRecord>> {
        self.controller.list_outbox_events(since_seq, limit)
    }
}

impl OpsTelemetryBackend for ControllerOpsBackend {
    fn telemetry(&self, window: RollupWindow) -> Result<ClusterTelemetrySummary> {
        self.controller.cluster_telemetry(window)
    }

    fn doctor(&self) -> Result<DoctorReport> {
        self.controller.doctor_report()
    }

    fn preflight(&self) -> Result<PreflightReport> {
        self.controller.preflight_report()
    }

    fn erasure_summary(&self) -> Result<ErasureSummaryReply> {
        self.controller.get_erasure_status().map(Into::into)
    }
}

/// Fail-closed ops backend used when no cluster controller is configured.
pub struct UnavailableOpsBackend;

impl OpsPolicyBackend for UnavailableOpsBackend {
    fn list_quotas(&self) -> Result<Vec<TenantQuota>> {
        Err(controller_unavailable())
    }

    fn upsert_quota(&self, _quota: TenantQuota) -> Result<TenantQuota> {
        Err(controller_unavailable())
    }

    fn list_ilm(&self) -> Result<Vec<IlmPolicy>> {
        Err(controller_unavailable())
    }

    fn upsert_ilm(&self, _policy: IlmPolicy) -> Result<IlmPolicy> {
        Err(controller_unavailable())
    }

    fn list_backup_schedules(&self) -> Result<Vec<SnapshotSchedule>> {
        Err(controller_unavailable())
    }

    fn upsert_backup_schedule(&self, _schedule: SnapshotSchedule) -> Result<SnapshotSchedule> {
        Err(controller_unavailable())
    }
}

impl OpsEventsBackend for UnavailableOpsBackend {
    fn list_outbox(&self, _since_seq: u64, _limit: usize) -> Result<Vec<OutboxEventRecord>> {
        Err(controller_unavailable())
    }
}

impl OpsTelemetryBackend for UnavailableOpsBackend {
    fn telemetry(&self, _window: RollupWindow) -> Result<ClusterTelemetrySummary> {
        Err(controller_unavailable())
    }

    fn doctor(&self) -> Result<DoctorReport> {
        Err(controller_unavailable())
    }

    fn preflight(&self) -> Result<PreflightReport> {
        Err(controller_unavailable())
    }

    fn erasure_summary(&self) -> Result<ErasureSummaryReply> {
        Err(controller_unavailable())
    }
}

#[cfg(test)]
#[derive(Default)]
struct InMemoryOpsState {
    outbox: std::collections::VecDeque<OutboxEventRecord>,
    quotas: std::collections::BTreeMap<String, TenantQuota>,
    ilm: std::collections::BTreeMap<String, IlmPolicy>,
    schedules: std::collections::BTreeMap<String, SnapshotSchedule>,
}

/// Test-only in-memory policy and event store.
#[cfg(test)]
#[derive(Default)]
pub struct InMemoryOpsBackend {
    state: parking_lot::Mutex<InMemoryOpsState>,
}

#[cfg(test)]
impl OpsPolicyBackend for InMemoryOpsBackend {
    fn list_quotas(&self) -> Result<Vec<TenantQuota>> {
        Ok(self.state.lock().quotas.values().cloned().collect())
    }

    fn upsert_quota(&self, quota: TenantQuota) -> Result<TenantQuota> {
        self.state
            .lock()
            .quotas
            .insert(quota.tenant_id.clone(), quota.clone());
        Ok(quota)
    }

    fn list_ilm(&self) -> Result<Vec<IlmPolicy>> {
        Ok(self.state.lock().ilm.values().cloned().collect())
    }

    fn upsert_ilm(&self, policy: IlmPolicy) -> Result<IlmPolicy> {
        self.state
            .lock()
            .ilm
            .insert(policy.policy_id.clone(), policy.clone());
        Ok(policy)
    }

    fn list_backup_schedules(&self) -> Result<Vec<SnapshotSchedule>> {
        Ok(self.state.lock().schedules.values().cloned().collect())
    }

    fn upsert_backup_schedule(&self, schedule: SnapshotSchedule) -> Result<SnapshotSchedule> {
        self.state
            .lock()
            .schedules
            .insert(schedule.schedule_id.clone(), schedule.clone());
        Ok(schedule)
    }
}

#[cfg(test)]
impl OpsEventsBackend for InMemoryOpsBackend {
    fn list_outbox(&self, since_seq: u64, limit: usize) -> Result<Vec<OutboxEventRecord>> {
        let guard = self.state.lock();
        Ok(guard
            .outbox
            .iter()
            .filter(|rec| rec.seq > since_seq)
            .take(limit)
            .cloned()
            .collect())
    }
}

#[cfg(test)]
impl OpsTelemetryBackend for InMemoryOpsBackend {
    fn telemetry(&self, _window: RollupWindow) -> Result<ClusterTelemetrySummary> {
        Err(controller_unavailable())
    }

    fn doctor(&self) -> Result<DoctorReport> {
        Err(controller_unavailable())
    }

    fn preflight(&self) -> Result<PreflightReport> {
        Err(controller_unavailable())
    }

    fn erasure_summary(&self) -> Result<ErasureSummaryReply> {
        Err(controller_unavailable())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ops_proxy::OpsProxyService,
        provider::ClusterProvider,
        shared::{error_mapper::ConsoleErrorMapper, hooks_client::HooksClient},
    };
    use http::StatusCode;
    use std::net::{Ipv4Addr, SocketAddr};
    use transport::{AgentEndpoint, AgentPool};

    fn test_provider() -> Arc<ClusterProvider> {
        let lo = SocketAddr::from((Ipv4Addr::LOCALHOST, 7000));
        let pool = AgentPool::direct(
            AgentEndpoint::direct(lo),
            crate::test_mtls::get().pool_cfg(),
        )
        .unwrap();
        Arc::new(ClusterProvider::new(pool, None))
    }

    #[test]
    fn controller_diagnostics_preserve_reports_and_typed_errors() -> Result<()> {
        use serde_json::{json, to_value};
        use std::sync::atomic::{AtomicBool, Ordering};
        use transport::{
            ControllerHandler, ControllerHttpResponse, MultiplexServices, ServerConfig,
            start_controller_tls,
        };

        let telemetry = ClusterTelemetrySummary {
            window: RollupWindow::FiveMin,
            p99_ms: 3.5,
            ..Default::default()
        };
        let expected = to_value(&telemetry).unwrap();
        let failing = Arc::new(AtomicBool::new(false));
        let failure = Arc::clone(&failing);
        let handler: Arc<ControllerHandler> = Arc::new(move |req| {
            let failed = failure.load(Ordering::SeqCst);
            let telemetry = telemetry.clone();
            Box::pin(async move {
                let report = match (failed, req.path.as_str()) {
                    (false, "/v1/ctrl/ops/telemetry") => json!(telemetry),
                    (false, "/v1/ctrl/ops/doctor") => json!({
                        "generated_at_ms":0, "overall":"fail", "passed":0, "warned":0,
                        "failed":1, "checks":[{"id":"disk","category":"storage",
                        "status":"fail","summary":"offline"}]
                    }),
                    (false, "/v1/ctrl/ops/preflight") => json!({
                        "generated_at_ms":0, "ready":false, "checks":[]
                    }),
                    (false, "/v1/ctrl/erasure-status") => json!({
                        "policy":"auto", "healthy_nodes":0, "active_policy_id":"p0",
                        "resolution":{"tier1_replicas":0, "single_node_disk_ec":false,
                                      "next_upgrade_hint":""}
                    }),
                    (true, "/v1/ctrl/ops/preflight") => json!({"ready":"true"}),
                    (true, "/v1/ctrl/erasure-status") => json!(null),
                    (_, path) => {
                        let status = if path == "/v1/ctrl/ops/doctor" {
                            403
                        } else {
                            503
                        };
                        return ControllerHttpResponse::json(
                            status,
                            transport::http_json::encode_status_error_body(status, "unavailable"),
                        );
                    }
                };
                ControllerHttpResponse::json(200, serde_json::to_vec(&report).unwrap())
            })
        });
        let mtls = crate::test_mtls::get();
        let server = start_controller_tls(
            ServerConfig::mtls((Ipv4Addr::LOCALHOST, 0).into()),
            MultiplexServices::default().with_controller_api(handler),
            &mtls.srv_cert,
            &mtls.srv_key,
            &mtls.ca,
        )?;
        let client = ControllerClient::connect_mtls(
            vec![format!("https://{}", server.address())],
            &mtls.ca,
            &mtls.cli_cert,
            &mtls.cli_key,
        )?;
        let ops = ControllerOpsBackend::new(client);
        assert_eq!(
            to_value(ops.telemetry(RollupWindow::FiveMin)?).unwrap(),
            expected
        );
        assert_eq!(ops.doctor()?.checks[0].summary, "offline");
        assert_eq!(
            to_value(ops.preflight()?).unwrap(),
            json!({"generated_at_ms":0,"ready":false,"checks":[]})
        );
        assert_eq!(
            to_value(ops.erasure_summary()?).unwrap(),
            json!({
                "policy":"auto", "healthy_nodes":0, "active_policy_id":"p0",
                "parity_layout":"0 replicas (no parity)", "node_tolerance":0,
                "resolution":{"tier1_replicas":0,"single_node_disk_ec":false,"next_upgrade_hint":""}
            })
        );

        failing.store(true, Ordering::SeqCst);
        assert!(matches!(ops.preflight(), Err(model::Error::Corruption(_))));
        assert!(matches!(
            ops.erasure_summary(),
            Err(model::Error::Corruption(_))
        ));
        assert!(matches!(ops.doctor(), Err(model::Error::Unauthorized)));
        assert!(matches!(
            ops.telemetry(RollupWindow::FiveMin),
            Err(model::Error::ResourceExhausted(_))
        ));
        server.shutdown()
    }

    #[tokio::test]
    async fn ops_proxy_without_controller_fails_closed_with_503() -> Result<()> {
        let hooks = Arc::new(HooksClient::new(None, true)?);
        let svc = OpsProxyService::new(test_provider(), None, Arc::clone(&hooks));
        let is_503 = |e: model::Error| {
            ConsoleErrorMapper::to_response(&e).status() == StatusCode::SERVICE_UNAVAILABLE
        };
        let quota: TenantQuota = serde_json::from_str(
            r#"{"tenant_id":"bucket-a","soft_bytes":1000,"hard_bytes":2000,"max_iops":100,"max_bandwidth_bps":1000,"warn_at_pct":80}"#,
        )
        .unwrap();
        let ilm: IlmPolicy = serde_json::from_str(
            r#"{"policy_id":"ilm-1","dataset":"bucket-a","rules":[{"id":"r1","prefix":"logs/","action":{"action":"expire","after_days":7},"enabled":true}],"updated_at_ms":1}"#,
        )
        .unwrap();
        let sched: SnapshotSchedule = serde_json::from_str(
            r#"{"schedule_id":"sched-1","dataset":"bucket-a","interval_secs":3600,"keep_last":7,"max_age_secs":604800,"enabled":true}"#,
        )
        .unwrap();

        assert!(is_503(svc.list_quotas().unwrap_err()));
        assert!(is_503(svc.upsert_quota(quota.clone()).unwrap_err()));
        assert!(is_503(svc.list_ilm().unwrap_err()));
        assert!(is_503(svc.upsert_ilm(ilm.clone()).unwrap_err()));
        assert!(is_503(svc.list_backup_schedules().unwrap_err()));
        assert!(is_503(
            svc.upsert_backup_schedule(sched.clone()).unwrap_err()
        ));
        assert!(is_503(svc.list_outbox(0, 10).unwrap_err()));
        assert!(is_503(svc.hooks().list_hooks().unwrap_err()));
        assert!(is_503(
            svc.hooks().list_hook_dlq(Default::default()).unwrap_err()
        ));

        // Test-only InMemoryOpsBackend round-trips cleanly when wired explicitly.
        let mem = Arc::new(InMemoryOpsBackend::default());
        let mem_svc = OpsProxyService::with_backend(test_provider(), hooks, mem);
        mem_svc.upsert_quota(quota)?;
        mem_svc.upsert_ilm(ilm)?;
        mem_svc.upsert_backup_schedule(sched)?;
        assert_eq!(mem_svc.list_quotas()?.len(), 1);
        assert_eq!(mem_svc.list_ilm()?.len(), 1);
        assert_eq!(mem_svc.list_backup_schedules()?.len(), 1);
        assert!(mem_svc.list_outbox(0, 10)?.is_empty());
        Ok(())
    }
}
