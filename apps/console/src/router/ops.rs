use super::{
    AdminRouterState,
    codec::{parse_json, parse_query, run_blocking, run_controller, to_val, validate_segment_id},
};
use crate::{
    ops_proxy::ErasureSummaryReply,
    table_view::{
        HybridSearchReq, MultiVecSearchReq, collect_platform_tables, execute_hybrid_search,
        execute_multivec_search, inspect_platform_table,
    },
};
use contracts::ops::{
    ExternalAuthUpsertReq, IlmPolicy, OidcDiscoveryTestReq, RollupWindow, SnapshotSchedule,
    TenantQuota,
};
use model::{Error, Result};
use std::sync::Arc;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum OpsAction {
    Telemetry,
    Doctor,
    Preflight,
    QuotasList,
    QuotasUpsert,
    IlmList,
    IlmUpsert,
    BackupSchedulesList,
    BackupSchedulesUpsert,
    Erasure,
    AuthConfigGet,
    AuthConfigPut,
    AuthOidcTest,
    AuthScimRotate,
    PlatformTablesList,
    PlatformTableInspect,
    TableHybridSearch,
    TableMultiVecSearch,
}

impl AdminRouterState {
    pub(super) async fn handle_ops_route(
        &self,
        action: OpsAction,
        seg: Option<&str>,
        query: &str,
        body: &[u8],
    ) -> Result<serde_json::Value> {
        use OpsAction::*;
        match action {
            AuthConfigGet => to_val(self.auth_ops.get_config().await?),
            AuthConfigPut => {
                let req: ExternalAuthUpsertReq = parse_json(body)?;
                to_val(self.auth_ops.upsert_config(req).await?)
            }
            AuthOidcTest => {
                let req: OidcDiscoveryTestReq = parse_json(body)?;
                to_val(self.auth_ops.test_oidc_discovery(req).await?)
            }
            AuthScimRotate => to_val(self.auth_ops.rotate_scim_token().await?),
            Telemetry => {
                let params = parse_query(query)?;
                let window = params
                    .get("window")
                    .map(|raw| {
                        <RollupWindow as serde::Deserialize>::deserialize(
                            serde::de::value::StrDeserializer::<serde::de::value::Error>::new(raw),
                        )
                        .map_err(|_| {
                            Error::InvalidArgument("window must be one of 1m, 5m, or 1h".into())
                        })
                    })
                    .transpose()?
                    .unwrap_or_default();
                to_val(run_controller(&self.ops, move |c| c.cluster_telemetry(window)).await?)
            }
            Doctor => to_val(run_controller(&self.ops, |c| c.doctor_report()).await?),
            Preflight => to_val(run_controller(&self.ops, |c| c.preflight_report()).await?),
            QuotasList => {
                let list = run_controller(&self.ops, |c| c.list_tenant_quotas()).await?;
                Ok(serde_json::json!({ "quotas": list }))
            }
            QuotasUpsert => {
                let q: TenantQuota = parse_json(body)?;
                q.validate()?;
                to_val(run_controller(&self.ops, move |c| c.upsert_tenant_quota(&q)).await?)
            }
            IlmList => list_ilm_inventory(&self.ops).await,
            IlmUpsert => {
                let p: IlmPolicy = parse_json(body)?;
                p.validate()?;
                to_val(run_controller(&self.ops, move |c| c.upsert_ilm_policy(&p)).await?)
            }
            BackupSchedulesList => {
                let list = run_controller(&self.ops, |c| c.list_snapshot_schedules()).await?;
                Ok(serde_json::json!({ "schedules": list }))
            }
            BackupSchedulesUpsert => {
                let s: SnapshotSchedule = parse_json(body)?;
                s.validate()?;
                to_val(run_controller(&self.ops, move |c| c.upsert_snapshot_schedule(&s)).await?)
            }
            Erasure => {
                let status = run_controller(&self.ops, |c| c.get_erasure_status()).await?;
                to_val(ErasureSummaryReply::from(status))
            }
            PlatformTablesList => {
                let provider = Arc::clone(self.ops.provider());
                let tables = run_blocking(move || {
                    Ok(collect_platform_tables(
                        provider.agent_pool(),
                        provider.controller_client(),
                    ))
                })
                .await?;
                Ok(serde_json::json!({ "tables": tables }))
            }
            PlatformTableInspect => {
                let name = seg.ok_or(Error::NotFound)?;
                validate_segment_id(name)?;
                let table = name.to_owned();
                let provider = Arc::clone(self.ops.provider());
                let view = run_blocking(move || {
                    inspect_platform_table(
                        provider.agent_pool(),
                        provider.controller_client(),
                        &table,
                    )
                })
                .await?;
                to_val(view)
            }
            TableHybridSearch => {
                let table_name = seg.ok_or(Error::NotFound)?;
                validate_segment_id(table_name)?;
                let table = table_name.to_owned();
                let req: HybridSearchReq = parse_json(body)?;
                let provider = Arc::clone(self.ops.provider());
                let resp = run_blocking(move || {
                    execute_hybrid_search(
                        provider.agent_pool(),
                        provider.controller_client(),
                        &table,
                        req,
                    )
                })
                .await?;
                to_val(resp)
            }
            TableMultiVecSearch => {
                let table_name = seg.ok_or(Error::NotFound)?;
                validate_segment_id(table_name)?;
                let table = table_name.to_owned();
                let req: MultiVecSearchReq = parse_json(body)?;
                let provider = Arc::clone(self.ops.provider());
                let resp = run_blocking(move || {
                    execute_multivec_search(
                        provider.agent_pool(),
                        provider.controller_client(),
                        &table,
                        req,
                    )
                })
                .await?;
                to_val(resp)
            }
        }
    }
}

async fn list_ilm_inventory(
    ops: &Arc<crate::ops_proxy::OpsProxyService>,
) -> Result<serde_json::Value> {
    let (list, profiles, bindings) = run_controller(ops, |c| {
        Ok((
            c.list_ilm_policies()?,
            c.list_storage_profiles()?,
            c.list_bucket_profile_bindings()?,
        ))
    })
    .await?;
    let rf1_profiles: Vec<serde_json::Value> = profiles
        .iter()
        .filter(|p| p.is_explicit_cold_rf1())
        .map(|p| {
            serde_json::json!({
                "profile_id": p.profile_id,
                "revision": p.revision,
                "warning": contracts::ops::COLD_RF1_RISK_STATEMENT,
            })
        })
        .collect();
    Ok(serde_json::json!({
        "policies": list,
        "storage_profiles": profiles,
        "bucket_bindings": bindings,
        "rf1_warnings": rf1_profiles,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ops_proxy::OpsProxyService, provider::ClusterProvider, shared::hooks_client::HooksClient,
    };
    use contracts::controller::ControllerRoute;
    use model::ErrorKind;
    use parking_lot::Mutex;
    use pki::{PeerRole, test_support::TestPki};
    use transport::{
        AgentPool, AgentPoolConfig, ControllerClient, ControllerHttpResponse, MultiplexServices,
        ServerConfig, http_json::encode_status_error_body, start_controller_tls,
    };

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ilm_inventory_propagates_controller_failures_and_serializes_empty_arrays() {
        let pki = TestPki::generate("ilm-test").unwrap();
        let ca = pki.ca_bytes();
        let (cc, ck) = pki.issue_bytes(PeerRole::Controller, "ctrl-1").unwrap();
        let (nc, nk) = pki.issue_bytes(PeerRole::Console, "console-1").unwrap();
        let replies = Arc::new(Mutex::new([(200u16, "[]"); 3]));
        let state = Arc::clone(&replies);
        let srv = start_controller_tls(
            ServerConfig::mtls("127.0.0.1:0".parse().unwrap()),
            MultiplexServices::default().with_controller_api(Arc::new(move |req| {
                let cur = *state.lock();
                Box::pin(async move {
                    let (code, body) = match ControllerRoute::from_path(&req.path) {
                        Some(ControllerRoute::OpsIlmList) => cur[0],
                        Some(ControllerRoute::OpsStorageProfileList) => cur[1],
                        Some(ControllerRoute::OpsStorageProfileBindingsList) => cur[2],
                        _ => (404, "not found"),
                    };
                    let bytes = if code == 200 {
                        body.as_bytes().to_vec()
                    } else {
                        encode_status_error_body(code, body)
                    };
                    ControllerHttpResponse::json(code, bytes)
                })
            })),
            &cc,
            &ck,
            ca,
        )
        .unwrap();
        let url = format!("https://{}", srv.address());
        let ctrl = ControllerClient::connect_mtls(vec![url], ca, &nc, &nk).unwrap();
        let pool = AgentPool::new(vec![], AgentPoolConfig::mtls(ca, &nc, &nk).unwrap()).unwrap();
        let ops = Arc::new(OpsProxyService::new(
            Arc::new(ClusterProvider::new(pool, Some(ctrl.clone()))),
            Some(ctrl.clone()),
            Arc::new(HooksClient::new(Some(ctrl), true).unwrap()),
        ));
        let ok_row = (200, "[]");
        for (name, r, want) in [
            ("empty", [ok_row; 3], None),
            (
                "policies-fail",
                [(500, "policies-boom"), ok_row, ok_row],
                Some((ErrorKind::Backend, 503, "policies-boom")),
            ),
            (
                "profiles-fail",
                [ok_row, (503, "profiles-down"), ok_row],
                Some((ErrorKind::ResourceExhausted, 429, "profiles-down")),
            ),
            (
                "bindings-fail",
                [ok_row, ok_row, (403, "bindings-denied")],
                Some((ErrorKind::Unauthorized, 401, "unauthorized")),
            ),
        ] {
            *replies.lock() = r;
            match (list_ilm_inventory(&ops).await, want) {
                (Ok(v), None) => assert_eq!(
                    serde_json::to_string(&v).unwrap(),
                    r#"{"bucket_bindings":[],"policies":[],"rf1_warnings":[],"storage_profiles":[]}"#,
                    "{name}"
                ),
                (Err(e), Some((kind, status, msg))) => {
                    assert!(
                        e.kind() == kind && e.to_string().contains(msg),
                        "{name}: {e}"
                    );
                    assert_eq!(
                        crate::router::codec::map_error_response(&e).status(),
                        status,
                        "{name}"
                    );
                }
                (got, want) => panic!("{name}: got {got:?}, want {want:?}"),
            }
        }
        srv.shutdown().unwrap();
    }
}
