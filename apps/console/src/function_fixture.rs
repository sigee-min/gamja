//! Loopback user router shared by proxy contract and gateway integration tests.
use crate::{
    console_http::ConsoleHttpHandler,
    router::{ConsoleHttpServer, RouterConfig, UserRouterParams, start_user_router},
    user_ops::fixture_user_ops,
};
use auth::Authority;
use gateway_kit::security::SecuritySyncTracker;
use std::{sync::Arc, time::Duration};
use transport::{AgentPool, http_client::HttpClient};

pub async fn start_function_console(
    auth: Arc<Authority>,
    pool: AgentPool,
    public_origin: String,
    region: &str,
    function: String,
    s3: Option<String>,
    http: HttpClient,
) -> model::Result<ConsoleHttpServer> {
    let mut ops = fixture_user_ops(auth.clone(), pool)?;
    ops.endpoints.function = Some(function);
    ops.endpoints.s3 = s3;
    ops.function_http = http;
    start_user_router(UserRouterParams {
        bind: (std::net::Ipv4Addr::LOCALHOST, 0).into(),
        authority: auth.clone(),
        console_http: Arc::new(ConsoleHttpHandler {
            authority: auth,
            containers: None,
            user_catalog: None,
            user_objects: None,
            user_files: None,
            user_usage: None,
            uploads: None,
            user_registry: None,
            registry_region: region.into(),
        }),
        user_ops: Arc::new(ops),
        cfg: RouterConfig {
            public_origin,
            security_sync: Arc::new(SecuritySyncTracker::new(model::time::now_ms(), 120_000)),
        },
        function_region: region.into(),
        drain_timeout: Duration::from_secs(1),
        tls: None,
    })
    .await
}
