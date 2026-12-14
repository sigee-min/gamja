//! Cold-start fixture for the authority-backed gateway entry points.

use super::{ClusterTestPki, SignedCall, h2_send, signed_h2_request};
use crate::{BaseConfig, http::ClusterTlsSlot};
use auth::{Authority, static_key::CreateStaticKeyRequest};
use contracts::iam_actions::{dynamodb, ecr, lambda, sqs};
use contracts::table::{PlatformTableClient, platform_specs::auth_sessions_spec};
use contracts::test_support::MemTable;
use http::{Response, StatusCode};
use model::{Error, Result};
use pki::PeerRole;
use std::{
    future::Future,
    io,
    net::{Ipv4Addr, SocketAddr, TcpListener},
    path::Path,
    sync::Arc,
    time::Duration,
};
use tokio::{net::TcpStream, sync::Notify, time::timeout};
use transport::{
    BootstrapSettings, MultiplexServices, ServerConfig, TableServices,
    bootstrap::write_pki_files_atomic,
    http_client::{HttpClient, HttpRequest, HttpResponse},
    start_multiplex_tls,
};

const LOOPBACK: (Ipv4Addr, u16) = (Ipv4Addr::LOCALHOST, 0);
const START_TIMEOUT: Duration = Duration::from_secs(15);
const ORIGIN: &str = "http://127.0.0.1";
const ADMIN_PASSWORD: &str = "Gateway-Startup-Test-Admin-1234!";

/// Client for the configured listener addresses and an authority-issued test credential.
pub struct StartedGateway {
    pub protocol_addr: SocketAddr,
    probes: SocketAddr,
    edge: ClusterTlsSlot,
    credential: auth::static_key::StaticKeyCreated,
}

impl StartedGateway {
    pub async fn signed_request(&self, call: &SignedCall<'_>) -> Response<bytes::Bytes> {
        let req = signed_h2_request(
            self.protocol_addr.port(),
            &self.credential.access_key,
            self.credential.secret_access_key.expose_secret(),
            call,
        );
        h2_send(&self.edge, self.protocol_addr, req).await
    }

    pub async fn assert_plane_admissions(&self) -> Result<()> {
        let client = HttpClient::new(Default::default()).map_err(Error::backend)?;
        let response = probe(&client, self.probes, "/metrics").await?;
        assert_eq!(response.status, StatusCode::OK);
        let body = response.text().map_err(Error::backend)?;
        for (plane, count) in [("preauth", 2), ("control", 1), ("data", 1)] {
            let metric = format!("gamja_gateway_plane_admitted_total{{plane=\"{plane}\"}} {count}");
            assert!(
                body.lines().any(|line| line == metric),
                "missing {metric} in:\n{body}"
            );
        }
        Ok(())
    }
}

/// Drive the gateway's normal start future against a direct mTLS agent while Console has
/// yet to commit the master record. Each caller supplies its production entry point and
/// verifies the gateway's protocol before shutting down the returned handle.
pub async fn assert_delayed_master_startup<N, Start, Verify>(
    role: PeerRole,
    tls_dir: &Path,
    services: MultiplexServices,
    start: impl FnOnce(TestBinds) -> Start,
    verify: impl FnOnce(N, StartedGateway) -> Verify,
) -> Result<()>
where
    Start: Future<Output = Result<N>>,
    Verify: Future<Output = Result<()>>,
{
    let pki = ClusterTestPki::new();
    let (agent_cert, agent_key) = pki.leaf(PeerRole::Agent, "readiness-agent");
    let (cert, key) = pki.leaf(role, "readiness-gateway");
    write_pki_files_atomic(
        tls_dir,
        pki.ca_pem().as_bytes(),
        cert.as_bytes(),
        key.as_bytes(),
    )?;

    let mem = Arc::new(MemTable::new());
    let tables = PlatformTableClient::from_unified(Arc::clone(&mem));
    let sessions_id = tables.ensure_table(&auth_sessions_spec())?;
    let missing = Arc::new(Notify::new());
    let observed = missing.clone();
    let table = contracts::test_support::HookedTable::new(mem.clone()).on_get(move |port, req| {
        let response = port.get_item(req)?;
        // Before Console starts, the first auth sessions read is for the master.
        if req.table_id == sessions_id && response.item.is_none() {
            observed.notify_one();
        }
        Ok(response)
    });
    let mut table_services = TableServices::new(Arc::new(table));
    table_services.directory = Some(mem.clone());
    table_services.platform_ensure = Some(mem);
    let agent = start_multiplex_tls(
        ServerConfig::mtls(SocketAddr::from(LOOPBACK)),
        services.with_table(table_services),
        agent_cert.as_bytes(),
        agent_key.as_bytes(),
        pki.ca_pem().as_bytes(),
    )?;
    let (cert, key) = pki.leaf(PeerRole::Console, "readiness-console");
    let console = transport::AgentPool::direct(
        transport::AgentEndpoint::direct(agent.address()),
        transport::AgentPoolConfig::mtls(pki.ca_pem().as_bytes(), cert.as_bytes(), key.as_bytes())?,
    )?;

    // Hold both reservations until both addresses are known, then hand them to Node::start.
    let protocol = TcpListener::bind(LOOPBACK)?;
    let probes = TcpListener::bind(LOOPBACK)?;
    let protocol_addr = protocol.local_addr()?;
    let probe_addr = probes.local_addr()?;
    let binds = TestBinds {
        protocol_addr,
        probe_addr,
        bootstrap: BootstrapSettings {
            agent_addr: Some(agent.address().to_string()),
            tls_dir: Some(tls_dir.to_path_buf()),
            ..BootstrapSettings::default()
        },
    };
    drop((protocol, probes));

    let probes = HttpClient::new(Default::default()).map_err(Error::backend)?;
    let mut startup = Box::pin(start(binds));
    let cold = async {
        missing.notified().await;
        assert_eq!(
            probe(&probes, probe_addr, "/livez").await?.status,
            StatusCode::OK,
            "{role:?} liveness before commit"
        );
        assert_eq!(
            probe(&probes, probe_addr, "/readyz").await?.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{role:?} readiness before commit"
        );
        let connection = TcpStream::connect(protocol_addr).await;
        assert!(
            matches!(connection, Err(ref err) if err.kind() == io::ErrorKind::ConnectionRefused),
            "{role:?} accepted a connection on {protocol_addr} before commit: {connection:?}"
        );
        Ok::<_, Error>(())
    };
    tokio::select! {
        biased;
        result = &mut startup => match result {
            Ok(_) => panic!("{role:?} completed startup before the master commit"),
            Err(err) => panic!("{role:?} exited before the master commit: {err}"),
        },
        result = timeout(START_TIMEOUT, cold) => {
            result.map_err(|err| Error::backend_message(format!("{role:?} did not reach the cold startup assertions: {err}")))??;
        }
    }

    let mut config = auth::Config::new(ORIGIN)?;
    config.network.allow_insecure_loopback = true;
    config.providers.bootstrap_admin_password = Some(ADMIN_PASSWORD.to_owned().into());
    let authority = Authority::new(console.platform_tables(), config).await?;
    let credential = authority
        .create_static_key_as_root(CreateStaticKeyRequest {
            name: "gateway-startup".into(),
            description: String::new(),
            namespace: Some("root".into()),
            role_arn: None,
            policy_json: Some(
                serde_json::json!({
                    "Version": "2012-10-17",
                    "Statement": [{
                        "Effect": "Allow",
                        "Action": [
                            dynamodb::LIST_TABLES,
                            dynamodb::GET_ITEM,
                            ecr::GET_AUTHORIZATION_TOKEN,
                            lambda::LIST_FUNCTIONS,
                            lambda::INVOKE_FUNCTION,
                            sqs::LIST_QUEUES,
                            sqs::SEND_MESSAGE,
                        ],
                        "Resource": "*",
                    }],
                })
                .to_string(),
            ),
            expires_at: None,
        })
        .await?;
    let gateway = timeout(START_TIMEOUT, startup)
        .await
        .map_err(Error::backend)??;
    assert_eq!(
        probe(&probes, probe_addr, "/readyz").await?.status,
        StatusCode::OK,
        "{role:?} readiness after commit"
    );
    let edge = pki.slot(PeerRole::Edge, "readiness-edge");
    timeout(
        START_TIMEOUT,
        verify(
            gateway,
            StartedGateway {
                protocol_addr,
                probes: probe_addr,
                edge,
                credential,
            },
        ),
    )
    .await
    .map_err(Error::backend)?
}

/// Loopback addresses and direct-agent identity for the gateway's normal config.
pub struct TestBinds {
    protocol_addr: SocketAddr,
    probe_addr: SocketAddr,
    bootstrap: BootstrapSettings,
}

impl TestBinds {
    pub fn apply(self, config: &mut BaseConfig) {
        config.bind = self.protocol_addr;
        config.metrics_bind = Some(self.probe_addr);
        config.bootstrap = Some(self.bootstrap);
    }
}

async fn probe(client: &HttpClient, addr: SocketAddr, path: &str) -> Result<HttpResponse> {
    client
        .send(HttpRequest::get(format!("http://{addr}{path}")))
        .await
        .map_err(Error::backend)
}
