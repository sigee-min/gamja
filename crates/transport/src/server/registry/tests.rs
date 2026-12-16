use super::*;
use crate::{
    rpc::{RpcClient, RpcRequestBody},
    server::{MultiplexServices, ServerConfig, rbac, start_multiplex, start_multiplex_tls},
    wire,
};
use hyper::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderValue};
use pki::{CaAuthority, LeafCertSpec, PeerPrincipal, PeerRole, generate_keypair_and_pop, now_secs};
use std::{
    io::Read,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

struct DemoExtension {
    name: &'static str,
    echo_calls: Arc<AtomicUsize>,
}

impl RpcServiceExtension for DemoExtension {
    fn name(&self) -> &str {
        self.name
    }

    fn register(&self, router: &mut MultiplexRouter) -> Result<()> {
        let calls = Arc::clone(&self.echo_calls);
        router.register(
            ExtensionRoute::new(
                "/v1/ext/echo",
                ExtensionRbacPolicy::roles([PeerRole::Console, PeerRole::Controller]),
                Arc::new(move |ctx: ExtensionContext| {
                    let calls = Arc::clone(&calls);
                    async move {
                        calls.fetch_add(1, Ordering::SeqCst);
                        let who = ctx.peer.as_ref().map_or_else(
                            || "loopback".to_owned(),
                            |p| format!("{}:{}", p.role.as_str(), p.node_id),
                        );
                        let has_fp = u8::from(ctx.fingerprint.is_some());
                        let mut out = format!("{who}:{has_fp}:").into_bytes();
                        out.extend_from_slice(&ctx.body);
                        Ok(Bytes::from(out))
                    }
                }),
            )
            .with_qos(QosTier::P1)
            .with_io_class(Class::Other)
            .with_max_body_bytes(64),
        )?;

        router.register(
            ExtensionRoute::new(
                "/v1/ext/any-peer",
                ExtensionRbacPolicy::AnyAuthenticatedPeer,
                Arc::new(|ctx: ExtensionContext| async move {
                    let role = ctx.peer.as_ref().map_or("none", |p| p.role.as_str());
                    Ok(Bytes::from(format!("peer={role}")))
                }),
            )
            .with_qos(QosTier::P2),
        )?;

        router.register(
            ExtensionRoute::new(
                "/v1/ext/conflict",
                ExtensionRbacPolicy::roles([PeerRole::Console]),
                Arc::new(|_ctx: ExtensionContext| async move {
                    Err(Error::Conflict("extension-conflict".into()))
                }),
            )
            .with_qos(QosTier::P0),
        )?;
        Ok(())
    }
}

struct PartialFailExtension;

impl RpcServiceExtension for PartialFailExtension {
    fn name(&self) -> &str {
        "partial-fail"
    }

    fn register(&self, router: &mut MultiplexRouter) -> Result<()> {
        router.register(ExtensionRoute::new(
            "/v1/ext/temporary",
            ExtensionRbacPolicy::AnyAuthenticatedPeer,
            Arc::new(|_| async { Ok(Bytes::new()) }),
        ))?;
        // Collides with built-in ROUTE_TABLE -> must abort and roll back /v1/ext/temporary.
        router.register(ExtensionRoute::new(
            "/v1/objects",
            ExtensionRbacPolicy::AnyAuthenticatedPeer,
            Arc::new(|_| async { Ok(Bytes::new()) }),
        ))?;
        Ok(())
    }
}

struct EmptyExtension;

impl RpcServiceExtension for EmptyExtension {
    fn name(&self) -> &str {
        "empty-ext"
    }

    fn register(&self, _router: &mut MultiplexRouter) -> Result<()> {
        Ok(())
    }
}

fn issue_cert(
    ca: &CaAuthority,
    serial: u64,
    role: PeerRole,
    node: &str,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let now = now_secs();
    let kp = generate_keypair_and_pop(|_| b"ext-test-pop".to_vec())?;
    let dns = ["localhost".to_owned()];
    let ips = [IpAddr::V4(Ipv4Addr::LOCALHOST)];
    let signed = ca.sign_leaf(&LeafCertSpec {
        serial,
        role,
        node_id: node,
        dns_names: &dns,
        ip_addrs: &ips,
        pubkey_sec1: &kp.pubkey_sec1,
        now_unix_secs: now,
        ttl_secs: 3600,
    })?;
    Ok((signed.cert_pem.into_bytes(), kp.key_pem.as_bytes().to_vec()))
}

fn read_response_body(resp: crate::rpc::RpcResponse) -> Vec<u8> {
    let mut out = Vec::new();
    resp.into_reader().read_to_end(&mut out).unwrap();
    out
}

#[test]
fn router_rejects_invalid_reserved_and_duplicate_routes_atomically() {
    let noop: Arc<dyn CustomRouteHandler> = Arc::new(|_| async { Ok(Bytes::new()) });
    let mut router = MultiplexRouter::new();
    assert!(router.is_empty());

    // Invalid syntax & bounds.
    for bad_path in [
        "",
        "/v2/ext/foo",
        "/v1/",
        "/v1/ext/foo/",
        "/v1/ext//foo",
        "/v1/ext/../secret",
        "/v1/ext/foo?bar=1",
        "/v1/ext/has space",
        &format!("/v1/{}", "a".repeat(65)),
    ] {
        let route = ExtensionRoute::new(
            bad_path,
            ExtensionRbacPolicy::AnyAuthenticatedPeer,
            noop.clone(),
        );
        assert!(
            matches!(router.register(route), Err(Error::InvalidArgument(_))),
            "expected InvalidArgument for path {bad_path:?}"
        );
    }

    for bad_limit in [0usize, wire::MAX_MESSAGE + 1] {
        let route = ExtensionRoute::new(
            "/v1/ext/bad-limit",
            ExtensionRbacPolicy::AnyAuthenticatedPeer,
            noop.clone(),
        )
        .with_max_body_bytes(bad_limit);
        assert!(matches!(
            router.register(route),
            Err(Error::InvalidArgument(_))
        ));
    }

    // Collisions with built-in ROUTE_TABLE and reserved controller JSON paths.
    for reserved in [
        "/v1/objects",
        "/v1/control",
        "/v1/repl/shard/replicate",
        "/v1/table/op",
        "/v1/agent/admin",
        "/v1/ctrl/enroll",
        "/v1/ctrl/heartbeat",
    ] {
        let route = ExtensionRoute::new(
            reserved,
            ExtensionRbacPolicy::AnyAuthenticatedPeer,
            noop.clone(),
        );
        assert!(
            matches!(router.register(route), Err(Error::Conflict(_))),
            "expected Conflict for reserved path {reserved}"
        );
    }

    let mut released = MultiplexRouter::new();
    for path in ["/v1/owners", "/v1/placements", "/v1/authorize"] {
        for candidate in [path.to_owned(), format!("{path}?id=1")] {
            assert!(!dispatch::is_controller_json_path(&candidate));
            assert!(routes::lookup_by_path(&candidate).is_none());
        }
        released
            .register(ExtensionRoute::new(
                path,
                ExtensionRbacPolicy::AnyAuthenticatedPeer,
                noop.clone(),
            ))
            .unwrap();
    }

    // Empty extension is rejected.
    assert!(matches!(
        router.register_extension(&EmptyExtension),
        Err(Error::InvalidArgument(_))
    ));

    // Partial failure rolls back cleanly without leaking /v1/ext/temporary.
    assert!(matches!(
        router.register_extension(&PartialFailExtension),
        Err(Error::Conflict(_))
    ));
    assert!(router.is_empty());
    assert!(router.get("/v1/ext/temporary").is_none());
    assert!(router.extension_names().is_empty());

    // Register valid extension and reject duplicate extension name or route path.
    let ext = DemoExtension {
        name: "demo-ext",
        echo_calls: Arc::new(AtomicUsize::new(0)),
    };
    router.register_extension(&ext).unwrap();
    assert_eq!(router.len(), 3);
    assert_eq!(router.extension_names(), &["demo-ext".to_owned()]);
    assert_eq!(router.qos_for_path("/v1/ext/echo"), Some(QosTier::P1));
    assert_eq!(router.qos_for_path("/v1/ext/any-peer"), Some(QosTier::P2));
    assert_eq!(router.qos_for_path("/v1/ext/conflict"), Some(QosTier::P0));

    assert!(matches!(
        router.register_extension(&ext),
        Err(Error::Conflict(_))
    ));
    let dup_route = ExtensionRoute::new(
        "/v1/ext/echo",
        ExtensionRbacPolicy::AnyAuthenticatedPeer,
        noop,
    );
    assert!(matches!(
        router.register(dup_route),
        Err(Error::Conflict(_))
    ));
}

#[test]
fn extension_rbac_policy_enforces_roles_and_fails_closed() {
    let console = PeerPrincipal {
        fingerprint: [1u8; 16],
        role: PeerRole::Console,
        node_id: "console-1".into(),
    };
    let s3 = PeerPrincipal {
        fingerprint: [2u8; 16],
        role: PeerRole::GatewayS3,
        node_id: "gw-s3-1".into(),
    };

    let restricted = ExtensionRbacPolicy::roles([PeerRole::Console, PeerRole::Controller]);
    assert!(rbac::authorize_extension_route(&restricted, false, None).is_ok());
    assert!(matches!(
        rbac::authorize_extension_route(&restricted, true, None),
        Err(Error::Unauthorized)
    ));
    assert!(rbac::authorize_extension_route(&restricted, true, Some(&console)).is_ok());
    assert!(matches!(
        rbac::authorize_extension_route(&restricted, true, Some(&s3)),
        Err(Error::Unauthorized)
    ));

    let deny_all = ExtensionRbacPolicy::Roles(Vec::new());
    assert!(matches!(
        rbac::authorize_extension_route(&deny_all, true, Some(&console)),
        Err(Error::Unauthorized)
    ));

    let any = ExtensionRbacPolicy::AnyAuthenticatedPeer;
    assert!(matches!(
        rbac::authorize_extension_route(&any, true, None),
        Err(Error::Unauthorized)
    ));
    assert!(rbac::authorize_extension_route(&any, true, Some(&s3)).is_ok());
}

#[test]
fn mtls_dynamic_extension_dispatch_rbac_framing_and_error_mapping() -> Result<()> {
    let (mat, ca) = CaAuthority::generate("Gamja-Ext-Test-CA", now_secs())?;
    let ca_pem = mat.cert_pem.into_bytes();
    let (srv_cert, srv_key) = issue_cert(&ca, 10, PeerRole::Agent, "agent-ext-1")?;
    let (console_cert, console_key) = issue_cert(&ca, 11, PeerRole::Console, "console-ext-1")?;
    let (s3_cert, s3_key) = issue_cert(&ca, 12, PeerRole::GatewayS3, "gw-s3-ext-1")?;

    let echo_calls = Arc::new(AtomicUsize::new(0));
    let ext = DemoExtension {
        name: "demo-ext",
        echo_calls: Arc::clone(&echo_calls),
    };
    let services = MultiplexServices::builder().with_extension(&ext)?.build();
    assert!(!services.is_empty());
    assert!(services.wants_keep_alive());

    let mut cfg = ServerConfig::mtls(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
    cfg.request_timeout = Duration::from_secs(5);
    let server = start_multiplex_tls(cfg, services, &srv_cert, &srv_key, &ca_pem)?;
    let addr = server.address();

    let mut headers = HeaderMap::new();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/x-gamja-rpc"),
    );

    // 1. Authorized Console peer invokes /v1/ext/echo over mTLS GJRPC01.
    let console_tls = pki::tls::client(&ca_pem, &console_cert, &console_key)?;
    let console_rpc = RpcClient::new(
        addr,
        "localhost".into(),
        Some(console_tls),
        Duration::from_secs(5),
    );
    let resp = console_rpc.send(
        "/v1/ext/echo",
        &headers,
        RpcRequestBody::Bytes(b"hello-ocp"),
        Some(9),
    )?;
    assert_eq!(resp.status, 200);
    assert_eq!(
        read_response_body(resp),
        b"console:console-ext-1:1:hello-ocp"
    );
    assert_eq!(echo_calls.load(Ordering::SeqCst), 1);

    // 2. Bounded payload framing rejects oversized request BEFORE reaching handler.
    let oversized = vec![b'x'; 65];
    let resp_big = console_rpc.send(
        "/v1/ext/echo",
        &headers,
        RpcRequestBody::Bytes(&oversized),
        Some(oversized.len() as u64),
    )?;
    assert_eq!(resp_big.status, 400);
    assert!(matches!(
        wire::Decoder::response(&read_response_body(resp_big)),
        Err(Error::InvalidArgument(_))
    ));
    assert_eq!(echo_calls.load(Ordering::SeqCst), 1);

    // 3. Handler error maps cleanly onto canonical GJRPC01 wire error status & envelope.
    let resp_err = console_rpc.send(
        "/v1/ext/conflict",
        &headers,
        RpcRequestBody::Bytes(b""),
        Some(0),
    )?;
    assert_eq!(resp_err.status, 409);
    assert!(matches!(
        wire::Decoder::response(&read_response_body(resp_err)),
        Err(Error::Conflict(msg)) if msg == "extension-conflict"
    ));

    // 4. Unauthorized GatewayS3 peer is rejected pre-body on /v1/ext/echo (handler not called).
    let s3_tls = pki::tls::client(&ca_pem, &s3_cert, &s3_key)?;
    let s3_rpc = RpcClient::new(
        addr,
        "localhost".into(),
        Some(s3_tls),
        Duration::from_secs(5),
    );
    let resp_denied = s3_rpc.send(
        "/v1/ext/echo",
        &headers,
        RpcRequestBody::Bytes(b"blocked"),
        Some(7),
    )?;
    assert_eq!(resp_denied.status, 401);
    assert!(matches!(
        wire::Decoder::response(&read_response_body(resp_denied)),
        Err(Error::Unauthorized)
    ));
    assert_eq!(echo_calls.load(Ordering::SeqCst), 1);

    // 5. Same GatewayS3 peer succeeds on AnyAuthenticatedPeer route.
    let resp_any = s3_rpc.send(
        "/v1/ext/any-peer",
        &headers,
        RpcRequestBody::Bytes(b""),
        Some(0),
    )?;
    assert_eq!(resp_any.status, 200);
    assert_eq!(read_response_body(resp_any), b"peer=gateway-s3");

    // 6. Unregistered path still returns canonical 400 unknown RPC service path.
    let resp_unknown = console_rpc.send(
        "/v1/ext/does-not-exist",
        &headers,
        RpcRequestBody::Bytes(b""),
        Some(0),
    )?;
    assert_eq!(resp_unknown.status, 400);
    assert!(matches!(
        wire::Decoder::response(&read_response_body(resp_unknown)),
        Err(Error::InvalidArgument(_))
    ));

    server.shutdown()
}

#[test]
fn stack_branch_rpc_accepts_only_console_and_cli_admin_peers() -> Result<()> {
    use crate::{BranchRpcExtension, BranchRpcHandler};
    use contracts::{
        branch_rpc::{
            BranchRpcReq, BranchRpcResp, PATH_BRANCH_STACK, StackBranchRpcReq, StackBranchRpcResp,
            encode_stack_branch_rpc_req,
        },
        branch_stack::{ListStackReq, Page, StackAuthContext},
        table::{BranchTableRpcReq, BranchTableRpcResp},
    };

    #[derive(Default)]
    struct StackHandler(AtomicUsize);

    impl BranchRpcHandler for StackHandler {
        fn handle_branch(&self, _: BranchRpcReq) -> Result<BranchRpcResp> {
            Err(Error::NotFound)
        }

        fn handle_table_branch(&self, _: BranchTableRpcReq) -> Result<BranchTableRpcResp> {
            Err(Error::NotFound)
        }

        fn handle_stack_branch(&self, _: StackBranchRpcReq) -> Result<StackBranchRpcResp> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(StackBranchRpcResp::Page(Ok(Page {
                items: Vec::new(),
                next_cursor: None,
            })))
        }
    }

    let (mat, ca) = CaAuthority::generate("Gamja-Stack-RPC-Test-CA", now_secs())?;
    let ca_pem = mat.cert_pem.into_bytes();
    let (cert, key) = issue_cert(&ca, 1, PeerRole::Agent, "stack-agent")?;
    let handler = Arc::new(StackHandler::default());
    let ext = BranchRpcExtension::new(handler.clone());
    let services = MultiplexServices::builder().with_extension(&ext)?.build();
    let config = ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
    let server = start_multiplex_tls(config, services, &cert, &key, &ca_pem)?;
    let body = encode_stack_branch_rpc_req(&StackBranchRpcReq::List {
        ctx: StackAuthContext::new(
            "alice",
            contracts::branch::BranchOwner::parse("v1 https://issuer.test root sub alice").unwrap(),
            "us-east-1",
        ),
        req: ListStackReq::default(),
    })?;
    let mut headers = HeaderMap::new();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/x-gamja-rpc"),
    );

    for (index, (role, status)) in [
        (PeerRole::Agent, 401),
        (PeerRole::Controller, 401),
        (PeerRole::GatewayS3, 401),
        (PeerRole::GatewayTable, 401),
        (PeerRole::Console, 200),
        (PeerRole::CliAdmin, 200),
    ]
    .into_iter()
    .enumerate()
    {
        let (cert, key) = issue_cert(&ca, index as u64 + 2, role, role.as_str())?;
        let tls = pki::tls::client(&ca_pem, &cert, &key)?;
        let client = RpcClient::new(
            server.address(),
            "localhost".into(),
            Some(tls),
            Duration::from_secs(5),
        );
        let response = client.send(
            PATH_BRANCH_STACK,
            &headers,
            RpcRequestBody::Bytes(&body),
            Some(body.len() as u64),
        )?;
        assert_eq!(response.status, status, "{}", role.as_str());
        if status == 401 {
            assert!(matches!(
                wire::Decoder::response(&read_response_body(response)),
                Err(Error::Unauthorized)
            ));
            assert_eq!(handler.0.load(Ordering::SeqCst), 0);
        }
    }
    assert_eq!(handler.0.load(Ordering::SeqCst), 2);
    server.shutdown()
}

#[test]
fn loopback_dynamic_extension_enforces_bearer_and_dispatches() -> Result<()> {
    let token = "0123456789abcdef0123456789abcdef";
    let mut router = MultiplexRouter::new();
    router.register(ExtensionRoute::new(
        "/v1/ext/ping",
        ExtensionRbacPolicy::roles([PeerRole::Controller]),
        Arc::new(|ctx: ExtensionContext| async move {
            let mut reply = b"pong:".to_vec();
            reply.extend_from_slice(&ctx.body);
            Ok(Bytes::from(reply))
        }),
    ))?;
    let services = MultiplexServices::builder().with_router(router)?.build();
    let server = start_multiplex(ServerConfig::loopback(0, token), services)?;
    let rpc = RpcClient::new(
        server.address(),
        "127.0.0.1".into(),
        None,
        Duration::from_secs(5),
    );

    let mut headers = HeaderMap::new();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/x-gamja-rpc"),
    );
    let unauth = rpc.send(
        "/v1/ext/ping",
        &headers,
        RpcRequestBody::Bytes(b"hi"),
        Some(2),
    )?;
    assert_eq!(unauth.status, 401);

    headers.insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
    );
    let ok = rpc.send(
        "/v1/ext/ping",
        &headers,
        RpcRequestBody::Bytes(b"hi"),
        Some(2),
    )?;
    assert_eq!(ok.status, 200);
    assert_eq!(read_response_body(ok), b"pong:hi");

    server.shutdown()
}
