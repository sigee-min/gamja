use super::*;

fn valid_tls_config(role: EdgeRole) -> EdgeConfig {
    EdgeConfig::for_role(role)
}

#[test]
fn default_config_is_valid_and_targets_gateway_listener_ports() {
    assert!(valid_tls_config(EdgeRole::Control).validate().is_ok());
    assert!(valid_tls_config(EdgeRole::Data).validate().is_ok());
    let upstreams = UpstreamEndpoints::default();
    assert_eq!(upstreams.gw_sqs.addr, "gamja-gw-sqs:8085");
    assert_eq!(upstreams.gw_function.addr, "gamja-gw-function:8087");
    assert_eq!(upstreams.gw_table.addr, "gamja-gw-table:8000");
    assert_eq!(upstreams.gw_rdb.addr, "gamja-gw-rdb:8086");
    assert_eq!(upstreams.id_vault.addr, "gamja-id:8084");
}

#[test]
fn removed_upstream_pem_fields_are_rejected() {
    let raw = "role = \"data\"\nupstream_cert_path = \"/etc/gamja/edge.crt\"\n";
    assert!(toml::from_str::<EdgeConfig>(raw).is_err());
}

#[test]
fn reject_plaintext_upstream_outside_loopback() {
    let mut cfg = EdgeConfig::for_role(EdgeRole::Data);
    cfg.upstream_tls = false;
    // Default service DNS endpoints must be rejected in plaintext mode.
    assert!(cfg.validate().is_err());

    // Switching every upstream to loopback allows plaintext test mode.
    let lp = UpstreamTarget::new("127.0.0.1:18080", "localhost");
    cfg.upstreams = UpstreamEndpoints {
        admin_console: lp.clone(),
        user_console: lp.clone(),
        id_vault: lp.clone(),
        gw_s3: lp.clone(),
        gw_registry: lp.clone(),
        gw_webdav: lp.clone(),
        gw_table: lp.clone(),
        gw_sqs: lp.clone(),
        gw_function: lp.clone(),
        gw_rdb: lp,
        gw_kvstore: None,
        gw_rdb_mgmt: None,
    };
    assert!(cfg.validate().is_ok());

    // A single non-loopback IP or remote DNS name must fail.
    cfg.upstreams.gw_s3 = UpstreamTarget::new("10.0.0.5:9000", "gamja-gw-s3");
    assert!(cfg.validate().is_err());
}

#[test]
fn reject_malformed_upstream_addr() {
    let mut cfg = valid_tls_config(EdgeRole::Data);
    cfg.upstreams.gw_s3 = UpstreamTarget::new("not-a-host-port", "gamja-gw-s3");
    assert!(cfg.validate().is_err());

    cfg.upstreams.gw_s3 = UpstreamTarget::new("127.0.0.1:0", "gamja-gw-s3");
    assert!(cfg.validate().is_err());
}

#[test]
fn reject_same_bind_and_metrics_port() {
    let mut cfg = valid_tls_config(EdgeRole::Control);
    cfg.metrics_bind = Some(cfg.bind);
    assert!(cfg.validate().is_err());
}

#[test]
fn env_override_parses_cidrs_and_plaintext_mode() {
    let mut cfg = EdgeConfig::for_role(EdgeRole::Control);
    cfg.apply_env(|k| match k {
        "GAMJA_EDGE_TLS_MODE" => Some("plaintext".into()),
        "GAMJA_EDGE_CONTROL_ALLOWED_CIDRS" => Some("10.0.0.0/8, 192.168.1.0/24".into()),
        "GAMJA_EDGE_ID_VAULT_ADMIN_CIDRS" => Some("10.9.0.0/16".into()),
        "GAMJA_EDGE_TRUSTED_OUTER_CIDRS" => Some("10.42.0.0/16".into()),
        _ => None,
    })
    .expect("apply_env");
    assert_eq!(cfg.downstream_tls, DownstreamTlsMode::Plaintext);
    assert_eq!(cfg.control_allowed_cidrs.len(), 2);
    assert_eq!(cfg.id_vault_admin_cidrs.len(), 1);
    assert_eq!(cfg.trusted_outer_cidrs.len(), 1);
}

#[test]
fn compose_data_tcp_listeners_resolve_private_mtls_targets() {
    let env = |key: &str| match key {
        model::env::EDGE_PGWIRE_BIND => Some("0.0.0.0:5432".into()),
        model::env::EDGE_PGWIRE_UPSTREAM => Some("gamja-gw-rdb:5432".into()),
        model::env::EDGE_KVSTORE_TCP_BIND => Some("0.0.0.0:6379".into()),
        model::env::EDGE_KVSTORE_TCP_UPSTREAM => Some("gamja-gw-kvstore:6379".into()),
        _ => None,
    };
    let mut data = valid_tls_config(EdgeRole::Data);
    data.apply_env(env).expect("data env");
    data.validate().expect("data TCP config");
    let pg = data.tcp.pgwire.expect("pgwire enabled");
    assert_eq!(pg.bind, "0.0.0.0:5432".parse().unwrap());
    assert_eq!(
        pg.resolve_upstream(None),
        Some(&UpstreamTarget::new("gamja-gw-rdb:5432", "gamja-gw-rdb"))
    );
    let kv = data.tcp.kvstore.expect("kvstore enabled");
    assert_eq!(kv.bind, "0.0.0.0:6379".parse().unwrap());
    assert_eq!(
        kv.resolve_upstream(None),
        Some(&UpstreamTarget::new(
            "gamja-gw-kvstore:6379",
            "gamja-gw-kvstore"
        ))
    );

    let mut control = valid_tls_config(EdgeRole::Control);
    assert!(!control.tcp.is_enabled());
    control.apply_env(env).expect("control env");
    assert!(control.validate().is_err());
}

#[test]
fn reject_tcp_frontdoor_on_control_role_and_forbid_nfs_2049() {
    use crate::tcp_config::TcpListenerConfig;

    let pg = TcpListenerConfig::new(
        "127.0.0.1:5432".parse().expect("addr"),
        UpstreamTarget::new("gamja-gw-rdb:5432", "gamja-gw-rdb"),
    );

    // Control role MUST reject TCP data front-door fail-closed.
    let mut control_cfg = valid_tls_config(EdgeRole::Control);
    control_cfg.tcp.pgwire = Some(pg.clone());
    assert!(control_cfg.validate().is_err());

    // Data role accepts valid :5432 / :6379 listeners.
    let mut data_cfg = valid_tls_config(EdgeRole::Data);
    data_cfg.tcp.pgwire = Some(pg);
    data_cfg.tcp.kvstore = Some(TcpListenerConfig::new(
        "127.0.0.1:6379".parse().expect("addr"),
        UpstreamTarget::new("gamja-gw-kvstore:6379", "gamja-gw-kvstore"),
    ));
    assert!(data_cfg.validate().is_ok());

    // Port 2049 (NFS) is rejected on TCP bind, HTTP bind, and upstream targets.
    let mut nfs_bind = valid_tls_config(EdgeRole::Data);
    nfs_bind.tcp.pgwire = Some(TcpListenerConfig::new(
        "127.0.0.1:2049".parse().expect("addr"),
        UpstreamTarget::new("gamja-gw-rdb:5432", "gamja-gw-rdb"),
    ));
    assert!(nfs_bind.validate().is_err());

    let mut nfs_upstream = valid_tls_config(EdgeRole::Data);
    nfs_upstream.tcp.kvstore = Some(TcpListenerConfig::new(
        "127.0.0.1:6379".parse().expect("addr"),
        UpstreamTarget::new("gamja-gw-nfs:2049", "gamja-gw-nfs"),
    ));
    assert!(nfs_upstream.validate().is_err());

    // Unknown TOML NFS fields fail closed via deny_unknown_fields.
    let nfs_toml = "role = \"data\"\n[tcp]\nnfs_bind = \"0.0.0.0:2049\"\n";
    assert!(toml::from_str::<EdgeConfig>(nfs_toml).is_err());

    // Forbidden NFS env vars fail closed.
    let mut env_cfg = valid_tls_config(EdgeRole::Data);
    assert!(
        env_cfg
            .apply_env(|k| (k == "GAMJA_EDGE_NFS_BIND").then(|| "0.0.0.0:2049".into()))
            .is_err()
    );

    // Port 2049 (NFS) is rejected on the metrics/probe listener as well.
    let mut nfs_metrics = valid_tls_config(EdgeRole::Data);
    nfs_metrics.metrics_bind = Some("127.0.0.1:2049".parse().expect("addr"));
    assert!(nfs_metrics.validate().is_err());
}

#[test]
fn reject_tcp_frontdoor_with_upstream_tls_disabled() {
    use crate::tcp_config::TcpListenerConfig;

    let mut cfg = EdgeConfig::for_role(EdgeRole::Data);
    cfg.upstream_tls = false;
    let lp = UpstreamTarget::new("127.0.0.1:18080", "localhost");
    cfg.upstreams = UpstreamEndpoints {
        admin_console: lp.clone(),
        user_console: lp.clone(),
        id_vault: lp.clone(),
        gw_s3: lp.clone(),
        gw_registry: lp.clone(),
        gw_webdav: lp.clone(),
        gw_table: lp.clone(),
        gw_sqs: lp.clone(),
        gw_function: lp.clone(),
        gw_rdb: lp,
        gw_kvstore: None,
        gw_rdb_mgmt: None,
    };
    cfg.tcp.pgwire = Some(TcpListenerConfig::new(
        "127.0.0.1:5432".parse().expect("addr"),
        UpstreamTarget::new("127.0.0.1:15432", "gamja-gw-rdb"),
    ));
    assert!(cfg.validate().is_err());
}

#[test]
fn validate_max_tcp_connections_semaphore_upper_bound() {
    let mut cfg = valid_tls_config(EdgeRole::Data);
    cfg.tcp.max_tcp_connections = 0;
    assert!(cfg.validate().is_err());

    cfg.tcp.max_tcp_connections = tokio::sync::Semaphore::MAX_PERMITS;
    assert!(cfg.validate().is_ok());

    cfg.tcp.max_tcp_connections = tokio::sync::Semaphore::MAX_PERMITS + 1;
    assert!(cfg.validate().is_err());
}

#[test]
fn bind_env_override_preserves_strict_sni_routing() {
    let toml_cfg = r#"
role = "data"

[tcp.pgwire]
bind = "127.0.0.1:5432"
default_upstream = { addr = "gamja-gw-rdb:5432", sni = "gamja-gw-rdb" }

[tcp.pgwire.sni_routes."tenant-a.pg.gamja.local"]
addr = "10.0.1.10:5432"
sni = "gamja-gw-rdb"

[tcp.kvstore]
bind = "127.0.0.1:6379"
default_upstream = { addr = "gamja-gw-kvstore:6379", sni = "gamja-gw-kvstore" }

[tcp.kvstore.sni_routes."tenant-a.kv.gamja.local"]
addr = "10.0.2.10:6379"
sni = "gamja-gw-kvstore"
"#;
    let mut cfg: EdgeConfig = toml::from_str(toml_cfg).expect("parse toml");
    cfg.apply_env(|k| match k {
        "GAMJA_EDGE_PGWIRE_BIND" => Some("127.0.0.1:15432".into()),
        "GAMJA_EDGE_KVSTORE_TCP_BIND" => Some("127.0.0.1:16379".into()),
        _ => None,
    })
    .expect("apply_env");
    cfg.validate().expect("validate");

    let pg = cfg.tcp.pgwire.as_ref().expect("pgwire");
    assert_eq!(pg.bind, "127.0.0.1:15432".parse().expect("addr"));
    assert_eq!(
        pg.resolve_upstream(Some("tenant-a.pg.gamja.local"))
            .map(|u| u.addr.as_str()),
        Some("10.0.1.10:5432")
    );
    assert!(
        pg.resolve_upstream(Some("unknown.pg.gamja.local"))
            .is_none()
    );
    assert!(pg.resolve_upstream(None).is_none());

    let kv = cfg.tcp.kvstore.as_ref().expect("kvstore");
    assert_eq!(kv.bind, "127.0.0.1:16379".parse().expect("addr"));
    assert_eq!(
        kv.resolve_upstream(Some("tenant-a.kv.gamja.local"))
            .map(|u| u.addr.as_str()),
        Some("10.0.2.10:6379")
    );
    assert!(
        kv.resolve_upstream(Some("unknown.kv.gamja.local"))
            .is_none()
    );
    assert!(kv.resolve_upstream(None).is_none());
}

#[test]
fn kvstore_control_upstream_env_and_validation() {
    let mut cfg = valid_tls_config(EdgeRole::Control);
    cfg.router.kvstore_enabled = true;
    assert!(cfg.validate().is_err());

    let mut env_cfg = valid_tls_config(EdgeRole::Control);
    env_cfg
        .apply_env(|k| match k {
            model::env::EDGE_KVSTORE_UPSTREAM => Some("gamja-gw-kvstore:8088".into()),
            _ => None,
        })
        .expect("apply_env");
    assert!(env_cfg.router.kvstore_enabled);
    assert_eq!(
        env_cfg.upstreams.gw_kvstore,
        Some(UpstreamTarget::new(
            "gamja-gw-kvstore:8088",
            "gamja-gw-kvstore"
        ))
    );
    env_cfg.router.kvstore_host = Some("kvstore.gamja.local".into());
    env_cfg.validate().expect("valid kvstore control config");
    assert!(
        env_cfg
            .configured_dns_sans()
            .contains(&"kvstore.gamja.local".to_owned())
    );
}

#[test]
fn mixed_case_sni_routes_are_unique_and_strict() {
    use crate::tcp_config::TcpListenerConfig;
    use std::fmt::Write;
    let mut raw = String::from(
        r#"
bind = "127.0.0.1:5432"
default_upstream = { addr = "fallback:5432", sni = "fallback" }
[sni_routes]
"#,
    );
    for i in 0..1000 {
        writeln!(
            raw,
            r#""Tenant-{i}.EXAMPLE" = {{ addr = "node-{i}:5432", sni = "db-{i}" }}"#
        )
        .unwrap();
    }
    let listener: TcpListenerConfig = toml::from_str(&raw).unwrap();
    for name in [
        "tenant-999.example",
        "TENANT-999.Example",
        " Tenant-999.EXAMPLE ",
    ] {
        assert_eq!(
            listener.resolve_upstream(Some(name)),
            Some(&UpstreamTarget::new("node-999:5432", "db-999"))
        );
    }
    for missing in [None, Some(" "), Some("unknown.example")] {
        assert!(listener.resolve_upstream(missing).is_none());
    }
    raw.push_str(r#""tenant-999.example" = { addr = "other:5432", sni = "other" }"#);
    assert!(
        toml::from_str::<TcpListenerConfig>(&raw)
            .unwrap_err()
            .to_string()
            .contains("duplicate SNI route")
    );
}

#[test]
fn partial_router_keeps_unified_redirect_unless_overridden() {
    use crate::router::{RequestMeta, RouteTarget, route};
    let redirect = RouteTarget::Redirect {
        status: 302,
        location: "/console/",
    };
    for (section, expected) in [
        ("", redirect),
        ("[router]\nregistry_host = 'registry.example'", redirect),
        ("[router]\nunified_root_redirect = true", redirect),
        (
            "[router]\nregistry_host = 'registry.example'\nunified_root_redirect = false",
            RouteTarget::Proxy(UpstreamService::GwS3),
        ),
    ] {
        let cfg: EdgeConfig = toml::from_str(&format!("role = 'data'\n{section}")).unwrap();
        assert_eq!(
            route(
                EdgeRole::Data,
                &cfg.router,
                &RequestMeta {
                    method: "GET",
                    path: "/",
                    ..Default::default()
                }
            ),
            expected
        );
    }
}
