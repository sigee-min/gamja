use super::{
    BaseConfig, BaseSpec, CliSpec, GatewayConfig, GatewayRuntime, OriginSecurity, RuntimeLimits,
    TransferBounds, TransferLimits, capture_error, default_io_worker_threads, remaining_drain,
    run_cli,
    runtime::{
        DEFAULT_IO_WORKER_MAX, DEFAULT_IO_WORKER_MIN, ENV_IO_WORKER_MAX, resolve_io_worker_threads,
    },
};
use crate::EnvReader;
use model::{Error, Result};
use std::{
    cell::Cell,
    ffi::OsString,
    path::Path,
    time::{Duration, Instant},
};

struct DummyCfg(bool);
impl GatewayConfig for DummyCfg {
    fn read(_: &Path) -> Result<Self> {
        Ok(Self(true))
    }
    fn from_env() -> Result<Self> {
        Ok(Self(false))
    }
    fn validate(&self) -> Result<()> {
        if self.0 {
            Ok(())
        } else {
            Err(Error::InvalidArgument("invalid".into()))
        }
    }
}

const SPEC: CliSpec = CliSpec::new("dummy-gw", "usage: dummy-gw <serve|check-config|probe>");
fn args(xs: &[&str]) -> Vec<OsString> {
    xs.iter().map(OsString::from).collect()
}

#[test]
fn cli_io_worker_threads_and_gateway_runtime() {
    assert!(matches!(
        run_cli::<DummyCfg, _>(&SPEC, &[], |_| Ok(())),
        Err(Error::InvalidArgument(_))
    ));
    let hs = SPEC.with_help_on_empty(true).with_ok_msg("custom ok");
    assert_eq!(hs.check_config_ok_message, Some("custom ok"));
    for (sp, a) in [
        (&hs, &[][..]),
        (&hs, &["check-config", "t.toml"]),
        (&SPEC, &["--help"]),
        (&SPEC, &["check-config", "t.toml"]),
    ] {
        run_cli::<DummyCfg, _>(sp, &args(a), |_| Ok(())).unwrap();
    }
    assert!(matches!(
        run_cli::<DummyCfg, _>(&SPEC, &args(&["check-config"]), |_| Ok(())),
        Err(Error::InvalidArgument(_))
    ));
    let ran = Cell::new(false);
    run_cli::<DummyCfg, _>(&SPEC, &args(&["serve", "t.toml"]), |c| {
        assert!(c.0);
        ran.set(true);
        Ok(())
    })
    .unwrap();
    assert!(ran.get());

    let def = std::thread::available_parallelism()
        .map_or(DEFAULT_IO_WORKER_MIN, |n| n.get())
        .clamp(DEFAULT_IO_WORKER_MIN, DEFAULT_IO_WORKER_MAX);
    for (inp, exp) in [
        (None, def),
        (Some("1"), 1),
        (Some(" 6 "), 6),
        (Some("64"), 64),
        (Some("256"), ENV_IO_WORKER_MAX),
        (Some("0"), def),
        (Some("-4"), def),
        (Some("bad"), def),
        (Some(" "), def),
    ] {
        assert_eq!(resolve_io_worker_threads(inp), exp);
    }
    assert!((1..=ENV_IO_WORKER_MAX).contains(&default_io_worker_threads()));

    let auto_rt = GatewayRuntime::auto_multi_thread(Some(4)).build().unwrap();
    assert_eq!(
        auto_rt.handle().runtime_flavor(),
        tokio::runtime::RuntimeFlavor::MultiThread
    );
    let sum: usize = auto_rt.block_on(async {
        let mut set = tokio::task::JoinSet::new();
        for i in 1..=8usize {
            set.spawn(async move { i });
        }
        let mut tot = 0;
        while let Some(r) = set.join_next().await {
            tot += r.unwrap();
        }
        tot
    });
    assert_eq!(sum, 36);
    assert_eq!(
        GatewayRuntime::multi_thread_with_blocking(3, Some(6))
            .build()
            .unwrap()
            .metrics()
            .num_workers(),
        3
    );
    let mt = GatewayRuntime::multi_thread(2);
    assert_eq!(mt.worker_threads(), 2);
    assert_eq!(mt.max_blocking_workers(), None);
    assert_eq!(mt.shutdown_timeout(), Duration::from_secs(10));
    let built_mt = mt.build().unwrap();
    assert_eq!(
        built_mt.handle().runtime_flavor(),
        tokio::runtime::RuntimeFlavor::MultiThread
    );
    assert_eq!(built_mt.metrics().num_workers(), 2);
    assert_eq!(
        GatewayRuntime::from_io_limits(Some(2), 4)
            .build()
            .unwrap()
            .metrics()
            .num_workers(),
        2
    );
    assert!(
        GatewayRuntime::from_io_limits(None, 4)
            .build()
            .unwrap()
            .metrics()
            .num_workers()
            >= 1
    );
}

#[test]
fn base_config_and_runtime_limits_env_and_validation() {
    let base_spec = BaseSpec {
        service_name: "dummy-gw",
        bind_env_key: "GAMJA_DUMMY_BIND",
        invalid_bind_err: "bad bind",
        config_too_large_err: "too large",
        config_utf8_err: "bad utf8",
        invalid_toml_err: "bad toml",
        invalid_limits_err: "bad limits",
        port_collision_err: "port clash",
    };
    let mut base = BaseConfig::with_bind(crate::loopback_addr(8123));
    base.validate(&base_spec).unwrap();
    let env = EnvReader::new(|k| match k {
        "GAMJA_DUMMY_BIND" => Some("127.0.0.1:8124".into()),
        model::env::METRICS_BIND => Some("off".into()),
        model::env::DRAIN_TIMEOUT_SECS => Some("45".into()),
        model::env::AGENT_WAIT_SECS => Some("12".into()),
        model::env::CP_MAX_CONCURRENT => Some("6".into()),
        model::env::DP_RATE_LIMIT_RPS => Some("50".into()),
        model::env::DP_BURST => Some("10".into()),
        _ => None,
    });
    base.apply_env(&env, &base_spec).unwrap();
    assert_eq!(base.bind, crate::loopback_addr(8124));
    assert_eq!(base.metrics_bind, None);
    assert_eq!(base.drain_timeout_seconds, 45);
    assert_eq!(base.agent_wait_seconds, 12);
    let owned = base.clone();
    assert_eq!(owned.plane_isolation, base.plane_isolation);
    let eff = owned.effective_plane_isolation(20);
    assert_eq!(eff.control.max_concurrent, 6);
    assert_eq!(eff.data.max_concurrent, 20);
    assert_eq!(eff.data.rate_limit_rps, 50);
    assert_eq!(eff.data.burst, 10);
    base.validate_with_max_active(&base_spec, 20).unwrap();

    base.drain_timeout_seconds = 4;
    assert!(matches!(
        base.validate(&base_spec),
        Err(Error::InvalidArgument(std::borrow::Cow::Borrowed(
            "bad limits"
        )))
    ));
    base.drain_timeout_seconds = 30;
    base.metrics_bind = Some(crate::loopback_addr(8124));
    assert!(matches!(
        base.validate(&base_spec),
        Err(Error::InvalidArgument(std::borrow::Cow::Borrowed(
            "port clash"
        )))
    ));

    let mut limits = RuntimeLimits::default();
    limits.validate(64, "bad limits").unwrap();
    assert_eq!(limits.into_runtime().max_blocking_workers(), Some(4));
    limits.max_blocking_workers = 0;
    assert!(limits.validate(64, "bad limits").is_err());
    limits.max_blocking_workers = 4;
    limits.io_worker_threads = Some(65);
    assert!(limits.validate(64, "bad limits").is_err());
}

#[test]
fn drain_budget_and_first_error_capture() {
    let past = Instant::now() - Duration::from_secs(1);
    assert_eq!(remaining_drain(past), Duration::from_millis(100));

    let mut first = None;
    capture_error(&mut first, Ok(()));
    assert!(first.is_none());
    capture_error(&mut first, Err(Error::InvalidArgument("first".into())));
    capture_error(&mut first, Err(Error::InvalidArgument("second".into())));
    assert!(matches!(
        first,
        Some(Error::InvalidArgument(std::borrow::Cow::Borrowed("first")))
    ));
}

#[test]
fn origin_security_and_stream_transfer_limits_validate_and_apply_env() {
    let lo = crate::loopback_addr(8080);
    let public = "0.0.0.0:8080".parse().unwrap();

    let mut origin = OriginSecurity::default();
    assert_eq!(
        origin.parse_origin(lo).unwrap().as_str(),
        "https://gamja.local/"
    );
    origin.check_edge_origin(lo, "edge").unwrap();
    origin.check_edge_origin(public, "edge").unwrap();

    let env = EnvReader::new(|k| match k {
        "GAMJA_TEST_ORIGIN" => Some("http://127.0.0.1:8080".into()),
        model::env::ALLOW_INSECURE_LOOPBACK => Some("true".into()),
        _ => None,
    });
    origin
        .apply_env(&env, &["GAMJA_TEST_ORIGIN", model::env::PUBLIC_ORIGIN])
        .unwrap();
    assert_eq!(origin.parse_origin(lo).unwrap().scheme(), "http");
    assert!(origin.parse_origin(public).is_err());
    origin.check_edge_origin(lo, "edge").unwrap();
    assert!(origin.check_edge_origin(public, "edge").is_err());

    origin.public_origin = "https://gateway.example.com".into();
    origin.check_edge_origin(public, "edge").unwrap();

    // Edge-fronted origins fail closed on any trusted proxy IP/CIDR, from env or file settings.
    for (key, value) in [
        (model::env::TRUSTED_PROXY_IPS, "10.0.0.1"),
        (model::env::TRUSTED_PROXY_CIDRS, "10.0.0.0/8"),
    ] {
        let env = EnvReader::new(|k| (k == key).then(|| value.to_owned()));
        let mut probe = origin.clone();
        assert!(probe.apply_env(&env, &[model::env::PUBLIC_ORIGIN]).is_err());
    }
    let mut file_ips = origin.clone();
    file_ips.trusted_proxy_ips = vec!["10.0.0.1".parse().unwrap()];
    assert!(file_ips.apply_env(&EnvReader::new(|_| None), &[]).is_err());
    assert!(file_ips.check_edge_origin(lo, "edge").is_err());
    let mut file_cidrs = origin.clone();
    file_cidrs.trusted_proxy_cidrs = vec!["10.0.0.0/8".into()];
    assert!(
        file_cidrs
            .apply_env(&EnvReader::new(|_| None), &[])
            .is_err()
    );
    assert!(file_cidrs.check_edge_origin(lo, "edge").is_err());

    origin.public_origin = "https://gateway.example.com/path".into();
    assert!(origin.parse_origin(lo).is_err());

    let bounds = TransferBounds::standard(128, 32, 16, 86_400, 1024, 1 << 40);
    let mut stream: TransferLimits = TransferLimits::default();
    stream.validate(&bounds, "bad stream").unwrap();

    stream.max_connections = 0;
    assert!(stream.validate(&bounds, "bad stream").is_err());
    stream = TransferLimits::default();
    stream.stream_buffer_bytes = 1024;
    assert!(stream.validate(&bounds, "bad stream").is_err());
    stream = TransferLimits::default();
    stream.max_spool_bytes = 512;
    assert!(stream.validate(&bounds, "bad stream").is_err());
}
