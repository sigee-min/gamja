#![cfg(feature = "admin-ui")]
#![allow(clippy::unwrap_used)]
use auth::PlatformTableClient;
use auth::http::console::ConsoleUi;
use contracts_test_support::MemTable;
use dashboard::{Dashboard, Settings, model::Snapshot, provider::Provider};
use model::{Error, Result};
use std::{
    io::Read,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

fn mem_tables() -> PlatformTableClient {
    PlatformTableClient::from_unified(Arc::new(MemTable::new()))
}
struct Fixture(Arc<AtomicUsize>, fn(usize, &mut Snapshot));
impl Provider for Fixture {
    fn preview_placement(&self, bytes: &[u8]) -> Result<Vec<u8>> {
        if bytes != b"{\"revision\":1}" {
            return Err(Error::InvalidArgument(
                "fixture requires exact JSON bytes".into(),
            ));
        }
        Ok(br#"{"revision":1,"changes":[]}"#.to_vec())
    }
    fn snapshot(&self) -> Result<Snapshot> {
        let n = self.0.fetch_add(1, Ordering::SeqCst);
        let mut s: Snapshot =
            serde_json::from_str(include_str!("../examples/fixtures/overview.json")).unwrap();
        s.captured_at_ms = model::time::now_ms();
        (self.1)(n, &mut s);
        Ok(s)
    }
}

#[tokio::test]
async fn console_reuses_real_auth_and_serves_only_cached_bounded_snapshots() -> Result<()> {
    let port = std::net::TcpListener::bind("127.0.0.1:0")?;
    let address = port.local_addr()?;
    drop(port);
    let origin = format!("http://{address}");
    let samples = Arc::new(AtomicUsize::new(0));
    let ui = Dashboard::new(
        Arc::new(Fixture(samples.clone(), |_, _| {})),
        Settings {
            interval: Duration::from_secs(60),
            history_samples: 120,
        },
    )
    .await?;
    let mut config = auth::Config::new(&origin)?;
    config.network.allow_insecure_loopback = true;
    config.providers.bootstrap_admin_password = Some(zeroize::Zeroizing::new(
        "isolated-dashboard-test-password".into(),
    ));
    let authority = auth::Authority::new(mem_tables(), config).await?;
    let server = authority.clone().serve(address).await?;
    use transport::http_client::{HttpClient, HttpRequest};
    let client = HttpClient::new(Default::default()).unwrap();

    // ConsoleUi assets are served from the embedded bundle.
    let shell = ui.asset("/console/").expect("console shell asset");
    assert!(shell.content_type.starts_with("text/html"));
    let shell_body = std::str::from_utf8(shell.bytes).unwrap();
    assert!(shell_body.contains("/console/assets/console.js"));
    assert!(shell_body.contains("/console/assets/console.css"));
    assert!(shell_body.contains("<div id=\"root\"></div>"));
    assert!(ui.asset("/console/assets/unknown.js").is_none());
    let not_found_asset = ui.asset("/console/404").expect("console 404 asset");
    assert!(not_found_asset.content_type.starts_with("text/html"));
    let not_found_body = std::str::from_utf8(not_found_asset.bytes).unwrap();
    assert!(not_found_body.contains("Page not found"));
    assert!(not_found_body.contains("/console/#/overview"));
    let script = ui
        .asset("/console/assets/console.js")
        .expect("console.js asset");
    assert!(script.content_type.starts_with("text/javascript"));
    let styles = ui
        .asset("/console/assets/console.css")
        .expect("console.css asset");
    assert!(styles.content_type.starts_with("text/css"));

    // Authority rejects unauthenticated/forged sessions and issues real HttpOnly session + CSRF.
    assert!(authority.console_session("").await.is_err());
    assert!(authority.console_session("forged").await.is_err());
    let login = client
        .send(
            HttpRequest::post(format!("{origin}/auth/local/login"))
                .header("Origin", &origin)
                .unwrap()
                .json(&serde_json::json!({"username":"admin","password":"isolated-dashboard-test-password"}))
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(login.status.is_success());
    let raw = login.headers["set-cookie"].to_str().unwrap().to_owned();
    assert!(raw.contains("HttpOnly"));
    let cookie = raw.split(';').next().unwrap().to_owned();
    let session: serde_json::Value = login.json().unwrap();
    let cookie_val = session["cookie"].as_str().unwrap();
    assert!(authority.console_session(cookie_val).await.is_ok());

    // Dashboard preview_placement and cached snapshot reads never rescan storage.
    let planned_bytes = ui.preview_placement(b"{\"revision\":1}".to_vec()).await?;
    let planned: serde_json::Value = serde_json::from_slice(&planned_bytes).unwrap();
    assert_eq!(planned["revision"], 1);
    let (a, b, c) = tokio::join!(ui.snapshot(), ui.snapshot(), ui.snapshot());
    let [a, b, c] = [a?, b?, c?];
    assert!(a == b && b == c);
    for bytes in [a, b, c] {
        let value: Snapshot = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(value.devices.len(), 3);
        assert_eq!(value.source, "preview");
    }
    assert_eq!(
        samples.load(Ordering::SeqCst),
        1,
        "page reads must not rescan storage"
    );
    let (step, mut cfg, mut g) = (Arc::<AtomicUsize>::default(), Settings::default(), vec![]);
    let f: fn(usize, &mut Snapshot) = |n, s| {
        let i = n.min(4);
        s.captured_at_ms = [1_000_000, 1_000_001, 1_000_002, 2_000_000, 500_000][i];
        s.performance.read_iops = Some([10., 30., 999., 4., 7.][i]);
        s.performance.write_iops = [None, Some(8.), Some(9.), Some(6.), Some(9.)][i];
        s.performance.p99_ms = Some([2., 5., 99., 3., 2.][i]);
        s.memory.rss_bytes = Some([100, 80, 999, 50, 30][i]);
        s.memory.accounted_bytes = [50, 90, 999, 40, 20][i];
        (s.history, s.candidates) = (vec![], vec!["c".repeat(2048); if n == 2 { 30 } else { 0 }]);
        s.jobs = vec![s.jobs[0].clone(); if n == 0 { 20 } else { 1 }];
    };
    cfg.interval = Duration::from_secs(1);
    let synth = Dashboard::new(Arc::new(Fixture(step.clone(), f)), cfg).await?;
    for want in 1..=5 {
        while step.load(Ordering::SeqCst) < want {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
        g.push(serde_json::from_slice::<Snapshot>(&synth.snapshot().await?).unwrap());
    }
    let (h, g3) = (&g[1].history[0], &g[3]);
    assert!(g[0].jobs.len() == 16 && h.rss_bytes == Some(100) && h.accounted_bytes == 90);
    assert!((h.read_iops, h.write_iops, h.p99_ms) == (Some(20.), Some(8.), Some(5.)));
    assert!(g[2].captured_at_ms == 1_000_001 && g3.history_hour[0].read_iops == Some(20.));
    assert!(g3.history.len() == 1 && g3.history_hour.len() == 2 && g[4].history_hour.len() == 1);
    synth.stop_sampling(Duration::from_secs(5)).await?;

    // Logout requires CSRF and invalidates the session.
    let no_csrf = client
        .send(
            HttpRequest::post(format!("{origin}/auth/logout"))
                .header("Origin", &origin)
                .unwrap()
                .header("Cookie", &cookie)
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_csrf.status, 401);
    let logout = client
        .send(
            HttpRequest::post(format!("{origin}/auth/logout"))
                .header("Origin", &origin)
                .unwrap()
                .header("Cookie", &cookie)
                .unwrap()
                .header("X-CSRF-Token", session["csrf_token"].as_str().unwrap())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(logout.status, 204);
    assert!(authority.console_session(cookie_val).await.is_err());
    server.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn console_serves_dynamic_split_js_chunks_and_rejects_unknown_assets() -> Result<()> {
    let assets_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("ui/dist-admin/assets");
    let mut split_chunks: Vec<(String, Vec<u8>)> = Vec::new();
    for entry in std::fs::read_dir(&assets_dir)? {
        let entry = entry?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = entry.file_name().into_string().ok() else {
            continue;
        };
        if name.ends_with(".js") && name != "console.js" {
            #[allow(clippy::disallowed_methods)]
            split_chunks.push((name, std::fs::read(&path)?));
        }
    }
    split_chunks.sort_by(|a, b| a.0.cmp(&b.0));
    assert!(
        !split_chunks.is_empty(),
        "expected React.lazy split .js chunks in {}",
        assets_dir.display()
    );

    let ui = Dashboard::new(
        Arc::new(Fixture(Arc::new(AtomicUsize::new(0)), |_, _| {})),
        Settings {
            interval: Duration::from_secs(60),
            history_samples: 120,
        },
    )
    .await?;

    let entry = ui
        .asset("/console/assets/console.js")
        .expect("console.js asset");
    assert!(entry.content_type.starts_with("text/javascript"));

    for (name, expected_bytes) in &split_chunks {
        let asset = ui
            .asset(&format!("/console/assets/{name}"))
            .unwrap_or_else(|| panic!("chunk {name} should be present"));
        assert!(
            asset.content_type.starts_with("text/javascript"),
            "chunk {name} should have text/javascript content-type"
        );
        assert_eq!(asset.bytes, expected_bytes.as_slice());
        let mut decoded = Vec::new();
        flate2::read::GzDecoder::new(asset.gzip).read_to_end(&mut decoded)?;
        assert_eq!(decoded, asset.bytes, "chunk {name} should survive gzip");
        assert_ne!(asset.etag, asset.gzip_etag);
    }

    assert!(ui.asset("/console/assets/unknown.js").is_none());
    Ok(())
}

#[test]
fn telemetry_rejects_nonfinite_metrics_oversized_fields_and_unbounded_history() -> Result<()> {
    let mut s: Snapshot =
        serde_json::from_str(include_str!("../examples/fixtures/overview.json")).unwrap();
    s.validate().unwrap();
    s.performance.p99_ms = Some(f64::NAN);
    assert!(s.validate().is_err());
    s.performance.p99_ms = None;
    s.runtime.name = "x".repeat(129);
    assert!(s.validate().is_err());
    s.runtime.name = "Gamja".into();
    s.history[0].read_iops = Some(f64::INFINITY);
    assert!(s.validate().is_err());
    s.history.resize(121, s.history[0].clone());
    assert!(s.validate().is_err());

    // PerformanceWindow derives rates from contracts::agent::IoTelemetryCounters without volume.
    let source = dashboard::provider::TelemetrySource::new(
        "pool-1",
        "agent-1",
        contracts::replication::ReplicaId([1; 16]),
        contracts::agent::IoCounterEpoch([1; 16]),
    );
    let initial = contracts::agent::IoTelemetryCounters::default();
    let mut window = dashboard::provider::PerformanceWindow::new();
    let baseline = window.sample(source.clone(), 10, initial);
    assert!(baseline.read_iops.is_none());
    assert!(baseline.p99_ms.is_none());
    let idle = window.sample(source.clone(), 11, initial);
    assert_eq!(idle.read_iops, Some(0.0));
    assert!(idle.p99_ms.is_none());
    let mut next = initial;
    next.reads = 10;
    next.read_bytes = 40_960;
    next.latency[15] = 10;
    let active = window.sample(source, 12, next);
    assert!(active.read_iops.unwrap_or(0.0) > 0.0);
    assert!(active.p99_ms.is_some());
    Ok(())
}
