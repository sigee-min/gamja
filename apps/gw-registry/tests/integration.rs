#![allow(clippy::unwrap_used)]
#![allow(clippy::disallowed_types)]
use auth::sigv4::sha256_hex;
use contracts::{
    ObjectCloning, ObjectService,
    table::{
        PartitionDirectoryPort, PlatformTableClient, PlatformTableEnsurePort, ScanReq, TablePort,
        TableScanPort,
        platform_specs::{registry_uploads_spec, shield_quarantine_spec},
    },
    test_support::MemTable,
};
use gamja_gw_registry::{RegistryGatewayConfig, RegistryGatewayNode, config::BootstrapSettings};
use http::HeaderMap;
use model::{DatasetId, Error, ObjectCondition, ObjectInfo, ObjectPage, Result};
use registry::{Action, Authorizer};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream},
    sync::{Arc, Mutex},
    time::Duration,
};
#[path = "integration/ecr.rs"]
mod ecr;
#[path = "integration/h2_multiplex.rs"]
mod h2_multiplex;

use transport::{
    MultiplexServices, ObjectServices, ServerConfig, TableServices,
    bootstrap::write_pki_files_atomic, start_multiplex_tls,
};

struct TestMtls {
    _dir: tempfile::TempDir,
    ca: Vec<u8>,
    srv_cert: Vec<u8>,
    srv_key: Vec<u8>,
    edge_cert: Vec<u8>,
    edge_key: Vec<u8>,
    vault_tls: gateway_kit::http::ClusterTlsSlot,
    client_tls_dir: std::path::PathBuf,
}

impl TestMtls {
    /// `PeerRole::Edge` client for the gateway's cluster mTLS `:5000` listener.
    fn edge_client(&self) -> transport::http_client::HttpClient {
        gateway_kit::http::test_support::cluster_peer_http_client(
            &self.edge_cert,
            &self.edge_key,
            &self.ca,
        )
    }

    /// `PeerRole::Edge` cluster TLS slot for raw HTTP/2 connections to the listener.
    fn edge_slot(&self) -> gateway_kit::http::ClusterTlsSlot {
        gateway_kit::http::ClusterTlsReloader::new()
            .install_material(&self.edge_cert, &self.edge_key, &self.ca)
            .unwrap()
    }
}

fn test_mtls() -> Result<TestMtls> {
    let dir = tempfile::tempdir().map_err(Error::backend)?;
    let now = pki::now_secs();
    let (mat, ca_auth) = pki::CaAuthority::generate("gw-registry-int-test", now)?;
    let ca = mat.cert_pem.into_bytes();
    let dns = ["localhost".to_owned()];
    let ips = [IpAddr::V4(Ipv4Addr::LOCALHOST)];
    let issue = |serial: u64, role: pki::PeerRole, node_id: &str| -> Result<(Vec<u8>, Vec<u8>)> {
        let kp = pki::generate_keypair_and_pop(|_| b"pop".to_vec())?;
        let signed = ca_auth.sign_leaf(&pki::LeafCertSpec {
            serial,
            role,
            node_id,
            dns_names: &dns,
            ip_addrs: &ips,
            pubkey_sec1: &kp.pubkey_sec1,
            now_unix_secs: now,
            ttl_secs: 3600,
        })?;
        Ok((signed.cert_pem.into_bytes(), kp.key_pem.as_bytes().to_vec()))
    };
    let (srv_cert, srv_key) = issue(10, pki::PeerRole::Agent, "agent-1")?;
    let (cli_cert, cli_key) = issue(11, pki::PeerRole::GatewayRegistry, "gw-registry-1")?;
    let (edge_cert, edge_key) = issue(12, pki::PeerRole::Edge, "edge-1")?;
    let (cert, key) = issue(13, pki::PeerRole::IdVault, "vault-1")?;
    let vault_tls =
        gateway_kit::http::ClusterTlsReloader::new().install_material(&cert, &key, &ca)?;
    let client_tls_dir = dir.path().join("client-tls");
    write_pki_files_atomic(&client_tls_dir, &ca, &cli_cert, &cli_key)?;
    Ok(TestMtls {
        _dir: dir,
        ca,
        srv_cert,
        srv_key,
        edge_cert,
        edge_key,
        vault_tls,
        client_tls_dir,
    })
}

type ObjectMap = BTreeMap<(u64, String), (ObjectInfo, Vec<u8>)>;

#[derive(Default)]
struct MemObjects(Mutex<ObjectMap>);

impl ObjectCloning for MemObjects {
    fn domain_id(&self) -> [u8; 16] {
        [2; 16]
    }
    fn max_bytes(&self) -> u64 {
        u64::MAX
    }
    fn clone_object(
        &self,
        domain: [u8; 16],
        source: &ObjectInfo,
        target: &str,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        if domain != [2; 16] {
            return Err(Error::InvalidArgument("unknown cloning domain".into()));
        }
        let data = self
            .0
            .lock()
            .unwrap()
            .get(&(source.dataset_id.0, source.key.clone()))
            .map(|(_, bytes)| bytes.clone())
            .ok_or(Error::NotFound)?;
        self.put_object_bytes(source.dataset_id, target, &data, condition, metadata)
            .map(model::PutOutcome::into_info)
    }
    fn compose_objects(
        &self,
        domain: [u8; 16],
        sources: &[ObjectInfo],
        target: &str,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        if domain != [2; 16] {
            return Err(Error::InvalidArgument("unknown cloning domain".into()));
        }
        let first = sources
            .first()
            .ok_or_else(|| Error::InvalidArgument("compose requires at least one source".into()))?;
        let mut combined = Vec::new();
        {
            let map = self.0.lock().unwrap();
            for source in sources {
                if source.dataset_id != first.dataset_id {
                    return Err(Error::InvalidArgument(
                        "compose sources must share one dataset".into(),
                    ));
                }
                let (_, bytes) = map
                    .get(&(source.dataset_id.0, source.key.clone()))
                    .ok_or(Error::NotFound)?;
                combined.extend_from_slice(bytes);
            }
        }
        self.put_object_bytes(first.dataset_id, target, &combined, condition, metadata)
            .map(model::PutOutcome::into_info)
    }
}

impl ObjectService for MemObjects {
    fn cloning(&self) -> Option<&dyn ObjectCloning> {
        Some(self)
    }
    fn head_object(&self, ds: DatasetId, key: &str) -> Result<ObjectInfo> {
        let g = self.0.lock().unwrap();
        g.get(&(ds.0, key.into()))
            .map(|(i, _)| i.clone())
            .ok_or(Error::NotFound)
    }
    fn put_object(
        &self,
        ds: DatasetId,
        k: &str,
        r: &mut dyn Read,
        c: ObjectCondition,
        m: &[u8],
    ) -> Result<model::PutOutcome> {
        let mut buf = Vec::new();
        r.read_to_end(&mut buf)?;
        self.put_object_bytes(ds, k, &buf, c, m)
    }
    fn put_object_bytes(
        &self,
        ds: DatasetId,
        k: &str,
        b: &[u8],
        _: ObjectCondition,
        m: &[u8],
    ) -> Result<model::PutOutcome> {
        let mut map = self.0.lock().unwrap();
        let g = map.len() as u64 + 1;
        let f = model::FileReference {
            export_id: [2; 16],
            inode: g,
            generation: g,
            change: g,
        };
        let info = ObjectInfo::from_file(
            ds,
            k.into(),
            f,
            b.len() as u64,
            Some(model::ChunkId::from_bytes(b)),
            m.to_vec(),
            Some(1_700_000_000),
        )?;
        map.insert((ds.0, k.into()), (info.clone(), b.to_vec()));
        Ok(model::PutOutcome::Committed {
            stored_bytes: info.size,
            info,
        })
    }
    fn get_range(&self, obj: &ObjectInfo, off: u64, len: u64, out: &mut dyn Write) -> Result<()> {
        let map = self.0.lock().unwrap();
        let (_, data) = map
            .get(&(obj.dataset_id.0, obj.key.clone()))
            .ok_or(Error::NotFound)?;
        out.write_all(&data[off as usize..(off + len) as usize])?;
        Ok(())
    }
    fn delete_object(&self, ds: DatasetId, key: &str, _: ObjectCondition) -> Result<()> {
        self.0.lock().unwrap().remove(&(ds.0, key.into()));
        Ok(())
    }
    fn list_objects(
        &self,
        ds: DatasetId,
        pfx: &str,
        after: Option<&str>,
        lim: usize,
    ) -> Result<ObjectPage> {
        let map = self.0.lock().unwrap();
        let objects = map
            .iter()
            .filter(|((d, k), _)| {
                *d == ds.0 && k.starts_with(pfx) && after.is_none_or(|a| k.as_str() > a)
            })
            .take(lim)
            .map(|(_, (i, _))| i.clone())
            .collect();
        Ok(ObjectPage {
            objects,
            next_cursor: None,
        })
    }
    fn rename_object(&self, ds: DatasetId, src: &str, dst: &str) -> Result<()> {
        let mut map = self.0.lock().unwrap();
        let (mut info, data) = map.remove(&(ds.0, src.into())).ok_or(Error::NotFound)?;
        info.key = dst.into();
        map.insert((ds.0, dst.into()), (info, data));
        Ok(())
    }
}

fn mount_tables(mem: &Arc<MemTable>) -> TableServices {
    let mut svc = TableServices::new(Arc::clone(mem) as Arc<dyn TablePort>);
    svc.directory = Some(Arc::clone(mem) as Arc<dyn PartitionDirectoryPort>);
    svc.platform_ensure = Some(Arc::clone(mem) as Arc<dyn PlatformTableEnsurePort>);
    svc
}

/// Boot the credential authority (the id-vault/Console writer role) over the shared platform
/// tables so `_gamja.auth.sessions` holds the auth master before a gateway starts: the gateway
/// only opens its `Authority` read-only and fails closed until that state exists.
async fn seed_credential_authority(mem: &Arc<MemTable>) -> Result<Arc<auth::Authority>> {
    let cfg = auth::OriginAuthFileSettings {
        allow_insecure_loopback: true,
        ..Default::default()
    }
    .to_auth_config()?;
    auth::Authority::new(PlatformTableClient::from_unified(Arc::clone(mem)), cfg).await
}

struct AllowAll;

#[async_trait::async_trait]
impl Authorizer for AllowAll {
    async fn authorize(
        &self,
        _: &registry::ClientPeer,
        _: &HeaderMap,
        _: Option<&str>,
        _: Action,
    ) -> Result<Option<String>> {
        Ok(Some("test-registry-user".into()))
    }
    fn challenge(&self, _: Option<&str>, _: Action) -> String {
        "Basic realm=\"test\"".into()
    }
}

#[tokio::test]
async fn registry_gateway_readyz_v2_single_pass_object_storage_and_range_lazy_pull() -> Result<()> {
    let objs = Arc::new(MemObjects::default());
    let mem_tables = Arc::new(MemTable::new());
    let services = MultiplexServices::default()
        .with_objects(ObjectServices::scoped().with_scope("protocol:registry", objs.clone()))
        .with_table(mount_tables(&mem_tables));
    let mtls = test_mtls()?;
    let agent = start_multiplex_tls(
        ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        services,
        &mtls.srv_cert,
        &mtls.srv_key,
        &mtls.ca,
    )?;
    seed_credential_authority(&mem_tables).await?;
    let make_cfg = || {
        let mut cfg = RegistryGatewayConfig::default();
        cfg.base.bind = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        cfg.base.metrics_bind = Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
        cfg.origin.public_origin = "http://127.0.0.1:5000".into();
        cfg.origin.allow_insecure_loopback = true;
        cfg.base.bootstrap = Some(BootstrapSettings {
            controller_seeds: Vec::new(),
            join_token: None,
            pki_dir: None,
            node_id: None,
            agent_addr: Some(agent.address().to_string()),
            tls_dir: Some(mtls.client_tls_dir.clone()),
            cert_dns: Vec::new(),
            cert_ips: Vec::new(),
        });
        cfg
    };
    let gw =
        RegistryGatewayNode::start_with_authorizer(make_cfg(), Some(Arc::new(AllowAll))).await?;
    let gw_b =
        RegistryGatewayNode::start_with_authorizer(make_cfg(), Some(Arc::new(AllowAll))).await?;

    // 1. /readyz + /v2/ discovery + monolithic empty blob upload.
    let mut probe =
        TcpStream::connect_timeout(&gw.metrics_addr().expect("metrics"), Duration::from_secs(2))?;
    probe.write_all(b"GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
    let mut raw = String::new();
    probe.read_to_string(&mut raw)?;
    assert!(raw.starts_with("HTTP/1.1 200"));

    let client = mtls.edge_client();
    let base = format!("https://{}/v2", gw.registry_addr());
    let base_b = format!("https://{}/v2", gw_b.registry_addr());
    assert_eq!(
        client
            .send(transport::http_client::HttpRequest::get(format!("{base}/")))
            .await
            .unwrap()
            .status,
        200
    );
    h2_multiplex::assert_concurrent_h2_streams(&mtls, gw.registry_addr()).await;
    let empty = format!("sha256:{}", sha256_hex(b""));
    assert_eq!(
        client
            .send(
                transport::http_client::HttpRequest::post(format!(
                    "{base}/team/app/blobs/uploads/?digest={empty}"
                ))
                .header("content-length", "0")
                .unwrap(),
            )
            .await
            .unwrap()
            .status,
        201
    );
    assert_eq!(
        client
            .send(transport::http_client::HttpRequest::head(format!(
                "{base}/team/app/blobs/{empty}"
            )))
            .await
            .unwrap()
            .status,
        200
    );

    // 2. FastCDC chunked upload across two stateless replicas + cross-repo dedup + 206/416 lazy pull.
    let mut seed = 0x1234_5678_9abc_def0u64;
    let layer: Vec<u8> = (0..320 * 1024)
        .map(|_| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed as u8
        })
        .collect();
    let d = format!("sha256:{}", sha256_hex(&layer));
    let init = client
        .send(transport::http_client::HttpRequest::post(format!(
            "{base}/models/safetensors/blobs/uploads/"
        )))
        .await
        .unwrap();
    assert_eq!(init.status, 202);
    let loc = init.headers["location"].to_str().unwrap().to_owned();
    let p = loc.strip_prefix("http://127.0.0.1:5000/v2").unwrap_or(&loc);
    // Stream the 320 KiB chunk to replica B, then finalize on replica A!
    let patch = client
        .send(
            transport::http_client::HttpRequest::patch(format!("{base_b}{p}"))
                .header("content-type", "application/octet-stream")
                .unwrap()
                .header("content-range", &format!("0-{}", layer.len() - 1))
                .unwrap()
                .body(layer.clone()),
        )
        .await
        .unwrap();
    assert_eq!(patch.status, 202);
    assert_eq!(
        client
            .send(transport::http_client::HttpRequest::put(format!(
                "{base}{p}?digest={d}"
            )))
            .await
            .unwrap()
            .status,
        201
    );

    let hex = d.strip_prefix("sha256:").unwrap();
    let repo_key = |repo: &str| {
        format!(
            "private/blobs/{}/{hex}/",
            model::hex::encode(repo.as_bytes())
        )
    };
    assert_eq!(
        objs.0
            .lock()
            .unwrap()
            .keys()
            .filter(|(_, k)| k.starts_with("cdc/chunks/"))
            .count(),
        0
    );
    assert!(
        objs.0
            .lock()
            .unwrap()
            .keys()
            .any(|(ds, key)| *ds == model::DatasetId::SYSTEM.0
                && key.starts_with(&repo_key("models/safetensors")))
    );
    let u2 = format!("{base}/models/safetensors-v2/blobs/uploads/?digest={d}");
    assert_eq!(
        client
            .send(transport::http_client::HttpRequest::post(u2).body(layer.clone()))
            .await
            .unwrap()
            .status,
        201
    );
    assert!(
        objs.0
            .lock()
            .unwrap()
            .keys()
            .any(|(ds, key)| *ds == model::DatasetId::SYSTEM.0
                && key.starts_with(&repo_key("models/safetensors-v2")))
    );

    let url = format!("{base_b}/models/safetensors/blobs/{d}");
    let part = client
        .send(
            transport::http_client::HttpRequest::get(&url)
                .header("range", "bytes=100000-104095")
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(part.status, 206);
    assert_eq!(part.headers["accept-ranges"], "bytes");
    assert_eq!(
        part.headers["content-range"],
        format!("bytes 100000-104095/{}", layer.len()).as_str()
    );
    assert_eq!(&part.body[..], &layer[100_000..104_096]);

    let hd = client
        .send(
            transport::http_client::HttpRequest::head(&url)
                .header("range", "bytes=0-63")
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(hd.status, 206);
    assert_eq!(hd.headers["accept-ranges"], "bytes");
    assert_eq!(hd.headers["content-length"], "64");
    assert_eq!(
        hd.headers["content-range"],
        format!("bytes 0-63/{}", layer.len()).as_str()
    );
    assert_eq!(
        client
            .send(
                transport::http_client::HttpRequest::get(&url)
                    .header("range", "bytes=9999999-")
                    .unwrap(),
            )
            .await
            .unwrap()
            .status,
        416
    );

    let uploads_tid = PlatformTableClient::from_unified(Arc::clone(&mem_tables))
        .ensure_table(&registry_uploads_spec())?;
    let leaked_intents: Vec<_> = mem_tables
        .scan(&ScanReq {
            table_id: uploads_tid,
            index_name: None,
            filter: None,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: true,
            limit: 128,
            segment: 0,
            total_segments: 1,
            exclusive_start_key: None,
        })?
        .items
        .into_iter()
        .filter(|it| {
            matches!(
                it.get("record_kind"),
                Some(contracts::table::AttributeValue::S(k)) if k == "intent"
            )
        })
        .collect();
    assert!(
        leaked_intents.is_empty(),
        "no leaked upload intents: {leaked_intents:?}"
    );
    gw_b.shutdown().await?;
    gw.shutdown().await?;
    agent.shutdown()?;
    Ok(())
}

mod test_rs256 {
    use auth::sigv4::sha256_hex;
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use serde_json::{Value, json};
    use std::cmp::Ordering;

    pub const N_B64: &str = "0gfAvmldUuMyvPgbEDPy3LWyy25cXUdBvkJubekItQDjXO0uEjPvxlyyNmF_NadprBCFMWYpJBiTW2zzgX6VzRNG6JfJNJC2vzGlIqU1YUSCuulAku7T9LeXFmRsBVQRwl309hE14PzfOwZgbDun0FD8g0UUTRFQWYxhwD7gVniMr0uwpSY3XtFp1IUvWGErlwf7Mgj0sxcWYsotQxVH05k3AGkJMLdRsrujsBjPXd61TX8GSX4IYIOoQA-5G3AiyLo5msJ_iBH1qa3MstpVQ9PM3-9Hf1sP2cXMUf5fsDwitH2QVMlEr_MQOrRLXUMUp5595gW7MrCsEKVYH8nWWQ";
    pub const E_B64: &str = "AQAB";
    const N_HEX: &str = "d207c0be695d52e332bcf81b1033f2dcb5b2cb6e5c5d4741be426e6de908b500e35ced2e1233efc65cb236617f35a769ac10853166292418935b6cf3817e95cd1346e897c93490b6bf31a522a535614482bae94092eed3f4b79716646c055411c25df4f61135e0fcdf3b06606c3ba7d050fc8345144d1150598c61c03ee056788caf4bb0a526375ed169d4852f58612b9707fb3208f4b3171662ca2d431547d3993700690930b751b2bba3b018cf5ddeb54d7f06497e086083a8400fb91b7022c8ba399ac27f8811f5a9adccb2da5543d3ccdfef477f5b0fd9c5cc51fe5fb03c22b47d9054c944aff3103ab44b5d4314a79e7de605bb32b0ac10a5581fc9d659";
    const D_HEX: &str = "3fe165c94448c336212f8292d0a9cc3b3ef463956c785e7ceb7e4f1214e7b60dd0196a7631c9242b83f41c40292dcb7e837bfed6d888b8d6d4b2e0ff6b2a722b8eaa6982090b78dc6c68901e6a7b42db509bc2e80608a7e4ed960194879a53489782764805520add3e94384b498017796fb86dc0abfd08c0148c730ac2d4fed75c099d8dcbb549abe4e2b9f0c1262c0de3b00dcbad70ad0a9a21e615eb4db84932582b52b63e186bd41141635e4e11197433d9c9b9753c29e1ff9f41563c833241de8b099ca1bdf473e2e999db4ba0b427b62b6000234e344abd394d59e83b4106fc8fa5f9d4983fe1029c254fc3290fdbf06ec295b121bb0d3d4a115c92acd5";

    fn from_be(b: &[u8; 256]) -> [u64; 32] {
        std::array::from_fn(|i| {
            u64::from_be_bytes(b[256 - (i + 1) * 8..256 - i * 8].try_into().unwrap())
        })
    }
    fn from_hex(h: &str) -> [u64; 32] {
        from_be(&std::array::from_fn(|i| {
            u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).unwrap()
        }))
    }
    fn mul_mod(a: &[u64; 32], b: &[u64; 32], m: &[u64; 32]) -> [u64; 32] {
        let mut p = [0u64; 64];
        for i in 0..32 {
            let mut c = 0u128;
            for j in 0..32 {
                let v = u128::from(a[i]) * u128::from(b[j]) + u128::from(p[i + j]) + c;
                (p[i + j], c) = (v as u64, v >> 64);
            }
            p[i + 32] = c as u64;
        }
        let mut r = [0u64; 33];
        for bit in (0..4096).rev() {
            let mut c = (p[bit / 64] >> (bit % 64)) & 1;
            for x in &mut r {
                let nxt = (*x >> 63) & 1;
                (*x, c) = ((*x << 1) | c, nxt);
            }
            let ge = r[32] != 0
                || (0..32)
                    .rev()
                    .find_map(|i| match r[i].cmp(&m[i]) {
                        Ordering::Equal => None,
                        o => Some(o != Ordering::Less),
                    })
                    .unwrap_or(true);
            if ge {
                let mut bw = 0u128;
                for i in 0..32 {
                    let d = u128::from(r[i]).wrapping_sub(u128::from(m[i]) + bw);
                    (r[i], bw) = (d as u64, (d >> 127) & 1);
                }
                r[32] = r[32].wrapping_sub(bw as u64);
            }
        }
        r[..32].try_into().unwrap()
    }
    pub fn sign_jwt(claims: &Value, kid: &str) -> String {
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(json!({"alg":"RS256","typ":"JWT","kid":kid}).to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let hex = sha256_hex(input.as_bytes());
        let digest: [u8; 32] =
            std::array::from_fn(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap());
        const PFX: [u8; 19] = [
            0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x01, 0x05, 0x00, 0x04, 0x20,
        ];
        let mut em = [0xffu8; 256];
        (em[0], em[1]) = (0, 1);
        let t = 256 - PFX.len() - digest.len();
        em[t - 1] = 0;
        em[t..t + PFX.len()].copy_from_slice(&PFX);
        em[t + PFX.len()..].copy_from_slice(&digest);
        let (n, d, mut cur, mut acc) = (from_hex(N_HEX), from_hex(D_HEX), from_be(&em), [0u64; 32]);
        acc[0] = 1;
        for limb in d {
            for bit in 0..64 {
                if (limb >> bit) & 1 == 1 {
                    acc = mul_mod(&acc, &cur, &n);
                }
                cur = mul_mod(&cur, &cur, &n);
            }
        }
        let mut sig = [0u8; 256];
        for (i, l) in acc.iter().enumerate() {
            sig[256 - (i + 1) * 8..256 - i * 8].copy_from_slice(&l.to_be_bytes());
        }
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig))
    }
}

#[tokio::test]
async fn registry_gateway_syncs_quarantine_from_agent_and_rejects_pushes_with_403() -> Result<()> {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use contracts::security_shield::{QuarantineTarget, QuarantinedPrincipal};
    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // Start a tiny local mock OIDC IdP serving discovery + JWKS.
    let oidc_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://{}", oidc_listener.local_addr().unwrap());
    let iss_bg = issuer.clone();
    let oidc_task = tokio::spawn(async move {
        #[allow(clippy::disallowed_methods)]
        while let Ok((mut s, _)) = oidc_listener.accept().await {
            let iss = iss_bg.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let Ok(n) = s.read(&mut buf).await else {
                    return;
                };
                let path = String::from_utf8_lossy(&buf[..n])
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/")
                    .to_owned();
                let (st, b) = match path.as_str() {
                    "/.well-known/openid-configuration" => (
                        "200 OK",
                        json!({
                            "issuer": iss,
                            "jwks_uri": format!("{iss}/jwks"),
                            "response_types_supported": ["id_token"],
                            "subject_types_supported": ["public"],
                            "id_token_signing_alg_values_supported": ["RS256"]
                        })
                        .to_string(),
                    ),
                    "/jwks" => (
                        "200 OK",
                        json!({
                            "keys": [{
                                "kty": "RSA",
                                "kid": "k1",
                                "alg": "RS256",
                                "use": "sig",
                                "n": test_rs256::N_B64,
                                "e": test_rs256::E_B64
                            }]
                        })
                        .to_string(),
                    ),
                    _ => ("404 Not Found", "{}".into()),
                };
                let resp = format!(
                    "HTTP/1.1 {st}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                    b.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    let objs = Arc::new(MemObjects::default());
    let mem_tables = Arc::new(MemTable::new());
    let platform = PlatformTableClient::from_unified(Arc::clone(&mem_tables));
    let quarantine_tid = platform.ensure_table(&shield_quarantine_spec())?;
    let services = MultiplexServices::default()
        .with_objects(ObjectServices::scoped().with_scope("protocol:registry", objs))
        .with_table(mount_tables(&mem_tables));
    let mtls = test_mtls()?;
    let agent = start_multiplex_tls(
        ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        services,
        &mtls.srv_cert,
        &mtls.srv_key,
        &mtls.ca,
    )?;

    let mut cfg = RegistryGatewayConfig::default();
    cfg.base.bind = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    cfg.base.metrics_bind = None;
    cfg.origin.public_origin = "http://127.0.0.1:5000".into();
    cfg.origin.allow_insecure_loopback = true;
    cfg.auth.oidc = Some(gamja_gw_registry::config::OidcSettings {
        issuer: issuer.clone(),
        client_id: "gamja-registry".into(),
        allowed_algorithms: vec!["RS256".into()],
        approved_endpoint_origins: vec![],
    });
    cfg.base.bootstrap = Some(BootstrapSettings {
        controller_seeds: vec![],
        join_token: None,
        pki_dir: None,
        node_id: None,
        agent_addr: Some(agent.address().to_string()),
        tls_dir: Some(mtls.client_tls_dir.clone()),
        cert_dns: Vec::new(),
        cert_ips: Vec::new(),
    });

    let authority = auth::Authority::new(
        PlatformTableClient::from_unified(mem_tables.clone()),
        cfg.build_auth_config()?,
    )
    .await?;
    let vault = gateway_kit::http::test_support::web_identity::MockIdVault::spawn(
        authority,
        mtls.vault_tls.clone(),
    )
    .await;
    cfg.id_vault_url = vault.url();
    let gw = RegistryGatewayNode::start(cfg).await?;
    let auth = gw.authority().unwrap();
    let seed_store = auth::authz::AuthzStore::new(
        PlatformTableClient::from_unified(Arc::clone(&mem_tables)),
        Default::default(),
    )?;
    let root = auth::authz::ActorAuthority::root();
    seed_store.upsert_namespace(
        &root,
        auth::authz::UpsertNamespaceInput {
            namespace: "root".into(),
            display_name: None,
            description: None,
            boundary_policy_json: None,
        },
    )?;
    seed_store.upsert_policy(
        &root,
        auth::authz::UpsertPolicyInput {
            namespace: "root".into(),
            name: "builder-pol".into(),
            description: None,
            policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["registry:*"],"Resource":"*"}]}"#.into(),
        },
    )?;
    seed_store.upsert_role(
        &root,
        auth::authz::UpsertRoleInput {
            namespace: "root".into(),
            name: "builder".into(),
            description: None,
            trust_policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"gamja:sub":"mallory"}}}]}"#.into(),
            attached_policies: vec!["builder-pol".into()],
            inline_policy_json: None,
            permission_boundary: None,
            max_session_secs: 3600,
            allow_console_admin: false,
            enabled: true,
        },
    )?;
    auth.sync_authz_epoch()?;
    let now = model::time::now_secs();
    let jwt = test_rs256::sign_jwt(
        &json!({
            "iss": issuer,
            "sub": "mallory",
            "aud": "gamja-registry",
            "iat": now,
            "exp": now + 600,
        }),
        "k1",
    );
    let basic = format!("Basic {}", STANDARD.encode(format!("builder:{jwt}")));
    // Model the HTTPS ingress on the verified Edge mTLS hop for every credential request.
    let client = mtls.edge_client();
    let base = format!("https://{}/v2", gw.registry_addr());
    let empty = format!("sha256:{}", sha256_hex(b""));

    let push = || {
        client.send(
            transport::http_client::HttpRequest::post(format!(
                "{base}/team/app/blobs/uploads/?digest={empty}"
            ))
            .header("host", "127.0.0.1:5000")
            .unwrap()
            .header("x-forwarded-proto", "https")
            .unwrap()
            .header("authorization", &basic)
            .unwrap()
            .header("content-length", "0")
            .unwrap(),
        )
    };
    vault
        .offline
        .store(true, std::sync::atomic::Ordering::Release);
    assert_eq!(push().await.unwrap().status, 503);
    vault
        .offline
        .store(false, std::sync::atomic::Ordering::Release);
    assert_eq!(push().await.unwrap().status, 201);

    // 2. Quarantine `mallory` in `_gamja.shield.quarantine` -> sync into gw-registry!
    let q = QuarantinedPrincipal {
        target: QuarantineTarget {
            principal_id: "mallory".into(),
            reason: "ransomware suspected".into(),
            worm_lock_id: None,
        },
        incident_id: "inc-reg-1".into(),
        quarantined_at_ms: now * 1000,
        quarantined_by: "controller".into(),
    };
    mem_tables.transact_write(&contracts::shield::put_quarantine_record_transact(
        quarantine_tid,
        &q,
        None,
    )?)?;
    gw.sync_quarantine_now()?;
    assert!(gw.authority().unwrap().is_quarantined("mallory"));

    // Quarantined push is rejected with 403 DENIED; pull remains allowed until block_reads=true.
    let blocked_push = push().await.unwrap();
    assert_eq!(blocked_push.status, 403);

    let allowed_pull = client
        .send(
            transport::http_client::HttpRequest::head(format!("{base}/team/app/blobs/{empty}"))
                .header("host", "127.0.0.1:5000")
                .unwrap()
                .header("x-forwarded-proto", "https")
                .unwrap()
                .header("authorization", &basic)
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(allowed_pull.status, 200);

    gw.authority().unwrap().set_quarantine_block_reads(true);
    let blocked_pull = client
        .send(
            transport::http_client::HttpRequest::head(format!("{base}/team/app/blobs/{empty}"))
                .header("host", "127.0.0.1:5000")
                .unwrap()
                .header("x-forwarded-proto", "https")
                .unwrap()
                .header("authorization", &basic)
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(blocked_pull.status, 403);

    // 3. Clearing quarantine restores pushes cleanly.
    mem_tables.transact_write(&contracts::shield::delete_quarantine_record_transact(
        quarantine_tid,
        "mallory",
    ))?;
    gw.sync_quarantine_now()?;
    assert!(!gw.authority().unwrap().is_quarantined("mallory"));
    let restored_push = client
        .send(
            transport::http_client::HttpRequest::post(format!(
                "{base}/team/app/blobs/uploads/?digest={empty}"
            ))
            .header("host", "127.0.0.1:5000")
            .unwrap()
            .header("x-forwarded-proto", "https")
            .unwrap()
            .header("authorization", &basic)
            .unwrap()
            .header("content-length", "0")
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(restored_push.status, 201);

    // 4. Role-First JWT assume (Basic role:jwt & Bearer jwt via role_claim) with PrincipalTag/tenant_id isolation.
    seed_store.upsert_policy(
        &root,
        auth::authz::UpsertPolicyInput {
            namespace: "root".into(),
            name: "tenant-repo-pol".into(),
            description: None,
            policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["registry:Discover","registry:Pull","registry:Push"],"Resource":["arn:gamja:registry:us-east-1:root:catalog","arn:gamja:registry:us-east-1:root:repository/${aws:PrincipalTag/tenant_id}/*"]}]}"#.into(),
        },
    )?;
    seed_store.upsert_role(
        &root,
        auth::authz::UpsertRoleInput {
            namespace: "root".into(),
            name: "tenant-pusher".into(),
            description: None,
            trust_policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity"}]}"#.into(),
            attached_policies: vec!["tenant-repo-pol".into()],
            inline_policy_json: None,
            permission_boundary: None,
            max_session_secs: 3600,
            allow_console_admin: false,
            enabled: true,
        },
    )?;
    auth.sync_authz_epoch()?;

    let tenant_jwt = test_rs256::sign_jwt(
        &json!({
            "iss": issuer,
            "sub": "tenant-ci",
            "aud": "gamja-registry",
            "iat": now,
            "exp": now + 600,
            "role": "tenant-pusher",
            "https://aws.amazon.com/tags": {
                "principal_tags": { "tenant_id": "acme" }
            }
        }),
        "k1",
    );
    let tenant_basic = format!(
        "Basic {}",
        STANDARD.encode(format!("tenant-pusher:{tenant_jwt}"))
    );
    let tenant_bearer = format!("Bearer {tenant_jwt}");

    for auth_hdr in [&tenant_basic, &tenant_bearer] {
        let own_push = client
            .send(
                transport::http_client::HttpRequest::post(format!(
                    "{base}/acme/svc/blobs/uploads/?digest={empty}"
                ))
                .header("host", "127.0.0.1:5000")
                .unwrap()
                .header("x-forwarded-proto", "https")
                .unwrap()
                .header("authorization", auth_hdr)
                .unwrap()
                .header("content-length", "0")
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(own_push.status, 201);

        let foreign_push = client
            .send(
                transport::http_client::HttpRequest::post(format!(
                    "{base}/beta/svc/blobs/uploads/?digest={empty}"
                ))
                .header("host", "127.0.0.1:5000")
                .unwrap()
                .header("x-forwarded-proto", "https")
                .unwrap()
                .header("authorization", auth_hdr)
                .unwrap()
                .header("content-length", "0")
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(foreign_push.status, 403);
    }

    oidc_task.abort();
    gw.shutdown().await?;
    agent.shutdown()?;
    Ok(())
}
