#![allow(clippy::expect_used, clippy::unwrap_used)]
#![allow(clippy::disallowed_types)]
use std::{collections::BTreeMap, net::SocketAddr, path::Path, sync::Arc, time::Duration};

use crate::{Config, Gateway};
use bytes::Bytes;
use contracts::ObjectService;
use hmac::{Hmac, KeyInit, Mac};
use http_body_util::{BodyExt, Full};
use md5::Digest;
use model::*;
use sha2::Sha256;
use tokio::io::AsyncWriteExt;

pub const ACCESS: &str = "test-access";
pub const SECRET: &str = "test-secret";

pub struct StaticDirectory(BTreeMap<String, DatasetId>);

impl StaticDirectory {
    pub fn new(entries: impl IntoIterator<Item = (&'static str, DatasetId)>) -> Arc<Self> {
        Arc::new(Self(
            entries
                .into_iter()
                .map(|(k, v)| (k.to_owned(), v))
                .collect(),
        ))
    }
}

impl contracts::containers::Directory for StaticDirectory {
    fn containers(
        &self,
        kind: contracts::containers::Kind,
    ) -> Result<Vec<contracts::containers::Container>> {
        if kind != contracts::containers::Kind::Bucket {
            return Ok(Vec::new());
        }
        Ok(self
            .0
            .iter()
            .map(|(name, ds)| contracts::containers::Container {
                kind: contracts::containers::Kind::Bucket,
                id: name.clone(),
                name: name.clone(),
                dataset: ds.0,
                revision: 1,
                slot: 0,
                read_only: false,
                creation_token: Some(contracts::containers::bucket_creation_token(name, 1, 1)),
            })
            .collect())
    }
    fn create(&self, _: contracts::containers::Create) -> Result<contracts::containers::Container> {
        Err(Error::InvalidArgument("static test directory".into()))
    }
    fn delete(&self, _: contracts::containers::Kind, _: &str, _: u64) -> Result<()> {
        Err(Error::InvalidArgument("static test directory".into()))
    }
    fn enter(&self, _: DatasetId) -> Result<Box<dyn Send + Sync>> {
        Ok(Box::new(()))
    }
    fn bucket(&self, name: &str) -> Result<DatasetId> {
        self.0.get(name).copied().ok_or(Error::NotFound)
    }
}

pub struct Running {
    pub gateway: Gateway,
    pub address: SocketAddr,
    stop: tokio::sync::oneshot::Sender<()>,
    task: tokio::task::JoinHandle<Result<()>>,
}

impl Running {
    pub async fn start(store: Arc<dyn ObjectService>, path: &Path) -> Self {
        Self::start_cfg(store, path, |_| {}).await
    }
    pub async fn start_cfg(
        store: Arc<dyn ObjectService>,
        _path: &Path,
        adj: impl FnOnce(&mut Config),
    ) -> Self {
        let mut cfg = Config::new(
            super::in_memory_persistent_state(),
            StaticDirectory::new([("test-bucket", DatasetId(1))]),
        );
        (cfg.limits.max_object_bytes, cfg.limits.max_spool_bytes) = (8 << 20, 64 << 20);
        cfg.limits.request_timeout = Duration::from_secs(10);
        (cfg.limits.max_active_requests, cfg.limits.max_connections) = (4, 64);
        adj(&mut cfg);
        if cfg.security.credential_provider.is_none() {
            struct ConfiguredBucketsProvider(Vec<String>);
            #[async_trait::async_trait]
            impl crate::CredentialProvider for ConfiguredBucketsProvider {
                async fn lookup(
                    &self,
                    access_key: &str,
                ) -> Result<Option<crate::SigningCredential>> {
                    Ok((access_key == ACCESS).then(|| crate::SigningCredential {
                        secret_key: SECRET.into(),
                        session_token: None,
                        expires_at: None,
                        principal: format!("user:{access_key}"),
                    }))
                }
                async fn authorize(
                    &self,
                    access_key: &str,
                    _: Option<&str>,
                    action: &str,
                    resource: &str,
                ) -> Result<bool> {
                    if access_key != ACCESS {
                        return Ok(false);
                    }
                    if action == "s3:ListAllMyBuckets" && resource == "*" {
                        return Ok(true);
                    }
                    let Ok(s3) = contracts::authz::parse_s3_arn(resource) else {
                        return Ok(false);
                    };
                    Ok(self.0.contains(&s3.bucket))
                }
            }
            let buckets = cfg
                .security
                .bucket_directory
                .containers(contracts::containers::Kind::Bucket)
                .unwrap()
                .into_iter()
                .map(|c| c.name)
                .collect();
            cfg.security.credential_provider = Some(Arc::new(ConfiguredBucketsProvider(buckets)));
        }
        Self::serve_config(store, cfg).await
    }
    pub async fn serve_config(store: Arc<dyn ObjectService>, cfg: Config) -> Self {
        let gw = Gateway::new(store, cfg).unwrap();
        let handle = gw.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (stop, rx) = tokio::sync::oneshot::channel();
        let task =
            tokio::spawn(async move { gw.serve(listener, None, async { _ = rx.await }).await });
        Self {
            gateway: handle,
            address,
            stop,
            task,
        }
    }
    pub async fn stop(self) {
        let _ = self.stop.send(());
        let r = tokio::time::timeout(Duration::from_secs(12), self.task).await;
        r.unwrap().unwrap().unwrap();
    }
    pub async fn req(&self, m: &str, p: &str) -> Response {
        request(self.address, m, p, vec![], &[], Some(SECRET)).await
    }
    pub async fn call(&self, m: &str, p: &str, b: &[u8], h: &[(&str, &str)]) -> Response {
        request(self.address, m, p, b.to_vec(), h, Some(SECRET)).await
    }
    pub async fn st(&self, m: &str, p: &str, b: &[u8], h: &[(&str, &str)]) -> u16 {
        self.call(m, p, b, h).await.status
    }
    pub async fn get(&self, p: &str) -> Response {
        self.req("GET", p).await
    }
    pub async fn put(&self, p: &str, b: &[u8]) -> u16 {
        self.st("PUT", p, b, &[]).await
    }
    pub async fn del(&self, p: &str) -> u16 {
        self.st("DELETE", p, &[], &[]).await
    }
    pub async fn init_mpu(&self, k: &str, h: &[(&str, &str)]) -> String {
        let r = self
            .call("POST", &format!("/test-bucket/{k}?uploads"), &[], h)
            .await;
        assert_eq!(r.status, 200);
        r.tag("UploadId")
    }
    pub async fn part(&self, k: &str, id: &str, n: u32, b: &[u8], h: &[(&str, &str)]) -> Response {
        let p = format!("/test-bucket/{k}?uploadId={id}&partNumber={n}");
        self.call("PUT", &p, b, h).await
    }
    pub async fn done_mpu(&self, k: &str, id: &str, xml: &[u8], h: &[(&str, &str)]) -> Response {
        self.call("POST", &format!("/test-bucket/{k}?uploadId={id}"), xml, h)
            .await
    }
    pub async fn write_head(
        &self,
        m: &str,
        p: &str,
        b: &[u8],
        h: &[(&str, &str)],
        extra_raw: &str,
    ) -> tokio::net::TcpStream {
        let mut sock = tokio::net::TcpStream::connect(self.address).await.unwrap();
        let mut raw = format!("{m} {p} HTTP/1.1\r\n{extra_raw}");
        for (k, v) in signed_headers(self.address, m, p, b, h, (ACCESS, Some(SECRET))) {
            raw.push_str(&format!("{k}: {v}\r\n"));
        }
        raw.push_str("\r\n");
        sock.write_all(raw.as_bytes()).await.unwrap();
        sock
    }
}

pub fn crc64nvme(data: &[u8]) -> String {
    use s3s::crypto::Checksum as _;
    let mut h = s3s::checksum::ChecksumHasher {
        crc64nvme: Some(s3s::crypto::Crc64Nvme::new()),
        ..Default::default()
    };
    h.update(data);
    h.finalize().checksum_crc64nvme.unwrap()
}

pub fn complete_xml(parts: &[(u32, &str, Option<&str>)]) -> Vec<u8> {
    let inner: String = parts
        .iter()
        .map(|(n, e, crc)| {
            let ck = crc.map_or(String::new(), |c| {
                format!("<ChecksumCRC64NVME>{c}</ChecksumCRC64NVME>")
            });
            format!("<Part><PartNumber>{n}</PartNumber><ETag>{e}</ETag>{ck}</Part>")
        })
        .collect();
    format!("<CompleteMultipartUpload>{inner}</CompleteMultipartUpload>").into_bytes()
}

pub struct Response {
    pub status: u16,
    pub headers: http::HeaderMap,
    pub body: Vec<u8>,
}

impl Response {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
    pub fn hdr(&self, name: &str) -> &str {
        self.headers[name].to_str().unwrap()
    }
    pub fn etag(&self) -> String {
        self.hdr("etag").to_owned()
    }
    pub fn tag(&self, name: &str) -> String {
        let t = self.text();
        let rest = t.split_once(&format!("<{name}>")).unwrap().1;
        rest.split_once(&format!("</{name}>")).unwrap().0.to_owned()
    }
}

pub fn hmac(key: &[u8], data: &str) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).unwrap();
    mac.update(data.as_bytes());
    mac.finalize().into_bytes().to_vec()
}

pub fn amz_timestamp() -> String {
    model::time::format_amz_date(model::time::now_secs())
}

pub fn sigv4_signature(sec: &str, date: &str, sts: &str) -> String {
    let k1 = hmac(format!("AWS4{sec}").as_bytes(), date);
    let k = hmac(&hmac(&hmac(&k1, "us-east-1"), "s3"), "aws4_request");
    model::hex::encode(&hmac(&k, sts))
}

pub async fn request(
    addr: SocketAddr,
    m: &str,
    p: &str,
    b: Vec<u8>,
    h: &[(&str, &str)],
    sec: Option<&str>,
) -> Response {
    request_using(addr, m, p, b, h, (ACCESS, sec)).await
}

pub async fn request_using(
    addr: SocketAddr,
    m: &str,
    p: &str,
    b: Vec<u8>,
    h: &[(&str, &str)],
    cred: (&str, Option<&str>),
) -> Response {
    let hdrs = signed_headers(addr, m, p, &b, h, cred);
    send(addr, m, p, b, hdrs.into_iter().collect()).await
}

pub fn signed_headers(
    addr: SocketAddr,
    m: &str,
    path: &str,
    body: &[u8],
    extra: &[(&str, &str)],
    (ak, sec): (&str, Option<&str>),
) -> BTreeMap<String, String> {
    let amzdate = amz_timestamp();
    let date = &amzdate[..8];
    let mut hdrs = BTreeMap::from([
        ("host".into(), addr.to_string()),
        (
            contracts::headers::amz::CONTENT_SHA256.into(),
            model::hex::encode(&Sha256::digest(body)),
        ),
        (contracts::headers::amz::DATE.into(), amzdate.clone()),
    ]);
    for (k, v) in extra {
        hdrs.insert(k.to_ascii_lowercase(), (*v).to_owned());
    }
    if let Some(sec) = sec {
        let (uri, q) = path.split_once('?').unwrap_or((path, ""));
        let mut qp: Vec<_> = q
            .split('&')
            .filter(|p| !p.is_empty())
            .map(|p| p.split_once('=').unwrap_or((p, "")))
            .collect();
        qp.sort_unstable();
        let qstr = qp
            .into_iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("&");
        let signed = hdrs.keys().cloned().collect::<Vec<_>>().join(";");
        let canon_h: String = hdrs
            .iter()
            .map(|(k, v)| format!("{k}:{}\n", v.trim()))
            .collect();
        let ph = &hdrs[contracts::headers::amz::CONTENT_SHA256];
        let canon = format!("{m}\n{uri}\n{qstr}\n{canon_h}\n{signed}\n{ph}");
        let scope = format!("{date}/us-east-1/s3/aws4_request");
        let ch = model::hex::encode(&Sha256::digest(canon.as_bytes()));
        let sts = format!("AWS4-HMAC-SHA256\n{amzdate}\n{scope}\n{ch}");
        let sig = sigv4_signature(sec, date, &sts);
        let auth = format!(
            "AWS4-HMAC-SHA256 Credential={ak}/{scope}, SignedHeaders={signed}, Signature={sig}"
        );
        hdrs.insert("authorization".into(), auth);
    }
    hdrs
}

pub async fn send(
    addr: SocketAddr,
    m: &str,
    path: &str,
    body: Vec<u8>,
    hdrs: Vec<(String, String)>,
) -> Response {
    let io = hyper_util::rt::TokioIo::new(tokio::net::TcpStream::connect(addr).await.unwrap());
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
    tokio::spawn(async move { _ = conn.await });
    let mut req = http::Request::builder()
        .method(m)
        .uri(path)
        .header("connection", "close");
    for (k, v) in hdrs {
        req = req.header(k, v);
    }
    let body = Full::new(Bytes::from(body));
    let res = sender.send_request(req.body(body).unwrap()).await.unwrap();
    let (status, headers) = (res.status().as_u16(), res.headers().clone());
    let body = res.into_body().collect().await.unwrap().to_bytes().to_vec();
    Response {
        status,
        headers,
        body,
    }
}

pub mod credentials;

pub fn gzip_payload() -> Vec<u8> {
    model::hex::decode_vec("1f8b08000000000002ffcb2f482c2c4d5548afca2c5048aa2c492d56282e49ac5448cd4bce4f494de10200ab3787c41f000000").unwrap()
}

pub async fn assert_enc(srv: &Running, key: &str, enc: Option<&str>, gz: &[u8]) {
    for m in ["GET", "HEAD"] {
        let r = srv.req(m, &format!("/test-bucket/{key}")).await;
        assert_eq!(r.status, 200);
        let got = r
            .headers
            .get("content-encoding")
            .and_then(|v| v.to_str().ok());
        assert!(got == enc && r.hdr("content-length") == gz.len().to_string());
        if m == "GET" {
            assert_eq!(r.body, gz);
        }
    }
}
