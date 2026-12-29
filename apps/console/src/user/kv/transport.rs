use super::*;
use auth::sigv4::{SigV4Credentials, SigV4PresignRequest, presign_v4};
use bytes::BytesMut;
use kvstore::{RespDecoder, RespVersion, encode_frame};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};
use tokio_rustls::{TlsConnector, client::TlsStream, rustls::pki_types::ServerName};

pub(crate) struct Gateway {
    pub(super) config: crate::config::KvConfig,
    tls: TlsConnector,
}
impl Gateway {
    pub(crate) fn new(config: &crate::config::KvConfig) -> model::Result<Self> {
        if config.clusters.is_empty()
            || config.clusters.len() > 100
            || config.port == 0
            || config.region.is_empty()
            || ServerName::try_from(config.host.as_str()).is_err()
        {
            return Err(model::Error::InvalidArgument(
                "KV requires a TLS host, port, region and 1 to 100 cluster names".into(),
            ));
        }
        for id in &config.clusters {
            kvstore::validate_cluster_id(id)?;
        }
        let mut tls = match &config.ca_file {
            Some(file) => pki::tls::client_tls_ca(&model::fs::read_bounded(file, 1024 * 1024)?)?,
            None => pki::tls::client_tls_webpki()?,
        };
        std::sync::Arc::make_mut(&mut tls).alpn_protocols.clear();
        Ok(Self {
            config: config.clone(),
            tls: TlsConnector::from(tls),
        })
    }
}

pub(super) struct Principal<'a> {
    pub gateway: &'a Gateway,
    pub credentials: SigV4Credentials<'a>,
    pub token: Option<&'a str>,
}

pub(super) struct Conn(TlsStream<TcpStream>);

impl Principal<'_> {
    pub(super) async fn open(&self, cluster: &str) -> Result<Conn> {
        let gateway = self.gateway;
        let host = &gateway.config.host;
        let token = presign_v4(SigV4PresignRequest {
            credentials: self.credentials,
            session_token: self.token,
            method: "GET",
            endpoint: "https://kvstore",
            path: "/",
            extra_query: &[("Action", "connect"), ("User", "console")],
            extra_headers: &[("host", cluster)],
            amz_date: &model::time::format_amz_date(model::time::now_secs()),
            expires_secs: 60,
        })
        .map_err(|_| backend())?;
        // Preserve case and numeric cluster IDs, which URL parsers normalize.
        let query = token.split_once('?').ok_or_else(backend)?.1;
        let token = format!("https://{cluster}/?{query}");
        let tcp = TcpStream::connect((host.as_str(), gateway.config.port))
            .await
            .map_err(|_| backend())?;
        let name = ServerName::try_from(host.clone()).map_err(|_| backend())?;
        let mut session = Conn(
            gateway
                .tls
                .connect(name, tcp)
                .await
                .map_err(|_| backend())?,
        );
        if session
            .command(&[b"AUTH", b"console", token.as_bytes()])
            .await?
            != Resp::ok()
        {
            return Err(denied());
        }
        Ok(session)
    }
}

fn check(reply: Resp) -> Result<Resp> {
    match reply {
        Resp::SimpleError(msg) | Resp::BulkError(msg) => {
            if msg.starts_with(b"NOPERM")
                || msg.starts_with(b"WRONGPASS")
                || msg.starts_with(b"NOAUTH")
            {
                Err(denied())
            } else {
                Err(backend())
            }
        }
        other => Ok(other),
    }
}

impl Conn {
    pub(super) async fn command(&mut self, args: &[&[u8]]) -> Result<Resp> {
        let mut buf = BytesMut::new();
        encode_frame(
            &Resp::Array(args.iter().map(|a| Resp::bulk(a.to_vec())).collect()),
            RespVersion::Resp2,
            &mut buf,
        );
        self.0.write_all(&buf).await.map_err(|_| backend())?;
        buf.clear();
        let mut decoder = RespDecoder::new();
        loop {
            if self.0.read_buf(&mut buf).await.map_err(|_| backend())? == 0
                || buf.len() > kvstore::resp::MAX_FRAME_BYTES
            {
                return Err(backend());
            }
            if let Some(reply) = decoder.decode(&mut buf).map_err(|_| backend())? {
                return check(reply);
            }
        }
    }
}

#[test]
fn command_denials_are_redacted() {
    for msg in ["NOPERM secret", "NOAUTH secret", "WRONGPASS secret"] {
        assert_eq!(check(Resp::error(msg)), Err(denied()));
    }
}
