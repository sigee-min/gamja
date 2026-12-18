use crate::{
    http_client::{HttpClientError, is_tls_peer_rejection, tls_handshake_error},
    rpc::http_ctrl::HttpCtrlResponse,
};
use model::{Error, Result, crypto::ct_eq_32};
use pki::{PeerRole, cert_sha256_pin, extract_peer_principal};
use rustls::{
    CertificateError, ClientConfig, ClientConnection, DigitallySignedStruct, Error as TlsError,
    SignatureScheme, StreamOwned,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{verify_tls12_signature, verify_tls13_signature},
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use std::{
    io::{self, BufRead, BufReader, Read, Write},
    net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs},
    sync::Arc,
    time::Duration,
};

const MAX_PINNED_HTTP_REPLY_BYTES: usize = 512 * 1024;
const MAX_PINNED_HEADER_LINES: usize = 64;

/// Strict first-boot `rustls` server certificate verifier anchored solely to a CA SHA-256 pin.
///
/// Prevents Trust-On-First-Use (TOFU) MITM attacks during `/v1/ctrl/enroll`:
/// 1. Requires the server certificate chain to contain a CA certificate whose exact DER
///    SHA-256 equals `ca_sha256_pin` (constant-time comparison).
/// 2. Verifies the leaf certificate cryptographically against that pinned CA via `rustls-webpki`
///    for `KeyUsage::server_auth()` and the target `ServerName` (DNS or IP SAN).
/// 3. Optionally enforces that the server leaf carries `PeerRole::Controller` SPIFFE URI SAN.
#[derive(Clone, Debug)]
pub struct PinnedCaVerifier {
    ca_sha256_pin: [u8; 32],
    require_controller_role: bool,
}

impl PinnedCaVerifier {
    pub fn new(ca_sha256_pin: [u8; 32]) -> Self {
        Self {
            ca_sha256_pin,
            require_controller_role: true,
        }
    }

    pub fn without_role_check(ca_sha256_pin: [u8; 32]) -> Self {
        Self {
            ca_sha256_pin,
            require_controller_role: false,
        }
    }

    pub fn ca_sha256_pin(&self) -> [u8; 32] {
        self.ca_sha256_pin
    }
}

impl ServerCertVerifier for PinnedCaVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, TlsError> {
        let mut pinned_ca: Option<&CertificateDer<'_>> = None;
        let mut extra_intermediates: Vec<CertificateDer<'_>> = Vec::new();
        for cert in intermediates {
            if pinned_ca.is_none() && ct_eq_32(&cert_sha256_pin(cert.as_ref()), &self.ca_sha256_pin)
            {
                pinned_ca = Some(cert);
            } else {
                extra_intermediates.push(cert.clone());
            }
        }
        if pinned_ca.is_none()
            && ct_eq_32(&cert_sha256_pin(end_entity.as_ref()), &self.ca_sha256_pin)
        {
            pinned_ca = Some(end_entity);
        }
        let Some(ca_cert) = pinned_ca else {
            return Err(TlsError::InvalidCertificate(
                CertificateError::UnknownIssuer,
            ));
        };

        let anchor = webpki::anchor_from_trusted_cert(ca_cert)
            .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadEncoding))?;
        let ee = webpki::EndEntityCert::try_from(end_entity)
            .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadEncoding))?;
        ee.verify_for_usage(
            webpki::ALL_VERIFICATION_ALGS,
            &[anchor],
            &extra_intermediates,
            now,
            webpki::KeyUsage::server_auth(),
            None,
            None,
        )
        .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadSignature))?;

        ee.verify_is_valid_for_subject_name(server_name)
            .map_err(|_| TlsError::InvalidCertificate(CertificateError::NotValidForName))?;

        if self.require_controller_role {
            let principal = extract_peer_principal(end_entity.as_ref()).map_err(|_| {
                TlsError::InvalidCertificate(CertificateError::ApplicationVerificationFailure)
            })?;
            if principal.role != PeerRole::Controller {
                return Err(TlsError::InvalidCertificate(
                    CertificateError::ApplicationVerificationFailure,
                ));
            }
        }

        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        let algs = pki::tls::ring_signature_algorithms();
        verify_tls12_signature(message, cert, dss, &algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        let algs = pki::tls::ring_signature_algorithms();
        verify_tls13_signature(message, cert, dss, &algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        pki::tls::ring_signature_algorithms().supported_schemes()
    }
}

/// Build a `rustls::ClientConfig` pinned strictly to `ca_sha256_pin` (no client cert).
pub fn pinned_tls_client_config(
    ca_sha256_pin: [u8; 32],
    require_controller_role: bool,
) -> Result<Arc<ClientConfig>> {
    let verifier = if require_controller_role {
        PinnedCaVerifier::new(ca_sha256_pin)
    } else {
        PinnedCaVerifier::without_role_check(ca_sha256_pin)
    };
    pki::tls::client_tls_with(Arc::new(verifier))
}

/// Execute a single bounded HTTP/1.1 JSON `POST` over TLS verified strictly by [`PinnedCaVerifier`].
///
/// Failures carry [`HttpClientError`] delivery semantics: everything up to
/// and including the TLS handshake happens before a request byte is written
/// (`InvalidRequest`/`InvalidUrl`/`Connect`/`Tls`/`Untrusted`); a failure
/// after the request was written may have been applied (`Timeout`,
/// `Transport`, `BodyTooLarge`).
pub(crate) fn pinned_https_post_json(
    origin: &str,
    path: &str,
    ca_sha256_pin: [u8; 32],
    body: &[u8],
    timeout: Duration,
) -> std::result::Result<HttpCtrlResponse, HttpClientError> {
    let (host, port, authority) = parse_https_origin(origin)
        .map_err(|e| HttpClientError::InvalidRequest(format!("controller origin: {e}")))?;
    let sock_addr = resolve_first_addr(&host, port)
        .map_err(|e| HttpClientError::Connect(format!("controller address: {e}")))?;
    let tcp = TcpStream::connect_timeout(&sock_addr, timeout)
        .map_err(|e| HttpClientError::Connect(format!("controller connect failed: {e}")))?;
    let setup = |e: io::Error| HttpClientError::Connect(format!("controller socket setup: {e}"));
    streaming::net::configure_low_latency_tcp(&tcp)
        .map_err(|e| HttpClientError::Connect(format!("controller socket setup: {e}")))?;
    tcp.set_read_timeout(Some(timeout)).map_err(setup)?;
    tcp.set_write_timeout(Some(timeout)).map_err(setup)?;

    let tls_cfg = pinned_tls_client_config(ca_sha256_pin, true)
        .map_err(|e| HttpClientError::Tls(format!("pinned TLS config: {e}")))?;
    let server_name = pki::tls::parse_server_name(&host)
        .map_err(|_| HttpClientError::InvalidUrl("invalid controller TLS server name"))?;
    let conn = ClientConnection::new(tls_cfg, server_name)
        .map_err(|e| HttpClientError::Tls(format!("controller TLS client setup: {e}")))?;
    let mut stream = StreamOwned::new(conn, tcp);
    // Complete the handshake explicitly so an authentication failure is
    // classified before any request byte is written.
    while stream.conn.is_handshaking() {
        stream
            .conn
            .complete_io(&mut stream.sock)
            .map_err(|e| tls_handshake_error(&e))?;
    }

    let header = format!(
        "POST {path} HTTP/1.1\r\nHost: {authority}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream
        .write_all(header.as_bytes())
        .map_err(exchange_io_error)?;
    stream.write_all(body).map_err(exchange_io_error)?;
    stream.flush().map_err(exchange_io_error)?;

    read_bounded_http_response(stream)
}

/// Classify an I/O failure after the request may have been written.
fn exchange_io_error(error: io::Error) -> HttpClientError {
    if is_tls_peer_rejection(&error) {
        return HttpClientError::Untrusted(format!(
            "controller TLS authentication failed: {error}"
        ));
    }
    match error.kind() {
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => HttpClientError::Timeout,
        _ => HttpClientError::Transport(format!("pinned TLS exchange failed: {error}")),
    }
}

fn malformed_reply(what: &str) -> HttpClientError {
    HttpClientError::Transport(format!("malformed controller reply: {what}"))
}

fn read_bounded_http_response<R: Read>(
    reader: R,
) -> std::result::Result<HttpCtrlResponse, HttpClientError> {
    let mut buf = BufReader::new(reader);
    let mut status_line = String::new();
    buf.read_line(&mut status_line).map_err(exchange_io_error)?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| malformed_reply("status line"))?;

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut leader_hint: Option<String> = None;

    for _ in 0..MAX_PINNED_HEADER_LINES {
        let mut line = String::new();
        let n = buf.read_line(&mut line).map_err(exchange_io_error)?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            let name = name.trim();
            let value = value.trim();
            if name.eq_ignore_ascii_case("content-length") {
                let len = value
                    .parse::<usize>()
                    .map_err(|_| malformed_reply("Content-Length"))?;
                if len > MAX_PINNED_HTTP_REPLY_BYTES {
                    return Err(HttpClientError::BodyTooLarge(MAX_PINNED_HTTP_REPLY_BYTES));
                }
                content_length = Some(len);
            } else if name.eq_ignore_ascii_case("transfer-encoding")
                && value.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            } else if name.eq_ignore_ascii_case(contracts::headers::LEADER) && !value.is_empty() {
                leader_hint = Some(value.to_owned());
            }
        }
    }

    let body = if chunked {
        read_chunked_body(&mut buf, MAX_PINNED_HTTP_REPLY_BYTES)?
    } else if let Some(len) = content_length {
        let mut out = vec![0u8; len];
        buf.read_exact(&mut out).map_err(exchange_io_error)?;
        out
    } else {
        let mut out = Vec::new();
        buf.take((MAX_PINNED_HTTP_REPLY_BYTES + 1) as u64)
            .read_to_end(&mut out)
            .map_err(exchange_io_error)?;
        if out.len() > MAX_PINNED_HTTP_REPLY_BYTES {
            return Err(HttpClientError::BodyTooLarge(MAX_PINNED_HTTP_REPLY_BYTES));
        }
        out
    };

    Ok(HttpCtrlResponse {
        status,
        content_type: None,
        leader_hint,
        body,
    })
}

fn read_chunked_body<R: BufRead>(
    reader: &mut R,
    limit: usize,
) -> std::result::Result<Vec<u8>, HttpClientError> {
    let mut out = Vec::new();
    loop {
        let mut size_line = String::new();
        reader
            .read_line(&mut size_line)
            .map_err(exchange_io_error)?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let size =
            usize::from_str_radix(hex_part, 16).map_err(|_| malformed_reply("chunk size"))?;
        if size == 0 {
            break;
        }
        if out.len().saturating_add(size) > limit {
            return Err(HttpClientError::BodyTooLarge(limit));
        }
        let start = out.len();
        out.resize(start + size, 0);
        reader
            .read_exact(&mut out[start..])
            .map_err(exchange_io_error)?;
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf).map_err(exchange_io_error)?;
    }
    Ok(out)
}

pub(crate) fn parse_https_origin(origin: &str) -> Result<(String, u16, String)> {
    let rest = origin
        .trim()
        .strip_prefix("https://")
        .ok_or(Error::InvalidArgument(
            "controller URL must use https:// scheme".into(),
        ))?
        .trim_end_matches('/');
    if rest.is_empty() || rest.contains('/') || rest.contains('@') {
        return Err(Error::InvalidArgument(
            "invalid controller HTTPS origin".into(),
        ));
    }
    let (host, port_str) = if let Some(bracketed) = rest.strip_prefix('[') {
        let (ip, tail) = bracketed.split_once("]:").ok_or(Error::InvalidArgument(
            "IPv6 controller URL requires :port".into(),
        ))?;
        (ip.to_owned(), tail)
    } else {
        let (h, p) = rest.rsplit_once(':').ok_or(Error::InvalidArgument(
            "controller URL requires :port".into(),
        ))?;
        (h.to_owned(), p)
    };
    let port = port_str
        .parse::<u16>()
        .map_err(|e| Error::invalid_input("invalid controller port", e))?;
    if port == 0 {
        return Err(Error::InvalidArgument("invalid controller port".into()));
    }
    if host.is_empty() {
        return Err(Error::InvalidArgument("empty controller host".into()));
    }
    Ok((host, port, rest.to_owned()))
}

pub(crate) fn resolve_first_addr(host: &str, port: u16) -> Result<SocketAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    (host, port)
        .to_socket_addrs()
        .map_err(|e| Error::invalid_input("cannot resolve target address", e))?
        .next()
        .ok_or(Error::InvalidArgument(
            "target address resolved to no IPs".into(),
        ))
}

pub fn parse_direct_agent_endpoint(raw: &str) -> Result<(String, u16)> {
    let target = raw.trim();
    if target.is_empty() || target.len() > 256 || target.contains('/') || target.contains('@') {
        return Err(Error::InvalidArgument(
            "GAMJA_AGENT must be formatted as <host>:<port>".into(),
        ));
    }
    if let Ok(addr) = target.parse::<SocketAddr>() {
        if addr.port() == 0 || addr.ip().is_unspecified() || addr.ip().is_multicast() {
            return Err(Error::InvalidArgument(
                "invalid GAMJA_AGENT socket address".into(),
            ));
        }
        return Ok((addr.ip().to_string(), addr.port()));
    }
    let (host, port_str) = if let Some(bracketed) = target.strip_prefix('[') {
        bracketed.split_once("]:").ok_or(Error::InvalidArgument(
            "IPv6 GAMJA_AGENT requires :port".into(),
        ))?
    } else {
        target.rsplit_once(':').ok_or(Error::InvalidArgument(
            "GAMJA_AGENT must be formatted as <host>:<port>".into(),
        ))?
    };
    let port = port_str
        .parse::<u16>()
        .map_err(|e| Error::invalid_input("invalid GAMJA_AGENT port", e))?;
    if port == 0 {
        return Err(Error::InvalidArgument("invalid GAMJA_AGENT port".into()));
    }
    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b':'))
    {
        return Err(Error::InvalidArgument("invalid GAMJA_AGENT host".into()));
    }
    Ok((host.to_owned(), port))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods, clippy::disallowed_types)]
    use super::*;
    use rustls::{
        ServerConfig, ServerConnection,
        pki_types::{PrivateKeyDer, pem::PemObject},
    };
    use std::{
        net::{IpAddr, Ipv4Addr, TcpListener},
        thread,
    };

    const REPLY: &[u8] =
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nx-gamja-leader: https://b:7443\r\n\r\nok";

    struct Controller {
        origin: String,
        ca_pin: [u8; 32],
        /// Application bytes the controller received before the exchange ended.
        received: thread::JoinHandle<usize>,
    }

    /// One-shot pinned controller endpoint answering `reply` after reading the request.
    fn controller(reply: &'static [u8]) -> Controller {
        let now = pki::now_secs();
        let (ca_mat, ca) = pki::CaAuthority::generate("pinned", now).unwrap();
        let skp = pki::generate_keypair_and_pop(|_| vec![]).unwrap();
        let dns = ["localhost".to_owned()];
        let ips = [IpAddr::V4(Ipv4Addr::LOCALHOST)];
        let sc = ca
            .sign_leaf(&pki::LeafCertSpec {
                serial: 1,
                role: pki::PeerRole::Controller,
                node_id: "srv-1",
                pubkey_sec1: &skp.pubkey_sec1,
                dns_names: &dns,
                ip_addrs: &ips,
                ttl_secs: 3600,
                now_unix_secs: now,
            })
            .unwrap();
        let chain = pki::tls::parse_cert_chain(sc.cert_pem.as_bytes()).unwrap();
        let key = PrivateKeyDer::from_pem_slice(skp.key_pem.as_bytes()).unwrap();
        let ca_pin = cert_sha256_pin(
            pki::tls::parse_cert_chain(ca_mat.cert_pem.as_bytes()).unwrap()[0].as_ref(),
        );
        let mut chain_with_ca = chain;
        chain_with_ca.extend(pki::tls::parse_cert_chain(ca_mat.cert_pem.as_bytes()).unwrap());
        let cfg = Arc::new(
            ServerConfig::builder_with_provider(pki::tls::ring_crypto_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(chain_with_ca, key)
                .unwrap(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("https://{}", listener.local_addr().unwrap());
        let received = thread::spawn(move || {
            let (sock, _) = listener.accept().unwrap();
            sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut stream = StreamOwned::new(ServerConnection::new(cfg).unwrap(), sock);
            let mut seen = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                match stream.read(&mut buf) {
                    Ok(0) | Err(_) => return seen.len(),
                    Ok(n) => seen.extend_from_slice(&buf[..n]),
                }
                if let Some(end) = seen.windows(4).position(|w| w == b"\r\n\r\n")
                    && seen.len() >= end + 4 + 2
                {
                    let _ = stream.write_all(reply);
                    let _ = stream.flush();
                    stream.conn.send_close_notify();
                    let _ = stream.conn.complete_io(&mut stream.sock);
                    return seen.len();
                }
            }
        });
        Controller {
            origin,
            ca_pin,
            received,
        }
    }

    #[test]
    fn pinned_post_returns_status_leader_hint_and_body() {
        let ctrl = controller(REPLY);
        let resp = pinned_https_post_json(
            &ctrl.origin,
            "/v1/ctrl/enroll",
            ctrl.ca_pin,
            b"{}",
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.leader_hint.as_deref(), Some("https://b:7443"));
        assert_eq!(resp.body, b"ok");
        assert!(ctrl.received.join().unwrap() > 0);
    }

    #[test]
    fn pin_mismatch_is_untrusted_before_any_request_byte() {
        let ctrl = controller(REPLY);
        let err = pinned_https_post_json(
            &ctrl.origin,
            "/v1/ctrl/enroll",
            [0x5a; 32],
            b"{}",
            Duration::from_secs(5),
        )
        .unwrap_err();
        assert!(matches!(err, HttpClientError::Untrusted(_)), "{err:?}");
        assert!(!err.maybe_delivered());
        assert!(matches!(Error::from(err), Error::Unauthorized));
        assert_eq!(ctrl.received.join().unwrap(), 0);
    }

    #[test]
    fn refused_connect_is_definitely_not_delivered() {
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let err = pinned_https_post_json(
            &format!("https://127.0.0.1:{port}"),
            "/v1/ctrl/enroll",
            [0; 32],
            b"{}",
            Duration::from_secs(2),
        )
        .unwrap_err();
        assert!(matches!(err, HttpClientError::Connect(_)), "{err:?}");
        assert!(!err.maybe_delivered());

        let err = pinned_https_post_json("http://x:1", "/", [0; 32], b"{}", Duration::from_secs(1))
            .unwrap_err();
        assert!(matches!(err, HttpClientError::InvalidRequest(_)), "{err:?}");
    }

    #[test]
    fn reply_framing_faults_after_send_are_ambiguous() {
        let read = |raw: &[u8]| read_bounded_http_response(raw);

        let ok = read(b"HTTP/1.1 503 Service Unavailable\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n1\r\nc\r\n0\r\n\r\n")
            .unwrap();
        assert_eq!((ok.status, ok.body.as_slice()), (503, &b"abc"[..]));

        let oversized = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
            MAX_PINNED_HTTP_REPLY_BYTES + 1
        );
        assert!(matches!(
            read(oversized.as_bytes()),
            Err(HttpClientError::BodyTooLarge(MAX_PINNED_HTTP_REPLY_BYTES))
        ));
        for bad in [
            &b"garbage\r\n\r\n"[..],
            b"HTTP/1.1 200 OK\r\nContent-Length: nope\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
        ] {
            let err = read(bad).unwrap_err();
            assert!(matches!(err, HttpClientError::Transport(_)), "{err:?}");
            assert!(err.maybe_delivered());
            assert!(matches!(Error::from(err), Error::OutcomeUnknown(_)));
        }
    }
}
