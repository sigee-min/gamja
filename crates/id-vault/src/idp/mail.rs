//! Hexagonal `MailSender` port with `SmtpTls` (`tokio-rustls` + `webpki-roots` + `contracts::ssrf`)
//! and `HttpWebhook` (`transport::http_client::HttpClient`) adapters plus sealed settings store.

mod credentials;

use crate::{
    crypto::{KeyHierarchy, open_aead, seal_aead},
    idp::domain::canonicalize_email,
    tables::VaultStore,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use contracts::ssrf::{is_loopback_ip, is_obfuscated_numeric_host};
use model::{Error, Result, time::now_ms};
#[cfg(any(test, feature = "test-support"))]
use parking_lot::Mutex;
use rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
use serde::{Deserialize, Serialize};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader},
    net::TcpStream,
};
use tokio_rustls::{TlsConnector, client::TlsStream};
use transport::http_client::{HttpClient, HttpClientConfig, HttpRequest, Method, TlsMode};
use zeroize::Zeroizing;

const PK_MAIL_SETTINGS_PREFIX: &str = "IDP#MAIL#";
const SK_META: &str = "META";
use crate::tables::SYSTEM_TENANT;
const SMTP_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MailMessage {
    pub from: String,
    pub to: String,
    pub subject: String,
    pub text_body: String,
}

#[async_trait::async_trait]
pub trait MailSender: Send + Sync {
    async fn send(&self, msg: &MailMessage) -> Result<()>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EmailTransportMode {
    Disabled,
    SmtpStartTls,
    SmtpImplicitTls,
    HttpWebhook,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmailSettings {
    pub tenant: String,
    pub mode: EmailTransportMode,
    pub from_address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smtp_host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smtp_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smtp_username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smtp_password_sealed_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webhook_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webhook_token_sealed_b64: Option<String>,
    pub allow_loopback: bool,
    pub updated_at_ms: u64,
}

#[derive(Clone, Debug, Deserialize)]
pub struct PutEmailSettingsReq {
    pub mode: EmailTransportMode,
    pub from_address: String,
    #[serde(default)]
    pub smtp_host: Option<String>,
    #[serde(default)]
    pub smtp_port: Option<u16>,
    #[serde(default)]
    pub smtp_username: Option<String>,
    #[serde(default)]
    /// Omit to retain for the same destination, or send "" to clear.
    pub smtp_password: Option<String>,
    #[serde(default)]
    pub webhook_url: Option<String>,
    #[serde(default)]
    /// Omit to retain for the same destination, or send "" to clear.
    pub webhook_token: Option<String>,
    #[serde(default)]
    pub allow_loopback: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct RedactedEmailSettings {
    pub tenant: String,
    pub mode: EmailTransportMode,
    pub from_address: String,
    pub smtp_host: Option<String>,
    pub smtp_port: Option<u16>,
    pub smtp_username: Option<String>,
    pub has_smtp_password: bool,
    pub webhook_url: Option<String>,
    pub has_webhook_token: bool,
    pub allow_loopback: bool,
    pub updated_at_ms: u64,
}

fn reject_header_injection(field: &str, label: &str) -> Result<()> {
    if field.bytes().any(|b| matches!(b, b'\r' | b'\n' | b'\0')) {
        return Err(Error::InvalidArgument(
            format!("{label} contains forbidden control characters").into(),
        ));
    }
    Ok(())
}

pub fn validate_mail_message(msg: &MailMessage) -> Result<()> {
    reject_header_injection(&msg.from, "from")?;
    reject_header_injection(&msg.to, "to")?;
    reject_header_injection(&msg.subject, "subject")?;
    canonicalize_email(&msg.from)?;
    canonicalize_email(&msg.to)?;
    if msg.subject.is_empty() || msg.subject.len() > 256 {
        return Err(Error::InvalidArgument(
            "invalid email subject length".into(),
        ));
    }
    Ok(())
}

pub fn save_email_settings(
    store: &VaultStore,
    keys: &KeyHierarchy,
    tenant: &str,
    req: &PutEmailSettingsReq,
) -> Result<RedactedEmailSettings> {
    reject_header_injection(&req.from_address, "from_address")?;
    canonicalize_email(&req.from_address)?;
    if matches!(
        req.mode,
        EmailTransportMode::SmtpStartTls | EmailTransportMode::SmtpImplicitTls
    ) {
        let host = req
            .smtp_host
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| Error::InvalidArgument("smtp_host required for SMTP mode".into()))?;
        reject_header_injection(host, "smtp_host")?;
        if is_obfuscated_numeric_host(host) {
            return Err(Error::InvalidArgument(
                "obfuscated SMTP host rejected".into(),
            ));
        }
        if req.smtp_port.unwrap_or(0) == 0 {
            return Err(Error::InvalidArgument("smtp_port must be nonzero".into()));
        }
    }
    if req.mode == EmailTransportMode::HttpWebhook {
        let url = req
            .webhook_url
            .as_deref()
            .ok_or_else(|| Error::InvalidArgument("webhook_url required".into()))?;
        contracts::ssrf::validate_external_url(url, req.allow_loopback)?;
    }

    let existing = load_email_settings(store, tenant)?;
    let dek = keys.tenant_dek(SYSTEM_TENANT)?;
    let (smtp_password_sealed_b64, webhook_token_sealed_b64) =
        req.sealed_credentials(tenant, &dek, existing.as_ref())?;
    let rec = EmailSettings {
        tenant: tenant.to_owned(),
        mode: req.mode,
        from_address: req.from_address.trim().to_owned(),
        smtp_host: req.smtp_host.as_deref().map(str::trim).map(str::to_owned),
        smtp_port: req.smtp_port,
        smtp_username: req.smtp_username.clone(),
        smtp_password_sealed_b64,
        webhook_url: req.webhook_url.clone(),
        webhook_token_sealed_b64,
        allow_loopback: req.allow_loopback,
        updated_at_ms: now_ms(),
    };
    let pk = format!("{PK_MAIL_SETTINGS_PREFIX}{tenant}");
    store.put_json(store.ids.vault_kms_audit, &pk, SK_META, &rec, |_| {})?;
    Ok(redact_settings(&rec))
}

pub fn load_email_settings(store: &VaultStore, tenant: &str) -> Result<Option<EmailSettings>> {
    let pk = format!("{PK_MAIL_SETTINGS_PREFIX}{tenant}");
    store.get_json(store.ids.vault_kms_audit, &pk, SK_META)
}

pub fn redact_settings(rec: &EmailSettings) -> RedactedEmailSettings {
    RedactedEmailSettings {
        tenant: rec.tenant.clone(),
        mode: rec.mode,
        from_address: rec.from_address.clone(),
        smtp_host: rec.smtp_host.clone(),
        smtp_port: rec.smtp_port,
        smtp_username: rec.smtp_username.clone(),
        has_smtp_password: rec.smtp_password_sealed_b64.is_some(),
        webhook_url: rec.webhook_url.clone(),
        has_webhook_token: rec.webhook_token_sealed_b64.is_some(),
        allow_loopback: rec.allow_loopback,
        updated_at_ms: rec.updated_at_ms,
    }
}

pub async fn send_with_settings(
    keys: &KeyHierarchy,
    settings: &EmailSettings,
    msg: &MailMessage,
    override_sender: Option<&Arc<dyn MailSender>>,
) -> Result<()> {
    validate_mail_message(msg)?;
    if let Some(sender) = override_sender {
        return sender.send(msg).await;
    }
    let dek = keys.tenant_dek(SYSTEM_TENANT)?;
    match settings.mode {
        EmailTransportMode::Disabled => Err(Error::InvalidArgument(
            "email delivery is disabled for this tenant".into(),
        )),
        EmailTransportMode::SmtpStartTls | EmailTransportMode::SmtpImplicitTls => {
            let host = settings
                .smtp_host
                .clone()
                .ok_or_else(|| Error::InvalidArgument("missing smtp_host".into()))?;
            let port = settings.smtp_port.unwrap_or(587);
            let password = match &settings.smtp_password_sealed_b64 {
                Some(b64) => {
                    let raw = STANDARD
                        .decode(b64)
                        .map_err(|_| Error::corruption("corrupt SMTP password base64"))?;
                    let aad = format!("mail-smtp-pw\0{}", settings.tenant);
                    let plain = open_aead(&dek, aad.as_bytes(), &raw)?;
                    Some(Zeroizing::new(
                        std::str::from_utf8(&plain)
                            .map_err(|_| Error::corruption("non-utf8 SMTP password"))?
                            .to_owned(),
                    ))
                }
                None => None,
            };
            let sender = SmtpTlsSender {
                host,
                port,
                implicit_tls: settings.mode == EmailTransportMode::SmtpImplicitTls,
                username: settings.smtp_username.clone(),
                password,
                allow_loopback: settings.allow_loopback,
            };
            sender.send(msg).await
        }
        EmailTransportMode::HttpWebhook => {
            let url = settings
                .webhook_url
                .clone()
                .ok_or_else(|| Error::InvalidArgument("missing webhook_url".into()))?;
            let token = match &settings.webhook_token_sealed_b64 {
                Some(b64) => {
                    let raw = STANDARD
                        .decode(b64)
                        .map_err(|_| Error::corruption("corrupt webhook token base64"))?;
                    let aad = format!("mail-webhook-tok\0{}", settings.tenant);
                    let plain = open_aead(&dek, aad.as_bytes(), &raw)?;
                    Some(Zeroizing::new(
                        std::str::from_utf8(&plain)
                            .map_err(|_| Error::corruption("non-utf8 webhook token"))?
                            .to_owned(),
                    ))
                }
                None => None,
            };
            let sender = HttpWebhookMailSender::new(url, token, settings.allow_loopback)?;
            sender.send(msg).await
        }
    }
}

/// Pure-Rust RFC 5321/4954 SMTP TLS client (`STARTTLS` on `:587` or Implicit TLS on `:465`).
pub struct SmtpTlsSender {
    pub host: String,
    pub port: u16,
    pub implicit_tls: bool,
    pub username: Option<String>,
    pub password: Option<Zeroizing<String>>,
    pub allow_loopback: bool,
}

fn webpki_tls_config() -> Result<Arc<ClientConfig>> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let cfg = ClientConfig::builder_with_provider(pki::tls::ring_crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|_| Error::backend_message("TLS protocol config failed"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

const MAX_SMTP_LINE_BYTES: usize = 4096;
const MAX_SMTP_REPLY_LINES: usize = 64;
const MAX_SMTP_REPLY_BYTES: usize = 32 * 1024;

async fn resolve_smtp_addr(host: &str, port: u16, allow_loopback: bool) -> Result<SocketAddr> {
    if is_obfuscated_numeric_host(host) {
        return Err(Error::InvalidArgument(
            "obfuscated SMTP host rejected".into(),
        ));
    }
    let resolver = transport::http_client::SsrfSafeResolver::new(allow_loopback);
    let addrs = transport::http_client::HostResolver::resolve(&resolver, host, port, true)
        .await
        .map_err(|_| Error::Unauthorized)?;
    addrs.into_iter().next().ok_or_else(|| {
        Error::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "SMTP host resolved to no addresses",
        ))
    })
}

async fn read_bounded_smtp_line<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    deadline: tokio::time::Instant,
) -> Result<String> {
    let mut buf = Vec::new();
    loop {
        let avail = tokio::time::timeout_at(deadline, reader.fill_buf())
            .await
            .map_err(|_| {
                Error::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "SMTP read",
                ))
            })?
            .map_err(Error::Io)?;
        if avail.is_empty() {
            return Err(Error::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "SMTP peer closed connection before reply was complete",
            )));
        }
        let newline = avail.iter().position(|&b| b == b'\n');
        let len = newline.map_or(avail.len(), |pos| pos + 1);
        if buf.len().saturating_add(len) > MAX_SMTP_LINE_BYTES {
            return Err(Error::InvalidArgument(
                "SMTP response line exceeds limit".into(),
            ));
        }
        buf.extend_from_slice(&avail[..len]);
        reader.consume(len);
        if newline.is_some() {
            break;
        }
    }
    String::from_utf8(buf).map_err(|_| Error::InvalidArgument("non-UTF8 SMTP response".into()))
}

pub(crate) async fn read_smtp_reply<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    expected_code: &str,
) -> Result<String> {
    read_smtp_reply_with_timeout(reader, expected_code, SMTP_TIMEOUT).await
}

pub(crate) async fn read_smtp_reply_with_timeout<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    expected_code: &str,
    timeout: Duration,
) -> Result<String> {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut full = String::new();
    for _ in 0..MAX_SMTP_REPLY_LINES {
        let line = read_bounded_smtp_line(reader, deadline).await?;
        if full.len().saturating_add(line.len()) > MAX_SMTP_REPLY_BYTES {
            return Err(Error::InvalidArgument(
                "SMTP response exceeds size limit".into(),
            ));
        }
        let (code, rest) = line
            .strip_suffix("\r\n")
            .filter(|text| !text.contains('\r'))
            .and_then(|text| text.split_at_checked(3))
            .ok_or_else(|| Error::InvalidArgument("Malformed SMTP response line".into()))?;
        if code != expected_code {
            return Err(Error::backend_message("SMTP server rejected command"));
        }
        let terminal = match rest.as_bytes() {
            [] | [b' ', ..] => true,
            [b'-', ..] => false,
            _ => {
                return Err(Error::InvalidArgument(
                    "Invalid SMTP response separator".into(),
                ));
            }
        };
        full.push_str(&line);
        if terminal {
            return Ok(full);
        }
    }
    Err(Error::InvalidArgument(
        "SMTP response exceeds line limit".into(),
    ))
}

async fn send_smtp_commands<S: AsyncRead + AsyncWrite + Unpin>(
    reader: &mut BufReader<TlsStream<S>>,
    sender: &SmtpTlsSender,
    msg: &MailMessage,
) -> Result<()> {
    let ehlo = format!("EHLO {}\r\n", sender.host);
    reader.get_mut().write_all(ehlo.as_bytes()).await?;
    read_smtp_reply(reader, "250").await?;

    if let (Some(user), Some(pass)) = (&sender.username, &sender.password) {
        reject_header_injection(user, "smtp_username")?;
        let mut plain = Zeroizing::new(Vec::with_capacity(user.len() + pass.len() + 2));
        plain.push(0);
        plain.extend_from_slice(user.as_bytes());
        plain.push(0);
        plain.extend_from_slice(pass.as_bytes());
        let b64 = Zeroizing::new(STANDARD.encode(plain.as_slice()));
        let auth_cmd = Zeroizing::new(format!("AUTH PLAIN {}\r\n", b64.as_str()));
        reader.get_mut().write_all(auth_cmd.as_bytes()).await?;
        read_smtp_reply(reader, "235").await?;
    }

    let mail_from = format!("MAIL FROM:<{}>\r\n", msg.from);
    reader.get_mut().write_all(mail_from.as_bytes()).await?;
    read_smtp_reply(reader, "250").await?;

    let rcpt_to = format!("RCPT TO:<{}>\r\n", msg.to);
    reader.get_mut().write_all(rcpt_to.as_bytes()).await?;
    read_smtp_reply(reader, "250").await?;

    reader.get_mut().write_all(b"DATA\r\n").await?;
    read_smtp_reply(reader, "354").await?;

    data::write_data(reader.get_mut(), msg).await?;
    read_smtp_reply(reader, "250").await?;

    Ok(())
}

#[async_trait::async_trait]
impl MailSender for SmtpTlsSender {
    async fn send(&self, msg: &MailMessage) -> Result<()> {
        validate_mail_message(msg)?;
        self.deliver(
            self.connect(),
            &TlsConnector::from(webpki_tls_config()?),
            msg,
        )
        .await
    }
}

impl SmtpTlsSender {
    async fn connect(&self) -> Result<TcpStream> {
        let addr = resolve_smtp_addr(&self.host, self.port, self.allow_loopback).await?;
        if !is_loopback_ip(addr.ip()) && !(self.implicit_tls || self.port != 25) {
            return Err(Error::Unauthorized);
        }
        Ok(TcpStream::connect(addr).await?)
    }

    async fn deliver<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        connect: impl Future<Output = Result<S>>,
        connector: &TlsConnector,
        msg: &MailMessage,
    ) -> Result<()> {
        // DNS, TCP, TLS and every command share the same budget.
        let deadline = tokio::time::Instant::now() + SMTP_TIMEOUT;
        let mut tls = tokio::time::timeout_at(deadline, async {
            let mut tls = self.negotiate(connect.await?, connector).await?;
            send_smtp_commands(&mut tls, self, msg).await?;
            Ok::<_, Error>(tls)
        })
        .await
        .map_err(|_| {
            Error::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "SMTP delivery",
            ))
        })??;

        // DATA was accepted. A stalled QUIT must not trigger a duplicate delivery.
        let _ = tokio::time::timeout_at(deadline, tls.get_mut().write_all(b"QUIT\r\n")).await;
        Ok(())
    }

    async fn negotiate<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: S,
        connector: &TlsConnector,
    ) -> Result<BufReader<TlsStream<S>>> {
        let server_name = ServerName::try_from(self.host.clone())
            .map_err(|_| Error::InvalidArgument("invalid SMTP TLS server name".into()))?;

        let stream = if self.implicit_tls {
            stream
        } else {
            let mut plain = BufReader::new(stream);
            read_smtp_reply(&mut plain, "220").await?;
            let ehlo = format!("EHLO {}\r\n", self.host);
            plain.get_mut().write_all(ehlo.as_bytes()).await?;
            let caps = read_smtp_reply(&mut plain, "250").await?;
            if !caps.to_ascii_uppercase().contains("STARTTLS") {
                return Err(Error::Unauthorized);
            }
            plain.get_mut().write_all(b"STARTTLS\r\n").await?;
            read_smtp_reply(&mut plain, "220").await?;
            plain.into_inner()
        };

        let mut tls = BufReader::new(connector.connect(server_name, stream).await?);
        if self.implicit_tls {
            read_smtp_reply(&mut tls, "220").await?;
        }
        Ok(tls)
    }
}

/// Authenticated HTTPS JSON webhook `MailSender` backed by `transport::http_client::HttpClient`.
pub struct HttpWebhookMailSender {
    url: String,
    bearer_token: Option<Zeroizing<String>>,
    client: HttpClient,
}

impl HttpWebhookMailSender {
    pub fn new(
        url: String,
        bearer_token: Option<Zeroizing<String>>,
        allow_loopback: bool,
    ) -> Result<Self> {
        contracts::ssrf::validate_external_url(&url, allow_loopback)?;
        let cfg = HttpClientConfig {
            https_only: !allow_loopback,
            tls: TlsMode::WebPki,
            connect_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(10),
            max_response_bytes: 256 * 1024,
            resolver: Some(Arc::new(transport::http_client::SsrfSafeResolver::new(
                allow_loopback,
            ))),
            ..HttpClientConfig::default()
        };
        let client = HttpClient::new(cfg)?;
        Ok(Self {
            url,
            bearer_token,
            client,
        })
    }
}

#[async_trait::async_trait]
impl MailSender for HttpWebhookMailSender {
    async fn send(&self, msg: &MailMessage) -> Result<()> {
        validate_mail_message(msg)?;
        let body = serde_json::to_vec(&serde_json::json!({
            "from": msg.from,
            "to": msg.to,
            "subject": msg.subject,
            "text": msg.text_body,
        }))
        .map_err(Error::backend)?;
        let mut req = HttpRequest::new(Method::POST, self.url.clone())
            .header("content-type", "application/json")?
            .body(body);
        if let Some(tok) = &self.bearer_token {
            req = req.header("authorization", &format!("Bearer {}", tok.as_str()))?;
        }
        let resp = self
            .client
            .send(req)
            .await
            .map_err(|e| Error::backend_message(format!("mail webhook error: {e}")))?;
        if !resp.status.is_success() {
            return Err(Error::backend_message("mail webhook returned non-2xx"));
        }
        Ok(())
    }
}

/// Deterministic in-memory `MailSender` for unit and integration testing.
#[cfg(any(test, feature = "test-support"))]
#[derive(Default)]
pub struct InMemoryMailSender {
    pub sent: Mutex<Vec<MailMessage>>,
}

#[cfg(any(test, feature = "test-support"))]
#[async_trait::async_trait]
impl MailSender for InMemoryMailSender {
    async fn send(&self, msg: &MailMessage) -> Result<()> {
        validate_mail_message(msg)?;
        self.sent.lock().push(msg.clone());
        Ok(())
    }
}

mod data;

#[cfg(test)]
mod tests;
