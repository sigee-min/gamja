use super::{
    BufReader, EmailTransportMode, PutEmailSettingsReq, load_email_settings, read_smtp_reply,
    save_email_settings,
};
use crate::{crypto::StaticAutoUnseal, tests::open_test_vault};
use model::{Error, Result};
use std::sync::Arc;

#[tokio::test]
async fn smtp_credentials_follow_only_the_same_account_and_transport() -> Result<()> {
    let h = open_test_vault(Arc::new(StaticAutoUnseal::from_bytes([31; 32]))).await?;
    let svc = h.svc;
    svc.bootstrap_auto_unseal()?;
    let save = |req: &PutEmailSettingsReq| save_email_settings(&svc.store, &svc.keys, "acme", req);
    let load = || load_email_settings(&svc.store, "acme").map(Option::unwrap);
    let mut req = PutEmailSettingsReq {
        mode: EmailTransportMode::SmtpStartTls,
        from_address: "sender@acme.com".into(),
        smtp_host: Some("smtp.acme.com".into()),
        smtp_port: Some(587),
        smtp_username: Some("alice".into()),
        smtp_password: Some("synthetic-password".into()),
        webhook_url: None,
        webhook_token: None,
        allow_loopback: false,
    };
    assert!(save(&req)?.has_smtp_password);
    let original = load()?;
    req.smtp_password = None;
    req.smtp_host = Some(" SMTP.ACME.COM ".into());
    req.from_address = "new@acme.com".into();
    assert!(save(&req)?.has_smtp_password);
    let before = load()?;
    assert!(before.smtp_password_sealed_b64 == original.smtp_password_sealed_b64);
    assert!(!save_email_settings(&svc.store, &svc.keys, "other", &req)?.has_smtp_password);

    for change in [
        PutEmailSettingsReq {
            smtp_host: Some("other.acme.com".into()),
            ..req.clone()
        },
        PutEmailSettingsReq {
            smtp_port: Some(465),
            ..req.clone()
        },
        PutEmailSettingsReq {
            smtp_username: Some("Alice".into()),
            ..req.clone()
        },
        PutEmailSettingsReq {
            smtp_username: None,
            ..req.clone()
        },
        PutEmailSettingsReq {
            mode: EmailTransportMode::SmtpImplicitTls,
            ..req.clone()
        },
        PutEmailSettingsReq {
            mode: EmailTransportMode::Disabled,
            ..req.clone()
        },
    ] {
        let err = save(&change).unwrap_err();
        assert!(matches!(err, Error::InvalidArgument(_)));
        assert!(!err.to_string().contains("synthetic-password"));
        assert!(load()? == before);
    }
    req.smtp_host = Some("other.acme.com".into());
    req.smtp_password = Some("replacement".into());
    assert!(save(&req)?.has_smtp_password);
    assert!(load()?.smtp_password_sealed_b64 != before.smtp_password_sealed_b64);
    req.smtp_username = None;
    req.smtp_password = Some(String::new());
    assert!(!save(&req)?.has_smtp_password);
    assert!(load()?.smtp_password_sealed_b64.is_none());
    Ok(())
}

#[tokio::test]
async fn webhook_inheritance_checks_the_full_wire_destination_before_writing() -> Result<()> {
    let h = open_test_vault(Arc::new(StaticAutoUnseal::from_bytes([32; 32]))).await?;
    let svc = h.svc;
    svc.bootstrap_auto_unseal()?;
    let save = |req: &PutEmailSettingsReq| save_email_settings(&svc.store, &svc.keys, "acme", req);
    let load = || load_email_settings(&svc.store, "acme").map(Option::unwrap);
    let mut req = PutEmailSettingsReq {
        mode: EmailTransportMode::HttpWebhook,
        from_address: "sender@acme.com".into(),
        smtp_host: None,
        smtp_port: None,
        smtp_username: None,
        smtp_password: None,
        webhook_url: Some("https://hooks.acme.com/mail?id=A".into()),
        webhook_token: Some("synthetic-token".into()),
        allow_loopback: false,
    };
    assert!(save(&req)?.has_webhook_token);
    let original = load()?;
    req.webhook_token = None;
    req.webhook_url = Some("https://HOOKS.acme.com:443/mail?id=A".into());
    assert!(save(&req)?.has_webhook_token);
    let before = load()?;
    assert!(before.webhook_token_sealed_b64 == original.webhook_token_sealed_b64);
    req.smtp_password = Some("uncommitted-password".into());
    for url in [
        "https://other.acme.com/mail?id=A",
        "https://hooks.acme.com:8443/mail?id=A",
        "https://hooks.acme.com/Mail?id=A",
        "https://hooks.acme.com/mail?id=a",
    ] {
        req.webhook_url = Some(url.into());
        let err = save(&req).unwrap_err();
        assert!(matches!(err, Error::InvalidArgument(_)));
        let diagnostic = err.to_string();
        for private in [
            "synthetic-token",
            "uncommitted-password",
            url,
            before.webhook_token_sealed_b64.as_deref().unwrap(),
        ] {
            assert!(!diagnostic.contains(private));
        }
        assert!(load()? == before);
    }
    req.smtp_password = None;
    req.webhook_token = Some("replacement".into());
    assert!(save(&req)?.has_webhook_token);
    assert!(load()?.webhook_token_sealed_b64 != before.webhook_token_sealed_b64);
    req.webhook_url = None;
    req.mode = EmailTransportMode::Disabled;
    req.webhook_token = Some(String::new());
    assert!(!save(&req)?.has_webhook_token);
    assert!(load()?.webhook_token_sealed_b64.is_none());
    Ok(())
}

#[tokio::test]
async fn code_only_terminates_without_consuming_the_next_reply() {
    for reply in ["250\r\n", "250-first\r\n250\r\n"] {
        let input = format!("{reply}550 rejected\r\n");
        let mut reader = BufReader::new(input.as_bytes());
        assert_eq!(read_smtp_reply(&mut reader, "250").await.unwrap(), reply);
        assert_eq!(
            read_smtp_reply(&mut reader, "550").await.unwrap(),
            "550 rejected\r\n"
        );
    }
}

#[tokio::test]
async fn multiline_preserves_capabilities_across_fragmented_reads() {
    let reply = "250-host\r\n250-STARTTLS\r\n250 AUTH PLAIN\r\n";
    let mut reader = BufReader::with_capacity(1, reply.as_bytes());
    assert_eq!(read_smtp_reply(&mut reader, "250").await.unwrap(), reply);
}

#[tokio::test]
async fn rejects_inconsistent_or_malformed_lines() {
    for reply in [
        "250-first\r\n550 rejected\r\n",
        "250-first\r\n550-other\r\n250 ok\r\n",
        "550-first\r\n250 ok\r\n",
        "250Xbad\r\n250 ok\r\n",
        "2500 bad\r\n250 ok\r\n",
        "250-first\r\n25\r\n",
        "250 ok\n",
        "250-first\n250 ok\r\n",
        "250 ok\rhidden\r\n",
    ] {
        let mut reader = BufReader::new(reply.as_bytes());
        assert!(
            read_smtp_reply(&mut reader, "250").await.is_err(),
            "{reply:?}"
        );
    }
}

#[tokio::test]
async fn eof_never_completes_a_reply() {
    for reply in [
        "",
        "250",
        "250 ok",
        "250 ok\r",
        "250-first\r\n",
        "250-first\r\n250 ok",
    ] {
        let mut reader = BufReader::new(reply.as_bytes());
        assert!(
            read_smtp_reply(&mut reader, "250").await.is_err(),
            "{reply:?}"
        );
    }
}

fn message(body: &str) -> super::MailMessage {
    super::MailMessage {
        from: "sender@example.org".into(),
        to: "recipient@example.org".into(),
        subject: "Verification".into(),
        text_body: body.into(),
    }
}

#[tokio::test]
async fn data_preserves_logical_lines_and_escapes_every_leading_dot() {
    for (body, expected) in [
        (
            "Verification code: 123\nMagic link: link\nExpires in 15 minutes.",
            "Verification code: 123\r\nMagic link: link\r\nExpires in 15 minutes.\r\n",
        ),
        (".first\n.\n..last", "..first\r\n..\r\n...last\r\n"),
        (".first\r\n.\r\n..last", "..first\r\n..\r\n...last\r\n"),
        ("é.x\r.\n\r\n", "é.x\r\n..\r\n\r\n\r\n"),
        ("\n\n", "\r\n\r\n\r\n"),
        ("", "\r\n"),
    ] {
        let mut wire = Vec::new();
        super::data::write_data(&mut wire, &message(body))
            .await
            .unwrap();
        let wire = String::from_utf8(wire).unwrap();
        let (_, data) = wire.split_once("\r\n\r\n").unwrap();
        assert_eq!(data, format!("{expected}.\r\n"), "{body:?}");
    }
}

#[tokio::test]
async fn data_propagates_buffered_write_failure() {
    let (mut writer, reader) = tokio::io::duplex(1);
    drop(reader);
    let error = super::data::write_data(&mut writer, &message("."))
        .await
        .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
}

use super::SmtpTlsSender;
use gateway_kit::http::{PeerRole, test_support::ClusterTestPki};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, DuplexStream};

fn sender(implicit_tls: bool) -> SmtpTlsSender {
    SmtpTlsSender {
        host: "localhost".into(),
        port: if implicit_tls { 465 } else { 587 },
        implicit_tls,
        username: Some("user".into()),
        password: Some("pass".to_owned().into()),
        allow_loopback: true,
    }
}

async fn expect_line<S: AsyncRead + Unpin>(reader: &mut BufReader<S>, expected: &str) {
    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();
    assert_eq!(line, format!("{expected}\r\n"));
}

async fn before_tls(stream: DuplexStream, implicit: bool) -> DuplexStream {
    if implicit {
        return stream;
    }
    let mut peer = BufReader::new(stream);
    peer.get_mut().write_all(b"220 welcome\r\n").await.unwrap();
    expect_line(&mut peer, "EHLO localhost").await;
    peer.get_mut().write_all(b"250 STARTTLS\r\n").await.unwrap();
    expect_line(&mut peer, "STARTTLS").await;
    peer.get_mut().write_all(b"220 upgrade\r\n").await.unwrap();
    peer.into_inner()
}

async fn until_data<S: AsyncRead + AsyncWrite + Unpin>(peer: &mut BufReader<S>, implicit: bool) {
    if implicit {
        peer.get_mut().write_all(b"220 welcome\r\n").await.unwrap();
    }
    for (command, reply) in [
        ("EHLO localhost", "250 AUTH PLAIN"),
        ("AUTH PLAIN AHVzZXIAcGFzcw==", "235 OK"),
        ("MAIL FROM:<sender@example.org>", "250 OK"),
        ("RCPT TO:<recipient@example.org>", "250 OK"),
        ("DATA", "354 continue"),
    ] {
        expect_line(peer, command).await;
        peer.get_mut()
            .write_all(format!("{reply}\r\n").as_bytes())
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn one_greeting_and_encrypted_commands_in_both_modes() {
    let slot = ClusterTestPki::new().slot(PeerRole::IdVault, "smtp");
    let tls = slot.load();
    for implicit in [true, false] {
        let (client, server) = tokio::io::duplex(4096);
        let peer = async {
            let stream = before_tls(server, implicit).await;
            let mut peer = BufReader::new(tls.acceptor.accept(stream).await.unwrap());
            until_data(&mut peer, implicit).await;
            loop {
                let mut line = String::new();
                assert_ne!(peer.read_line(&mut line).await.unwrap(), 0);
                if line == ".\r\n" {
                    break;
                }
            }
            peer.get_mut().write_all(b"250 accepted\r\n").await.unwrap();
            expect_line(&mut peer, "QUIT").await;
        };
        let sender = sender(implicit);
        let msg = message("test");
        let (result, ()) = tokio::join!(
            sender.deliver(async { Ok(client) }, &tls.connector, &msg),
            peer
        );
        result.unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn delivery_deadline_covers_connection_handshake_and_blocked_data_in_both_modes() {
    use tokio::{io::AsyncReadExt, time::Instant};
    let slot = ClusterTestPki::new().slot(PeerRole::IdVault, "smtp");
    let tls = slot.load();
    let msg = message(&"x".repeat(256 * 1024));
    for implicit in [true, false] {
        for block_data in [false, true] {
            let sender = sender(implicit);
            let (client, server) = tokio::io::duplex(4096);
            let start = Instant::now();
            let connect = async {
                tokio::time::sleep(super::SMTP_TIMEOUT / 2).await;
                Ok(client)
            };
            let mut stalled = false;
            let peer = async {
                let mut stream = before_tls(server, implicit).await;
                if block_data {
                    let mut peer = BufReader::new(tls.acceptor.accept(stream).await.unwrap());
                    until_data(&mut peer, implicit).await;
                    assert_eq!(peer.read_u8().await.unwrap(), b'F');
                    stalled = true;
                    std::future::pending::<()>().await;
                } else {
                    // The peer receives ClientHello but never answers it.
                    assert_eq!(stream.read_u8().await.unwrap(), 0x16);
                    stalled = true;
                    std::future::pending::<()>().await;
                }
            };
            let result = tokio::select! {
                result = sender.deliver(connect, &tls.connector, &msg) => result,
                () = peer => unreachable!(),
            };
            assert!(stalled);
            assert!(
                matches!(result, Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::TimedOut)
            );
            assert_eq!(start.elapsed(), super::SMTP_TIMEOUT);
        }
    }
}

#[test]
fn email_settings_round_trips_and_rejects_missing_or_null_allow_loopback() {
    let rec = super::EmailSettings {
        tenant: "acme".into(),
        mode: EmailTransportMode::Disabled,
        from_address: "noreply@acme.example".into(),
        smtp_host: None,
        smtp_port: None,
        smtp_username: None,
        smtp_password_sealed_b64: None,
        webhook_url: None,
        webhook_token_sealed_b64: None,
        allow_loopback: false,
        updated_at_ms: 42,
    };
    let encoded = serde_json::to_vec(&rec).unwrap();
    let decoded: super::EmailSettings = serde_json::from_slice(&encoded).unwrap();
    assert_eq!(decoded, rec);

    let mut omitted: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
    omitted.as_object_mut().unwrap().remove("allow_loopback");
    assert!(serde_json::from_value::<super::EmailSettings>(omitted).is_err());

    let mut null_val: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
    null_val["allow_loopback"] = serde_json::Value::Null;
    assert!(serde_json::from_value::<super::EmailSettings>(null_val).is_err());
}
