use super::{SuspensionNotification as Delivery, *};
use crate::{crypto::StaticAutoUnseal, idp::directory::CreateUserReq, tests::open_test_vault};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

#[tokio::test]
async fn notification_outcomes_preserve_one_committed_suspension() -> Result<()> {
    let vault = open_test_vault(Arc::new(StaticAutoUnseal::from_bytes([42; 32]))).await?;
    vault.svc.bootstrap_auto_unseal()?;
    let idp = &vault.svc.idp;
    let tenant = "acme";
    for (user_id, response, expected) in [
        ("success", "204 No Content", Delivery::Delivered),
        ("redirect", "300 Multiple Choices", Delivery::Rejected(300)),
        (
            "failure",
            "503 Service Unavailable",
            Delivery::Rejected(503),
        ),
        ("timeout", "", Delivery::TimedOut),
        ("disconnect", "", Delivery::TransportFailed),
        ("invalid", "", Delivery::SetupFailed),
        ("disabled", "", Delivery::NotConfigured),
    ] {
        idp.dir.create_user(&CreateUserReq {
            tenant: tenant.into(),
            user_id: user_id.into(),
            email: format!("{user_id}@example.com"),
            password: None,
            email_verified: true,
            principal_tags: BTreeMap::new(),
            transitive_tag_keys: vec![],
        })?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}/notify?secret=redacted", listener.local_addr()?);
        let webhook = match expected {
            Delivery::NotConfigured => None,
            Delivery::SetupFailed => Some("invalid://secret"),
            _ => Some(url.as_str()),
        };
        let suspend = idp.suspend_user_and_notify(tenant, user_id, webhook);
        let serve = async {
            let (mut socket, _) = streaming::net::accept_resilient(&listener).await;
            let mut buf = [0; 1024];
            assert!(socket.read(&mut buf).await? > 0);
            assert_eq!(
                idp.dir.get_user(tenant, user_id)?.map(|user| user.status),
                Some(UserStatus::Suspended)
            );
            match expected {
                Delivery::TimedOut => std::future::pending::<()>().await,
                Delivery::TransportFailed => (),
                _ => {
                    socket
                        .write_all(
                            format!("HTTP/1.1 {response}\r\nContent-Length: 0\r\n\r\n").as_bytes(),
                        )
                        .await?
                }
            }
            Ok::<_, Error>(())
        };
        tokio::pin!(suspend);
        let result = tokio::select! {
            result = &mut suspend => result?,
            served = serve => {
                served?;
                suspend.await?
            }
        };
        assert_eq!(result.notification, expected);
        assert_eq!(result.user.status, UserStatus::Suspended);
        assert_eq!(idp.dir.get_user(tenant, user_id)?, Some(result.user));
        assert_eq!(
            idp.audit
                .list(0, 100)?
                .iter()
                .filter(|event| event.action == "idp:SuspendUser" && event.target == user_id)
                .count(),
            1
        );
    }
    Ok(())
}
