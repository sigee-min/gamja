use super::*;
use crate::{
    router::user::UserHttpAuth,
    shared::tests::test_tables,
    user_ops::{UserApiError, UserEndpointsResponse, UserOpsParams, UserOpsService},
    user_storage::RemoteBucketStorage,
};
use auth::Authority;
use contracts::{
    ObjectService,
    containers::{Container, Create, Directory, Kind},
    test_support::MemObjects,
};
use model::{DatasetId, Error, ObjectCondition, Result};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
};
use tokio::net::TcpListener;
use transport::{AgentEndpoint, AgentPool};

struct StaticBuckets;
impl Directory for StaticBuckets {
    fn containers(&self, kind: Kind) -> Result<Vec<Container>> {
        if kind != Kind::Bucket {
            return Ok(Vec::new());
        }
        Ok(vec![
            Container {
                kind: Kind::Bucket,
                id: "bucket-a".into(),
                name: "bucket-a".into(),
                dataset: 11,
                revision: 1,
                slot: 0,
                read_only: false,
                creation_token: None,
            },
            Container {
                kind: Kind::Bucket,
                id: "bucket-b".into(),
                name: "bucket-b".into(),
                dataset: 22,
                revision: 1,
                slot: 0,
                read_only: false,
                creation_token: None,
            },
        ])
    }
    fn create(&self, _: Create) -> Result<Container> {
        Err(Error::InvalidArgument("unused".into()))
    }
    fn delete(&self, _: Kind, _: &str, _: u64) -> Result<()> {
        Ok(())
    }
    fn enter(&self, _: DatasetId) -> Result<Box<dyn Send + Sync>> {
        Ok(Box::new(()))
    }
}

struct AuthorityS3Provider(Arc<Authority>);
#[async_trait::async_trait]
impl s3::CredentialProvider for AuthorityS3Provider {
    async fn lookup(&self, access_key: &str) -> Result<Option<s3::SigningCredential>> {
        Ok(self
            .0
            .lookup(access_key)
            .await?
            .map(|c| s3::SigningCredential {
                secret_key: c.secret_key,
                session_token: c.session_token,
                expires_at: c.expires_at,
                principal: c.principal,
            }))
    }
    async fn authorize(
        &self,
        access_key: &str,
        session_token: Option<&str>,
        action: &str,
        resource: &str,
    ) -> Result<bool> {
        self.0
            .authorize(access_key, session_token, action, resource)
            .await
    }
}

async fn admin_session() -> (Arc<Authority>, UserHttpAuth) {
    let mut auth_cfg = auth::Config::new("http://127.0.0.1:8080").unwrap();
    auth_cfg.network.allow_insecure_loopback = true;
    auth_cfg.providers.bootstrap_admin_password =
        Some(zeroize::Zeroizing::new("Admin-Test-Pass-1234!".into()));
    let authority = Authority::new(test_tables(), auth_cfg).await.unwrap();
    crate::shared::auth_gate::ensure_root_admin_role(&authority)
        .await
        .unwrap();
    let admin_sess = authority
        .local_login(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            "admin",
            zeroize::Zeroizing::new("Admin-Test-Pass-1234!".into()),
        )
        .await
        .unwrap();
    let user_auth = UserHttpAuth {
        principal: admin_sess.principal,
        cookie: admin_sess.cookie,
        csrf_token: admin_sess.csrf_token,
        signing_access_key: None,
        signing_credential: None,
        authz_principal: None,
    };
    (authority, user_auth)
}

fn user_ops(
    authority: Arc<Authority>,
    objects: Arc<MemObjects>,
    s3: Option<String>,
) -> UserOpsService {
    let lo = SocketAddr::from((Ipv4Addr::LOCALHOST, 7000));
    let pool = AgentPool::direct(
        AgentEndpoint::direct(lo),
        crate::test_mtls::get().pool_cfg(),
    )
    .unwrap();
    let p2 = pool.clone();
    let dir: Arc<dyn Directory> = Arc::new(StaticBuckets);
    UserOpsService::new(UserOpsParams {
        authority,
        pool: pool.clone(),
        controller: None,
        hooks: Arc::new(crate::shared::hooks_client::HooksClient::new(None, true).unwrap()),
        bucket_storage: Arc::new(RemoteBucketStorage::new(Arc::clone(&dir), objects)),
        file_share_storage: Arc::new(crate::user_storage::new_file_share_storage(
            dir,
            Arc::new(move |ds| Arc::new(p2.pooled_files(Some(ds)))),
            "127.0.0.1".into(),
            2049,
        )),
        public_origin: "http://127.0.0.1:8080".into(),
        endpoints: UserEndpointsResponse {
            s3,
            table: None,
            dynamodb: None,
            registry: None,
            webdav: None,
            nfs: None,
            rdb: None,
            function: None,
        },
    })
    .unwrap()
}

#[tokio::test]
async fn bucket_summary_reports_totals_only_when_usage_scan_completes() {
    let (authority, user_auth) = admin_session().await;
    let objects = Arc::new(MemObjects::default());
    let svc = user_ops(authority, Arc::clone(&objects), None);
    let dataset = DatasetId(11);
    let body = b"abc";
    for index in 0..2048 {
        objects
            .put_object(
                dataset,
                &format!("object-{index:04}"),
                &mut body.as_slice(),
                ObjectCondition::Any,
                &[],
            )
            .unwrap();
    }

    let complete = svc.bucket_summary(&user_auth, "bucket-a").await.unwrap();
    assert_eq!(complete.object_count, Some(2048));
    assert_eq!(complete.used_bytes, Some(6144));

    objects
        .put_object(
            dataset,
            "object-2048",
            &mut body.as_slice(),
            ObjectCondition::Any,
            &[],
        )
        .unwrap();
    let truncated = svc.bucket_summary(&user_auth, "bucket-a").await.unwrap();
    let json = serde_json::to_value(truncated).unwrap();
    assert_eq!(json.get("object_count"), Some(&serde_json::Value::Null));
    assert_eq!(json.get("used_bytes"), Some(&serde_json::Value::Null));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn presign_object_issues_sts_sigv4_urls_verified_natively_by_s3_gateway() {
    let (authority, user_auth) = admin_session().await;

    // Start a live S3 gateway using Authority as its credential provider.
    let objects = Arc::new(MemObjects::default());
    let mut s3_cfg = s3::Config::new(
        s3::PersistentState {
            tables: test_tables(),
            parts: objects.clone(),
        },
        Arc::new(StaticBuckets),
    );
    s3_cfg.security.credential_provider =
        Some(Arc::new(AuthorityS3Provider(Arc::clone(&authority))));
    let gw = s3::Gateway::new(objects.clone(), s3_cfg).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let s3_addr = listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let gw_handle = tokio::spawn({
        let gw = gw.clone();
        async move {
            let _ = gw
                .serve(listener, None, async {
                    let _ = stop_rx.await;
                })
                .await;
        }
    });

    let svc = user_ops(
        Arc::clone(&authority),
        objects,
        Some(format!("http://{s3_addr}")),
    );

    let key = "dir/my file+100%.txt";
    let put_presigned = svc
        .presign_object(
            &user_auth,
            PresignObjectRequest {
                bucket: "bucket-a".into(),
                key: key.into(),
                method: "PUT".into(),
                expires_secs: 300,
            },
        )
        .await
        .unwrap();
    assert_eq!(put_presigned.method, "PUT");
    assert_eq!(put_presigned.expires_secs, 300);
    assert!(
        put_presigned
            .url
            .contains("X-Amz-Algorithm=AWS4-HMAC-SHA256")
    );
    assert!(put_presigned.url.contains("X-Amz-Credential=ASIA"));
    assert!(put_presigned.url.contains("X-Amz-Security-Token="));
    assert!(put_presigned.url.contains("X-Amz-SignedHeaders=host"));
    assert!(put_presigned.url.contains("X-Amz-Signature="));

    let client = transport::http_client::HttpClient::new(Default::default()).unwrap();
    let put_resp = client
        .send(
            transport::http_client::HttpRequest::put(&put_presigned.url)
                .body("hello standard sigv4!"),
        )
        .await
        .unwrap();
    assert_eq!(put_resp.status.as_u16(), 200);

    let get_presigned = svc
        .presign_object(
            &user_auth,
            PresignObjectRequest {
                bucket: "bucket-a".into(),
                key: key.into(),
                method: "GET".into(),
                expires_secs: 300,
            },
        )
        .await
        .unwrap();
    let get_resp = client
        .send(transport::http_client::HttpRequest::get(&get_presigned.url))
        .await
        .unwrap();
    assert_eq!(get_resp.status.as_u16(), 200);
    assert_eq!(get_resp.text().unwrap(), "hello standard sigv4!");

    // Tampered signature is rejected by live S3 gateway.
    let flipped = if get_presigned.url.ends_with('0') {
        '1'
    } else {
        '0'
    };
    let tampered = format!(
        "{}{flipped}",
        &get_presigned.url[..get_presigned.url.len() - 1]
    );
    let bad_resp = client
        .send(transport::http_client::HttpRequest::get(&tampered))
        .await
        .unwrap();
    assert_eq!(bad_resp.status.as_u16(), 403);

    // Revoking the issued ASIA STS credential immediately invalidates the presigned URL.
    let parsed = url::Url::parse(&get_presigned.url).unwrap();
    let cred_param = parsed
        .query_pairs()
        .find(|(k, _)| k == "X-Amz-Credential")
        .unwrap()
        .1
        .into_owned();
    let access_key = cred_param.split('/').next().unwrap();
    assert!(access_key.starts_with("ASIA"));
    authority
        .revoke(&user_auth.cookie, &user_auth.csrf_token, access_key)
        .await
        .unwrap();
    let revoked_resp = client
        .send(transport::http_client::HttpRequest::get(&get_presigned.url))
        .await
        .unwrap();
    assert_eq!(revoked_resp.status.as_u16(), 403);

    // Missing bucket returns NotFound before issuing STS credentials.
    let missing = svc
        .presign_object(
            &user_auth,
            PresignObjectRequest {
                bucket: "bucket-missing".into(),
                key: "secret.txt".into(),
                method: "GET".into(),
                expires_secs: 300,
            },
        )
        .await;
    assert!(matches!(missing, Err(UserApiError::Core(Error::NotFound))));

    // Invalid method or TTL rejected cleanly.
    let bad_method = svc
        .presign_object(
            &user_auth,
            PresignObjectRequest {
                bucket: "bucket-a".into(),
                key: "hello.txt".into(),
                method: "DELETE".into(),
                expires_secs: 300,
            },
        )
        .await;
    assert!(matches!(
        bad_method,
        Err(UserApiError::Core(Error::InvalidArgument(_)))
    ));

    // Requested TTL above STS ceiling is bounded to the actual STS token lifetime (<= 3600s).
    let capped = svc
        .presign_object(
            &user_auth,
            PresignObjectRequest {
                bucket: "bucket-a".into(),
                key: key.into(),
                method: "GET".into(),
                expires_secs: 7_200,
            },
        )
        .await
        .unwrap();
    assert!(capped.expires_secs <= 3_600);
    assert!(
        capped
            .url
            .contains(&format!("X-Amz-Expires={}", capped.expires_secs))
    );

    let _ = stop_tx.send(());
    let _ = gw_handle.await;
}
