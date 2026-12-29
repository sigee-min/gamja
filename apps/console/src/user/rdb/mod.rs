#![forbid(unsafe_code)]
//! User Space RDB browser operations over the `gw-rdb` AWS RDS Data API.
//!
//! All requests are SigV4-signed with the authenticated session principal's credential. The
//! console adds zero privileges; `gw-rdb` enforces `rds-data:*` and `secretsmanager:GetSecretValue`.

mod browser;
mod client;
mod sql;

pub(crate) use client::build_http_client;

use crate::{
    router::user::UserHttpAuth,
    user_ops::{ApiResult, UserApiError, UserOpsService},
};
use browser::{RdbBrowser, RdbTarget};
use client::{RdbClient, RdbCredentials};
use dashboard::data_source::{
    Collection, DataSource, DataSourceError, ItemKey, MAX_PAGE_LIMIT, PageRequest,
};
use serde::Deserialize;
use zeroize::Zeroizing;

#[derive(Clone, Debug, serde::Serialize)]
pub struct RdbConfigResponse {
    pub configured: bool,
    pub region: String,
    pub max_page_limit: u32,
}

macro_rules! rdb_req {
    ($name:ident { $($(#[$m:meta])* $f:ident: $t:ty),* $(,)? }) => {
        #[derive(Deserialize)]
        struct $name {
            resource_arn: String,
            secret_arn: String,
            $($(#[$m])* $f: $t,)*
        }
    };
    (table $name:ident { $($(#[$m:meta])* $f:ident: $t:ty),* $(,)? }) => {
        rdb_req!($name {
            database: String,
            schema: Option<String>,
            table: String,
            $($(#[$m])* $f: $t,)*
        });
    };
}

rdb_req!(ContainersReq { database: Option<String>, schema: Option<String> });
rdb_req!(CollectionsReq { database: String });
rdb_req!(table DescribeReq {});
rdb_req!(table PageReq { cursor: Option<String>, #[serde(default = "default_page_limit")] limit: u32 });
rdb_req!(table ItemReq { key: ItemKey });
rdb_req!(QueryReq { database: Option<String>, schema: Option<String>, sql: String });

fn default_page_limit() -> u32 {
    50
}

fn finish<T: serde::Serialize>(
    res: Result<T, DataSourceError>,
    key: Option<&'static str>,
) -> ApiResult<serde_json::Value> {
    let val =
        serde_json::to_value(res.map_err(map_data_source_error)?).map_err(model::Error::backend)?;
    Ok(match key {
        Some(k) => {
            let mut m = serde_json::Map::new();
            m.insert(k.to_owned(), val);
            serde_json::Value::Object(m)
        }
        None => val,
    })
}

/// Mint once per browser so all calls, including rollback, share a principal.
async fn resolve_rdb_signing_credential(
    authority: &auth::Authority,
    auth: &UserHttpAuth,
) -> Result<RdbCredentials, DataSourceError> {
    match (
        auth.signing_access_key.as_deref(),
        auth.signing_credential.as_ref(),
    ) {
        (Some(access_key), Some(cred)) if !access_key.is_empty() => Ok(RdbCredentials {
            access_key: access_key.to_owned(),
            secret_key: Zeroizing::new(cred.secret_key.expose_secret().to_owned()),
            session_token: cred.session_token.clone().map(Zeroizing::new),
        }),
        _ => {
            let issued = authority
                .issue_user_sts(auth::sts::IssueUserStsRequest {
                    cookie: &auth.cookie,
                    csrf: &auth.csrf_token,
                    duration_seconds: 900,
                    scope: auth::sts::UserStsScope::RdsData,
                    role_session_name: None,
                })
                .await
                .map_err(|err| match err {
                    model::Error::Unauthorized => DataSourceError::AccessDenied {
                        message: "Unable to issue RDB credentials for this session".into(),
                        request_id: None,
                    },
                    _ => DataSourceError::Backend {
                        message: "RDB credential issuance failed".into(),
                        request_id: None,
                    },
                })?
                .credentials;
            Ok(RdbCredentials {
                access_key: issued.access_key_id,
                secret_key: Zeroizing::new(issued.secret_access_key.expose_secret().to_owned()),
                session_token: Some(Zeroizing::new(issued.session_token)),
            })
        }
    }
}

pub(crate) fn map_data_source_error(err: DataSourceError) -> UserApiError {
    let status = err.http_status();
    let code = err.code();
    let request_id = err.request_id().map(str::to_owned);
    let mut body = serde_json::json!({
        "error": err.message(),
        "code": code,
    });
    if let Some(req_id) = &request_id {
        body["request_id"] = serde_json::json!(req_id);
    }
    UserApiError::Json {
        status,
        body,
        request_id,
    }
}

impl UserOpsService {
    pub fn rdb_config(&self) -> RdbConfigResponse {
        RdbConfigResponse {
            configured: self.endpoints.rdb.is_some(),
            region: self.rdb_region.clone(),
            max_page_limit: MAX_PAGE_LIMIT,
        }
    }

    async fn open_rdb(
        &self,
        auth: &UserHttpAuth,
        resource_arn: String,
        secret_arn: String,
        database: Option<String>,
        schema: Option<String>,
    ) -> ApiResult<RdbBrowser> {
        let open = async {
            let endpoint = self
                .endpoints
                .rdb
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    DataSourceError::InvalidArgument(
                        "RDB Data API endpoint is not configured".into(),
                    )
                })?;
            if resource_arn.trim().is_empty() || secret_arn.trim().is_empty() {
                return Err(DataSourceError::InvalidArgument(
                    "resource_arn and secret_arn are required".into(),
                ));
            }
            let creds = resolve_rdb_signing_credential(&self.authority, auth).await?;
            let client = RdbClient::new(
                self.rdb_http.clone(),
                endpoint,
                self.rdb_region.clone(),
                creds,
            )?;
            let target = RdbTarget {
                resource_arn,
                secret_arn,
                database: database
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| "postgres".to_owned()),
                schema: schema
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| "public".to_owned()),
            };
            Ok(RdbBrowser::new(client, target))
        };
        open.await.map_err(map_data_source_error)
    }

    async fn open_rdb_table(
        &self,
        auth: &UserHttpAuth,
        resource_arn: String,
        secret_arn: String,
        database: String,
        schema: Option<String>,
        name: String,
    ) -> ApiResult<(RdbBrowser, Collection)> {
        let browser = self
            .open_rdb(
                auth,
                resource_arn,
                secret_arn,
                Some(database.clone()),
                schema,
            )
            .await?;
        let ns = browser.target().schema.clone();
        let col = Collection {
            id: format!("{ns}.{name}"),
            container_id: database,
            namespace: Some(ns),
            name,
            kind: "BASE TABLE".to_owned(),
        };
        Ok((browser, col))
    }

    pub(crate) async fn rdb_request(
        &self,
        auth: &UserHttpAuth,
        seg: Option<&str>,
        body: &[u8],
    ) -> ApiResult<serde_json::Value> {
        use crate::shared::http::parse_json;
        match seg {
            Some("containers") => {
                let r: ContainersReq = parse_json(body)?;
                let b = self
                    .open_rdb(auth, r.resource_arn, r.secret_arn, r.database, r.schema)
                    .await?;
                finish(b.list_containers().await, Some("containers"))
            }
            Some("collections") => {
                let r: CollectionsReq = parse_json(body)?;
                let b = self
                    .open_rdb(
                        auth,
                        r.resource_arn,
                        r.secret_arn,
                        Some(r.database.clone()),
                        None,
                    )
                    .await?;
                finish(b.list_collections(&r.database).await, Some("collections"))
            }
            Some("describe") => {
                let r: DescribeReq = parse_json(body)?;
                let (b, c) = self
                    .open_rdb_table(
                        auth,
                        r.resource_arn,
                        r.secret_arn,
                        r.database,
                        r.schema,
                        r.table,
                    )
                    .await?;
                finish(b.describe(&c).await, None)
            }
            Some("page") => {
                let r: PageReq = parse_json(body)?;
                let (b, c) = self
                    .open_rdb_table(
                        auth,
                        r.resource_arn,
                        r.secret_arn,
                        r.database,
                        r.schema,
                        r.table,
                    )
                    .await?;
                finish(
                    b.page(&PageRequest {
                        collection: c,
                        cursor: r.cursor,
                        limit: r.limit,
                    })
                    .await,
                    None,
                )
            }
            Some("item") => {
                let r: ItemReq = parse_json(body)?;
                let (b, c) = self
                    .open_rdb_table(
                        auth,
                        r.resource_arn,
                        r.secret_arn,
                        r.database,
                        r.schema,
                        r.table,
                    )
                    .await?;
                finish(b.get_item(&c, &r.key).await, Some("item"))
            }
            Some("query") => {
                let r: QueryReq = parse_json(body)?;
                let b = self
                    .open_rdb(auth, r.resource_arn, r.secret_arn, r.database, r.schema)
                    .await?;
                finish(
                    b.run_sql_readonly(
                        Some(&b.target().database),
                        Some(&b.target().schema),
                        &r.sql,
                    )
                    .await,
                    None,
                )
            }
            _ => Err(model::Error::NotFound.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use client::build_http_client_with_timeout;
    use std::{
        io::{Read, Write},
        net::TcpListener,
        sync::mpsc,
        time::Duration,
    };

    fn read_http_req(sock: &mut std::net::TcpStream) -> String {
        let (mut buf, mut tmp) = (Vec::new(), [0u8; 2048]);
        let end = loop {
            let n = sock.read(&mut tmp).expect("read");
            assert!(n > 0, "eof");
            buf.extend_from_slice(&tmp[..n]);
            if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break i + 4;
            }
        };
        String::from_utf8_lossy(&buf[..end]).into_owned()
    }

    #[tokio::test]
    async fn rdb_loopback_timeout_rollback_retry_and_eof_mapping() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let (done_tx, done_rx) = mpsc::channel::<()>();
        let srv = std::thread::spawn(move || {
            let (mut paths, mut held, mut rb_attempts) = (Vec::new(), Vec::new(), 0usize);
            for step in 0..7 {
                let (mut sock, _) = listener.accept().expect("accept");
                if step == 6 {
                    // Drop immediately before headers -> 502 transport error (not timeout).
                    drop(sock);
                    continue;
                }
                let head = read_http_req(&mut sock);
                let path = head
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .expect("path")
                    .to_owned();
                paths.push(path.clone());
                let body = match (step, path.as_str()) {
                    (3, "/Execute") => {
                        let hl = head.to_ascii_lowercase();
                        assert!(hl.contains("x-gamja-result-max-rows: 1000"));
                        assert!(hl.contains("x-gamja-result-max-bytes: 1048576"));
                        None
                    }
                    (_, "/BeginTransaction") => Some(r#"{"transactionId":"tx-1"}"#),
                    (_, "/Execute") => Some(r#"{"numberOfRecordsUpdated":0}"#),
                    (_, "/RollbackTransaction") => {
                        rb_attempts += 1;
                        (rb_attempts > 1).then_some(r#"{"transactionStatus":"Rollback Complete"}"#)
                    }
                    other => panic!("unexpected step: {other:?}"),
                };
                if let Some(body) = body {
                    let raw = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(raw.as_bytes());
                } else {
                    held.push(sock);
                }
            }
            let _ = done_tx.send(());
            let _ = release_rx.recv_timeout(Duration::from_secs(5));
            drop(held);
            paths
        });

        let http = build_http_client_with_timeout(true, Duration::from_millis(150)).expect("http");
        let client = RdbClient::new(
            http,
            &format!("http://{addr}"),
            "us-east-1".into(),
            RdbCredentials {
                access_key: "AK".into(),
                secret_key: Zeroizing::new("SK".into()),
                session_token: None,
            },
        )
        .expect("client");
        let browser = RdbBrowser::new(
            client,
            RdbTarget {
                resource_arn: "arn:gamja:rdb:us-east-1:ns:cluster:c1".into(),
                secret_arn: "arn:s".into(),
                database: "db".into(),
                schema: "public".into(),
            },
        );

        let timeout_err = tokio::time::timeout(
            Duration::from_secs(5),
            browser.run_sql_readonly(None, None, "SELECT 1"),
        )
        .await
        .expect("guard")
        .expect_err("stalled SELECT should time out");
        match map_data_source_error(timeout_err) {
            UserApiError::Json { status, body, .. } => {
                assert_eq!(
                    (status, body["code"].as_str()),
                    (408, Some("StatementTimeout"))
                );
            }
            other => panic!("unexpected timeout mapping: {other:?}"),
        }

        let eof_err = tokio::time::timeout(Duration::from_secs(5), browser.list_containers())
            .await
            .expect("guard")
            .expect_err("dropped connection should fail");
        match map_data_source_error(eof_err) {
            UserApiError::Json { status, body, .. } => {
                assert_eq!(
                    (status, body["code"].as_str()),
                    (502, Some("DatabaseError"))
                );
            }
            other => panic!("unexpected eof mapping: {other:?}"),
        }

        done_rx.recv_timeout(Duration::from_secs(5)).expect("done");
        let _ = release_tx.send(());
        assert_eq!(
            srv.join().expect("server"),
            vec![
                "/BeginTransaction",
                "/Execute",
                "/Execute",
                "/Execute",
                "/RollbackTransaction",
                "/RollbackTransaction",
            ]
        );
    }
}
