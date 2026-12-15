use super::*;
use crate::{
    router::user::UserHttpAuth,
    shared::http::parse_json,
    user::rdb::map_data_source_error,
    user_ops::{ApiResult, UserOpsService},
};
use auth::sigv4::SigV4Credentials;
use serde::Deserialize;
use serde_json::{Value as Json, json};
use std::time::Duration;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Target {
    cluster: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Scan {
    cluster: String,
    db: u8,
    pattern: String,
    limit: u32,
    cursor: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Item {
    cluster: String,
    db: u8,
    key: Value,
    cursor: Option<String>,
}
enum Request {
    Containers,
    Collections(Target),
    Page(Scan),
    Get(Item),
}

impl UserOpsService {
    pub(crate) async fn kv_request(
        &self,
        auth: &UserHttpAuth,
        path: Option<&str>,
        body: &[u8],
    ) -> ApiResult<Json> {
        let req = match path {
            Some("containers") => Request::Containers,
            Some("collections") => Request::Collections(parse_json(body)?),
            Some("page") => Request::Page(parse_json(body)?),
            Some("item") => Request::Get(parse_json(body)?),
            _ => return Err(model::Error::NotFound.into()),
        };
        tokio::time::timeout(Duration::from_secs(15), self.browse(auth, req))
            .await
            .unwrap_or_else(|_| {
                Err(Error::Timeout {
                    message: "KV request timed out".into(),
                    request_id: None,
                })
            })
            .map_err(map_data_source_error)
    }
    async fn browse(&self, auth: &UserHttpAuth, req: Request) -> Result<Json> {
        let gateway = self
            .kv
            .as_ref()
            .ok_or_else(|| Error::NotFound("KV gateway is not configured".into()))?;
        let mut lease = None;
        let (access_key, secret_key, token) =
            match (&auth.signing_access_key, &auth.signing_credential) {
                (Some(id), Some(cred)) => (
                    id.as_str(),
                    cred.secret_key.expose_secret(),
                    cred.session_token.as_deref(),
                ),
                (None, None) => {
                    let issued = lease
                        .insert(
                            self.authority
                                .lease_kv_sts(&auth.cookie, &auth.csrf_token)
                                .await
                                .map_err(|_| denied())?,
                        )
                        .credentials();
                    (
                        issued.access_key_id.as_str(),
                        issued.secret_access_key.expose_secret(),
                        Some(issued.session_token.as_str()),
                    )
                }
                _ => return Err(denied()),
            };
        let principal = transport::Principal {
            gateway,
            credentials: SigV4Credentials {
                access_key,
                secret_key,
                service: "kvstore",
                region: &gateway.config.region,
            },
            token,
        };
        let result = async {
            let mut browser = KvBrowser {
                clusters: &gateway.config.clusters,
                principal: &principal,
                pattern: "*",
                item_cursor: None,
            };
            Ok(match req {
                Request::Containers => json!({"containers":browser.list_containers().await?}),
                Request::Collections(target) => {
                    json!({"collections":browser.list_collections(&target.cluster).await?})
                }
                Request::Page(page) => {
                    browser.pattern = &page.pattern;
                    json!(
                        browser
                            .page(&PageRequest {
                                collection: collection(&page.cluster, page.db),
                                limit: page.limit,
                                cursor: page.cursor
                            })
                            .await?
                    )
                }
                Request::Get(item) => {
                    browser.item_cursor = item.cursor.as_deref();
                    let key = ItemKey {
                        values: vec![("key".into(), item.key)],
                    };
                    json!({"item":browser.get_item(&collection(&item.cluster,item.db),&key).await?})
                }
            })
        }
        .await;
        if let Some(lease) = lease {
            lease.finish().await.map_err(|_| backend())?
        }
        result
    }
}
