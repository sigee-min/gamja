//! SCIM 2.0 User/Group provisioning, bearer token management, and live RBAC enrichment.

mod cache;
mod directory;
#[cfg(any(feature = "scim-admin", test))]
mod groups;
mod http;
mod idp_store;
mod types;
#[cfg(any(feature = "scim-admin", test))]
mod users;

pub(crate) use cache::ScimDirectoryCache;
#[cfg(any(feature = "scim-admin", test))]
pub(crate) use directory::matches_scim_user;
pub(crate) use idp_store::IdpDirectoryStore;
pub use idp_store::{
    append_scim_lookup_actions, ensure_scim_lookup_index_ready, next_user_revocation_gen,
    scim_lookup_pks_for, user_row_condition,
};
pub use types::{
    DirectorySnapshot, ScimConfig, ScimEnrichment, ScimGroupMember, ScimGroupRecord,
    ScimTokenIssued, ScimTokenSummary, ScimUserRecord, ScimUserSummary,
};

use crate::Authority;
use model::{Error, Result};
use std::sync::Arc;

#[cfg(any(feature = "scim-admin", test))]
use {
    ::http::Method,
    bytes::Bytes,
    http::{parse_scim_eq_filter, scim_json},
    http_body_util::Full,
    hyper::Response,
    serde::Serialize,
    serde_json::Value,
};

#[cfg(any(feature = "scim-admin", test))]
pub(super) const SCIM_SCHEMA_USER: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
#[cfg(any(feature = "scim-admin", test))]
pub(super) const SCIM_SCHEMA_GROUP: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
#[cfg(any(feature = "scim-admin", test))]
pub(super) const SCIM_SCHEMA_LIST: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
#[cfg(any(feature = "scim-admin", test))]
pub(super) const SCIM_SCHEMA_PATCH: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
#[cfg(any(feature = "scim-admin", test))]
const MAX_LIST_RESULTS: usize = 128;

#[cfg(any(feature = "scim-admin", test))]
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ListResponse {
    schemas: [&'static str; 1],
    total_results: usize,
    start_index: usize,
    items_per_page: usize,
    #[serde(rename = "Resources")]
    resources: Vec<Value>,
}

#[cfg(any(feature = "scim-admin", test))]
pub(super) struct Page<T> {
    start: usize,
    count: usize,
    filter: Option<(String, String)>,
    total: usize,
    records: Vec<T>,
}

#[cfg(any(feature = "scim-admin", test))]
impl<T> Page<T> {
    fn parse(query: &str) -> Result<Self> {
        let params = crate::http::form(query.as_bytes())?;
        let number = |key: &str, default: usize, minimum: usize| -> Result<usize> {
            let Some(raw) = params.get(key) else {
                return Ok(default);
            };
            let invalid = || Error::InvalidArgument("invalid SCIM pagination parameter".into());
            let value = raw.parse::<i64>().map_err(|_| invalid())?;
            Ok(usize::try_from(value.max(0))
                .map_err(|_| invalid())?
                .max(minimum))
        };
        let start = number("startIndex", 1, 1)?;
        let count = number("count", MAX_LIST_RESULTS, 0)?.min(MAX_LIST_RESULTS);
        let filter = params
            .get("filter")
            .and_then(|f| parse_scim_eq_filter(f))
            .map(|(field, value)| (field.to_owned(), value.to_owned()));
        Ok(Self {
            start,
            count,
            filter,
            total: 0,
            records: Vec::new(),
        })
    }

    pub(super) fn extend(&mut self, batch: Vec<T>, matches: impl Fn(&T, &str, &str) -> bool) {
        for record in batch {
            if self
                .filter
                .as_ref()
                .is_some_and(|(field, value)| !matches(&record, field, value))
            {
                continue;
            }
            self.total += 1;
            if self.total >= self.start && self.records.len() < self.count {
                self.records.push(record);
            }
        }
    }

    pub(super) fn records(&self) -> &[T] {
        &self.records
    }
}

impl Authority {
    pub(super) async fn with_idp_directory<T: Send + 'static>(
        &self,
        op: impl FnOnce(&IdpDirectoryStore) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let store = Arc::clone(&self.idp_directory);
        tokio::task::spawn_blocking(move || op(&store))
            .await
            .map_err(|_| Error::ResourceExhausted("idp directory worker failed".into()))?
    }

    pub(super) async fn finish_scim_mutation(&self) -> Result<()> {
        self.invalidate_scim_cache();
        self.bump_revocation_epoch_async().await?;
        Ok(())
    }

    #[cfg(any(feature = "scim-admin", test))]
    pub(super) async fn scim_list<T: Send + 'static>(
        &self,
        query: &str,
        collect: impl FnOnce(&IdpDirectoryStore, &mut Page<T>) -> Result<Vec<Value>> + Send + 'static,
    ) -> Result<Response<Full<Bytes>>> {
        let mut page = Page::parse(query)?;
        self.with_idp_directory(move |store| {
            let resources = collect(store, &mut page)?;
            scim_json(
                200,
                &ListResponse {
                    schemas: [SCIM_SCHEMA_LIST],
                    total_results: page.total,
                    start_index: page.start,
                    items_per_page: resources.len(),
                    resources,
                },
            )
        })
        .await
    }

    #[cfg(any(feature = "scim-admin", test))]
    pub(crate) async fn handle_scim(
        &self,
        method: &Method,
        path: &str,
        query: &str,
        auth_header: Option<&str>,
        body_bytes: &[u8],
    ) -> Result<Response<Full<Bytes>>> {
        let _permit = self.enter()?;
        self.verify_scim_bearer(auth_header).await?;
        let sub = path.strip_prefix("/scim/v2").ok_or(Error::NotFound)?;
        match (method, sub) {
            (&Method::GET, "/ServiceProviderConfig") => http::service_provider_config(),
            (&Method::GET, "/ResourceTypes") => http::resource_types(),
            (&Method::GET, "/Schemas") => http::schemas(),
            (&Method::GET, "/Users") => self.scim_list_users(query).await,
            (&Method::POST, "/Users") => self.scim_create_user(body_bytes).await,
            (&Method::GET, p) if p.starts_with("/Users/") => {
                self.scim_get_user(p.strip_prefix("/Users/").unwrap_or(""))
                    .await
            }
            (&Method::PUT, p) if p.starts_with("/Users/") => {
                self.scim_replace_user(p.strip_prefix("/Users/").unwrap_or(""), body_bytes)
                    .await
            }
            (&Method::PATCH, p) if p.starts_with("/Users/") => {
                self.scim_patch_user(p.strip_prefix("/Users/").unwrap_or(""), body_bytes)
                    .await
            }
            (&Method::DELETE, p) if p.starts_with("/Users/") => {
                self.scim_delete_user(p.strip_prefix("/Users/").unwrap_or(""))
                    .await
            }
            (&Method::GET, "/Groups") => self.scim_list_groups(query).await,
            (&Method::POST, "/Groups") => self.scim_create_group(body_bytes).await,
            (&Method::GET, p) if p.starts_with("/Groups/") => {
                self.scim_get_group(p.strip_prefix("/Groups/").unwrap_or(""))
                    .await
            }
            (&Method::PUT, p) if p.starts_with("/Groups/") => {
                self.scim_replace_group(p.strip_prefix("/Groups/").unwrap_or(""), body_bytes)
                    .await
            }
            (&Method::PATCH, p) if p.starts_with("/Groups/") => {
                self.scim_patch_group(p.strip_prefix("/Groups/").unwrap_or(""), body_bytes)
                    .await
            }
            (&Method::DELETE, p) if p.starts_with("/Groups/") => {
                self.scim_delete_group(p.strip_prefix("/Groups/").unwrap_or(""))
                    .await
            }
            _ => Err(Error::NotFound),
        }
    }
}
