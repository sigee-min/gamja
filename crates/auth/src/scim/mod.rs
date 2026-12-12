//! SCIM 2.0 User/Group provisioning, bearer token management, and live RBAC enrichment.

mod cache;
mod directory;
#[cfg(any(feature = "scim-admin", test))]
mod groups;
mod http;
mod idp_store;
#[cfg(any(feature = "scim-admin", test))]
mod list;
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

#[cfg(any(feature = "scim-admin", test))]
use crate::Authority;
#[cfg(any(feature = "scim-admin", test))]
use ::http::Method;
#[cfg(any(feature = "scim-admin", test))]
use bytes::Bytes;
#[cfg(any(feature = "scim-admin", test))]
use http_body_util::Full;
#[cfg(any(feature = "scim-admin", test))]
use hyper::Response;
#[cfg(any(feature = "scim-admin", test))]
use model::{Error, Result};

#[cfg(any(feature = "scim-admin", test))]
pub(super) const SCIM_SCHEMA_USER: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
#[cfg(any(feature = "scim-admin", test))]
pub(super) const SCIM_SCHEMA_GROUP: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
#[cfg(any(feature = "scim-admin", test))]
pub(super) const SCIM_SCHEMA_LIST: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
#[cfg(any(feature = "scim-admin", test))]
pub(super) const SCIM_SCHEMA_PATCH: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";

#[cfg(any(feature = "scim-admin", test))]
impl Authority {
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
                let id = p.strip_prefix("/Users/").unwrap_or("");
                self.scim_get_user(id).await
            }
            (&Method::PUT, p) if p.starts_with("/Users/") => {
                let id = p.strip_prefix("/Users/").unwrap_or("");
                self.scim_replace_user(id, body_bytes).await
            }
            (&Method::PATCH, p) if p.starts_with("/Users/") => {
                let id = p.strip_prefix("/Users/").unwrap_or("");
                self.scim_patch_user(id, body_bytes).await
            }
            (&Method::DELETE, p) if p.starts_with("/Users/") => {
                let id = p.strip_prefix("/Users/").unwrap_or("");
                self.scim_delete_user(id).await
            }
            (&Method::GET, "/Groups") => self.scim_list_groups(query).await,
            (&Method::POST, "/Groups") => self.scim_create_group(body_bytes).await,
            (&Method::GET, p) if p.starts_with("/Groups/") => {
                let id = p.strip_prefix("/Groups/").unwrap_or("");
                self.scim_get_group(id).await
            }
            (&Method::PUT, p) if p.starts_with("/Groups/") => {
                let id = p.strip_prefix("/Groups/").unwrap_or("");
                self.scim_replace_group(id, body_bytes).await
            }
            (&Method::PATCH, p) if p.starts_with("/Groups/") => {
                let id = p.strip_prefix("/Groups/").unwrap_or("");
                self.scim_patch_group(id, body_bytes).await
            }
            (&Method::DELETE, p) if p.starts_with("/Groups/") => {
                let id = p.strip_prefix("/Groups/").unwrap_or("");
                self.scim_delete_group(id).await
            }
            _ => Err(Error::NotFound),
        }
    }
}
