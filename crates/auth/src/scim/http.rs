#[cfg(any(feature = "scim-admin", test))]
use super::{SCIM_SCHEMA_GROUP, SCIM_SCHEMA_LIST, SCIM_SCHEMA_USER};
#[cfg(any(feature = "scim-admin", test))]
use crate::http::wire::bytes_response;
#[cfg(any(feature = "scim-admin", test))]
use bytes::Bytes;
#[cfg(any(feature = "scim-admin", test))]
use http_body_util::Full;
#[cfg(any(feature = "scim-admin", test))]
use hyper::Response;
use model::{Error, Result};
#[cfg(any(feature = "scim-admin", test))]
use serde::Serialize;

#[cfg(any(feature = "scim-admin", test))]
const SCIM_CONTENT_TYPE: &str = "application/scim+json; charset=utf-8";

#[cfg(any(feature = "scim-admin", test))]
pub(super) fn service_provider_config() -> Result<Response<Full<Bytes>>> {
    scim_json(
        200,
        &serde_json::json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
            "patch": { "supported": true },
            "bulk": { "supported": false, "maxOperations": 0, "maxPayloadSize": 0 },
            "filter": { "supported": true, "maxResults": super::MAX_LIST_RESULTS },
            "changePassword": { "supported": false },
            "sort": { "supported": false },
            "etag": { "supported": false },
            "authenticationSchemes": [{
                "type": "oauthbearertoken",
                "name": "OAuth Bearer Token",
                "description": "Bearer token authentication for SCIM 2.0 provisioning"
            }]
        }),
    )
}

#[cfg(any(feature = "scim-admin", test))]
pub(super) fn resource_types() -> Result<Response<Full<Bytes>>> {
    scim_json(
        200,
        &serde_json::json!({
            "schemas": [SCIM_SCHEMA_LIST],
            "totalResults": 2,
            "Resources": [
                {
                    "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],
                    "id": "User",
                    "name": "User",
                    "endpoint": "/Users",
                    "schema": SCIM_SCHEMA_USER
                },
                {
                    "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],
                    "id": "Group",
                    "name": "Group",
                    "endpoint": "/Groups",
                    "schema": SCIM_SCHEMA_GROUP
                }
            ]
        }),
    )
}

#[cfg(any(feature = "scim-admin", test))]
pub(super) fn schemas() -> Result<Response<Full<Bytes>>> {
    scim_json(
        200,
        &serde_json::json!({
            "schemas": [SCIM_SCHEMA_LIST],
            "totalResults": 2,
            "Resources": [
                { "id": SCIM_SCHEMA_USER, "name": "User" },
                { "id": SCIM_SCHEMA_GROUP, "name": "Group" }
            ]
        }),
    )
}

#[cfg(any(feature = "scim-admin", test))]
pub(super) fn parse_scim_eq_filter(filter: &str) -> Option<(&str, &str)> {
    let (lhs, rhs) = filter.split_once(" eq ")?;
    let val = rhs.trim().strip_prefix('"')?.strip_suffix('"')?;
    Some((lhs.trim(), val))
}

pub(super) fn validate_scim_id(id: &str) -> Result<()> {
    if id.is_empty()
        || id.len() > 64
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(Error::InvalidArgument("invalid SCIM resource id".into()));
    }
    Ok(())
}

#[cfg(any(feature = "scim-admin", test))]
pub(super) fn validate_scim_text(value: &str, max: usize) -> Result<()> {
    if value.is_empty() || value.len() > max || value.chars().any(char::is_control) {
        return Err(Error::InvalidArgument("invalid SCIM string field".into()));
    }
    Ok(())
}

#[cfg(any(feature = "scim-admin", test))]
pub(super) fn scim_empty(status: u16) -> Response<Full<Bytes>> {
    bytes_response(status, None, Bytes::new())
}

#[cfg(any(feature = "scim-admin", test))]
pub(super) fn scim_json(status: u16, value: &impl Serialize) -> Result<Response<Full<Bytes>>> {
    let encoded = serde_json::to_vec(value).map_err(Error::backend)?;
    Ok(bytes_response(
        status,
        Some(SCIM_CONTENT_TYPE),
        Bytes::from(encoded),
    ))
}

#[cfg(any(feature = "scim-admin", test))]
pub(super) enum ScimError {
    DuplicateUser,
    DuplicateGroup,
    #[cfg(feature = "scim-admin")]
    Denial(u16, &'static str),
}

#[cfg(feature = "scim-admin")]
impl crate::Authority {
    pub(crate) fn scim_denial(status: u16, detail: &'static str) -> Response<Full<Bytes>> {
        ScimError::Denial(status, detail).response()
    }
}

#[cfg(any(feature = "scim-admin", test))]
impl ScimError {
    pub(super) fn response(self) -> Response<Full<Bytes>> {
        let (status, detail, scim_type) = match self {
            Self::DuplicateUser => (409, "userName already provisioned", Some("uniqueness")),
            Self::DuplicateGroup => (409, "displayName already provisioned", Some("uniqueness")),
            #[cfg(feature = "scim-admin")]
            Self::Denial(status, detail) => (status, detail, None),
        };
        let mut body = serde_json::json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:Error"],
            "detail": detail,
            "status": status.to_string(),
        });
        if let Some(kind) = scim_type {
            body["scimType"] = kind.into();
        }
        bytes_response(
            status,
            Some(SCIM_CONTENT_TYPE),
            Bytes::from(body.to_string()),
        )
    }
}

