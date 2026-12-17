use crate::api::{error_json, error_response};
use contracts::table::{TableSchema, is_platform_table_name};
use model::{Error, Result};
use pki::PeerRole;
use transport::{ControllerHttpResponse, authorize_platform_table_peer};

/// Authorize `role` for read or write access to `schema`.
///
/// User-owned tables pass through (governed by route-level role checks).
/// Platform-managed tables delegate to [`authorize_platform_table_peer`];
/// any `_gamja.*` table lacking `PlatformManaged` ownership metadata fails closed.
pub(crate) fn authorize_table_schema_peer(
    role: PeerRole,
    schema: &TableSchema,
    is_write: bool,
) -> Result<()> {
    if let Some(service) = schema.platform_service() {
        authorize_platform_table_peer(role, service, &schema.name, is_write)
    } else if schema.is_platform_managed() || is_platform_table_name(&schema.name) {
        Err(Error::Unauthorized)
    } else {
        Ok(())
    }
}

/// HTTP form of [`authorize_table_schema_peer`]: an authenticated peer without the grant gets `403`.
pub(super) fn require_table_schema_peer(
    role: PeerRole,
    schema: &TableSchema,
    is_write: bool,
) -> std::result::Result<(), ControllerHttpResponse> {
    authorize_table_schema_peer(role, schema, is_write).map_err(|err| match err {
        Error::Unauthorized => error_json(403, "SPIFFE peer role not permitted for table"),
        other => error_response(other),
    })
}

