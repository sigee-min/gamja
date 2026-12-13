#![forbid(unsafe_code)]
//! Admin Console unscoped projection catalog routes (`/console/api/admin/projections*`).

use super::{
    AdminRouterState,
    catalog_codec::parse_delete_projection_id,
    codec::{parse_query, query_param, to_val},
};
use crate::projection_ops::parse_create_projection_payload;
use contracts::unified_view::DeleteProjectionReq;
use model::Error;

impl AdminRouterState {
    pub(super) async fn handle_admin_projections(
        &self,
        is_get: bool,
        is_post: bool,
        path: &str,
        query: &str,
        body_bytes: &[u8],
        principal: &str,
    ) -> model::Result<serde_json::Value> {
        let projections = &self.catalogs.projections;
        match (is_get, is_post, path) {
            (true, false, "/console/api/admin/projections") => {
                let params = parse_query(query)?;
                let source_kind = query_param(&params, "source_kind");
                let list = projections.list_projections(source_kind)?;
                Ok(serde_json::json!({ "projections": list }))
            }
            (
                false,
                true,
                "/console/api/admin/projections" | "/console/api/admin/projections/create",
            ) => {
                let (req, _) = parse_create_projection_payload(body_bytes, principal)?;
                let created = projections.create_projection(&req)?;
                to_val(created)
            }
            (false, true, p)
                if p.starts_with("/console/api/admin/projections/") && p.ends_with("/delete") =>
            {
                let projection_id =
                    parse_delete_projection_id(p, "/console/api/admin/projections/", body_bytes)?;
                projections.delete_projection(&DeleteProjectionReq {
                    projection_id: projection_id.clone(),
                })?;
                Ok(serde_json::json!({
                    "deleted": true,
                    "projection_id": projection_id,
                }))
            }
            _ => Err(Error::NotFound),
        }
    }
}
