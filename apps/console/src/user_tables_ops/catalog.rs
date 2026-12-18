//! User Table catalog CRUD and schema resolution.

use super::CreateUserTableRequest;
use crate::{
    shared::error_mapper::{ApiResult, UserApiError},
    table_view::{TableOverviewView, collect_table_observability, models::build_table_view},
    user_table_codec::build_spec_from_req,
};
use contracts::table::TableName;
use model::Error;
use transport::{AgentPool, ControllerClient, CreateTableRequest, DeleteTableRequest};

pub fn list_all_tables(
    pool: &AgentPool,
    controller: Option<&ControllerClient>,
) -> Vec<TableOverviewView> {
    let (tables, _) = collect_table_observability(pool, controller, &[]);
    tables
}

pub fn create_user_table(
    controller: Option<&ControllerClient>,
    req: CreateUserTableRequest,
    namespace: &str,
) -> ApiResult<TableOverviewView> {
    let ctrl = controller.ok_or_else(|| {
        UserApiError::Core(Error::ResourceExhausted(
            "gamja-controller unavailable for table creation".into(),
        ))
    })?;
    let spec = build_spec_from_req(req, namespace)?;
    let reply = ctrl.create_table(&CreateTableRequest {
        spec,
        initial_partitions: 1,
    })?;
    Ok(build_table_view(reply.schema, Some(&reply.directory), None))
}

pub fn delete_user_table(controller: Option<&ControllerClient>, table_name: &str) -> ApiResult<()> {
    TableName::validate_str(table_name)?;
    let ctrl = controller.ok_or_else(|| {
        UserApiError::Core(Error::ResourceExhausted(
            "gamja-controller unavailable for table deletion".into(),
        ))
    })?;
    let _ = ctrl.delete_table(&DeleteTableRequest::by_name(table_name))?;
    Ok(())
}
