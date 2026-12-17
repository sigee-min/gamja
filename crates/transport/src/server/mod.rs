pub(crate) mod agent;
pub(crate) mod auth;
mod block;
pub(crate) mod catalog;
mod config;
pub(crate) mod dispatch;
mod files;
pub(crate) mod limits;
mod listener;
mod objects;
pub(crate) mod rbac;
mod registry;
pub(crate) mod routes;
mod services;
mod table;
pub(crate) mod work;

pub use crate::rpc::frame::QosTier;
pub use config::{
    BlockAdminPeer, ControllerHandler, ControllerHttpRequest, ControllerHttpResponse,
    MemoryReserve, ServerConfig,
};
pub(crate) use config::{PeerConnection, ResponseBody, ServerState};
pub(crate) use dispatch::{reply_error, response};
#[cfg_attr(not(test), allow(unused_imports))]
pub(crate) use listener::start_replication_server;
pub use listener::{
    PreboundListener, ServerHandle, start_block, start_block_tls, start_controller_tls,
    start_multiplex, start_multiplex_tls, start_objects, start_objects_tls,
};
pub use rbac::{AuthMode, authorize_platform_table_peer};
pub use registry::{
    CustomRouteFuture, CustomRouteHandler, ExtensionContext, ExtensionRbacPolicy, ExtensionRoute,
    MAX_EXTENSION_PATH_LEN, MultiplexRouter, RpcServiceExtension,
};
pub use services::{
    BlockServices, CatalogServices, ControlPlaneServices, DataPlaneServices, FilesAdmissionHook,
    FilesDatasetResolver, FilesServices, MultiplexServices, MultiplexServicesBuilder,
    ObjectScopeResolver, ObjectServices, ReplicationPlaneServices,
};
pub use table::{TableServices, TableSplitPort};

/// Extract and validate optional mTLS-propagated verified caller principal (`x-gamja-principal`).
pub(crate) fn extract_caller_principal(
    headers: &hyper::HeaderMap,
) -> model::Result<Option<String>> {
    let mut vals = headers.get_all(contracts::headers::PRINCIPAL).iter();
    let Some(first) = vals.next() else {
        return Ok(None);
    };
    if vals.next().is_some() {
        return Err(model::Error::InvalidArgument(
            "duplicate x-gamja-principal header".into(),
        ));
    }
    let raw = first
        .to_str()
        .map_err(|_| model::Error::InvalidArgument("invalid x-gamja-principal header".into()))?;
    contracts::shield::validate_caller_principal(raw)?;
    Ok(Some(raw.to_owned()))
}
