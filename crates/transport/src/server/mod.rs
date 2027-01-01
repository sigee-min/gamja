pub(crate) mod agent;
pub(crate) mod auth;
pub(crate) mod catalog;
mod config;
pub(crate) mod dispatch;
pub(crate) mod limits;
mod listener;
pub(crate) mod rbac;
mod registry;
pub(crate) mod routes;
mod services;
pub(crate) mod work;

pub use crate::rpc::frame::QosTier;
pub use config::{
    ControllerHandler, ControllerHttpRequest, ControllerHttpResponse, MemoryReserve, ServerConfig,
};
pub(crate) use config::{PeerConnection, ResponseBody, ServerState};
pub(crate) use dispatch::{reply_error, response};
macro_rules! or_reply {
    ($expr:expr) => {
        match $expr {
            Ok(value) => value,
            Err(error) => return crate::server::reply_error(error),
        }
    };
}
pub(super) use or_reply;
#[cfg_attr(not(test), allow(unused_imports))]
pub(crate) use listener::start_replication_server;
pub use listener::{
    PreboundListener, ServerHandle, start_controller_tls, start_multiplex, start_multiplex_tls,
};
pub use rbac::AuthMode;
pub use registry::{
    CustomRouteFuture, CustomRouteHandler, ExtensionContext, ExtensionRbacPolicy, ExtensionRoute, Gate,
    MAX_EXTENSION_PATH_LEN, MultiplexRouter, RpcServiceExtension,
};
pub use services::{
    CatalogServices, ControlPlaneServices, DataPlaneServices, MultiplexServices,
    MultiplexServicesBuilder, ReplicationPlaneServices,
};

crate::cfg_items! {
    feature = "block" => {
        mod block;
        pub use config::BlockAdminPeer;
        pub use listener::{start_block, start_block_tls};
        pub use services::BlockServices;
    }
    feature = "files" => {
        mod files;
        pub use services::{FilesAdmissionHook, FilesDatasetResolver, FilesServices};
    }
    feature = "object" => {
        mod objects;
        pub use listener::{start_objects, start_objects_tls};
        pub use services::{ObjectScopeResolver, ObjectServices};
    }
    feature = "table" => {
        mod table;
        pub use rbac::authorize_platform_table_peer;
        pub use table::{TableServices, TableSplitPort};
    }
}

/// Read at most one valid ASCII header value, rejecting duplicates and non-ASCII bytes.
pub(crate) fn single_header<'a>(
    headers: &'a hyper::HeaderMap,
    name: &str,
    dup_msg: &'static str,
    invalid_msg: &'static str,
) -> model::Result<Option<&'a str>> {
    let mut vals = headers.get_all(name).iter();
    let Some(first) = vals.next() else {
        return Ok(None);
    };
    if vals.next().is_some() {
        return Err(model::Error::InvalidArgument(dup_msg.into()));
    }
    first
        .to_str()
        .map(Some)
        .map_err(|_| model::Error::InvalidArgument(invalid_msg.into()))
}

/// Extract and validate optional mTLS-propagated verified caller principal (`x-gamja-principal`).
#[cfg(feature = "object")]
pub(crate) fn extract_caller_principal(
    headers: &hyper::HeaderMap,
) -> model::Result<Option<String>> {
    let Some(raw) = single_header(
        headers,
        contracts::headers::PRINCIPAL,
        "duplicate x-gamja-principal header",
        "invalid x-gamja-principal header",
    )?
    else {
        return Ok(None);
    };
    contracts::shield::validate_caller_principal(raw)?;
    Ok(Some(raw.to_owned()))
}
