#![forbid(unsafe_code)]
//! Unified stateless protocol gateway application (`gamja-gateway`).
//!
//! Composes `gateway-kit` with the compiled protocol role(s) (`s3`, `sqs`, `function`, `rdb`,
//! `kvstore`, `table`, `nfs`, `registry`, `webdav`). Production container images compile with
//! `--no-default-features --features <role>` so each deployment links only its own protocol
//! crate and rejects any other role at startup.

#[allow(unused_macros)]
macro_rules! impl_async_gateway {
    ($node:ty, $config:ty, $service:literal, $label:literal, $addr:ident, |$cfg:ident| $runtime:expr $(, |$this:ident| $exit:expr)? $(,)?) => {
        impl gateway_kit::AsyncGateway for $node {
            type Config = $config;
            const SERVICE_NAME: &'static str = $service;
            const ENDPOINT_LABEL: &'static str = $label;

            fn runtime($cfg: &$config) -> gateway_kit::GatewayRuntime {
                $runtime
            }

            fn start(
                config: $config,
            ) -> impl std::future::Future<Output = model::Result<Self>> + Send {
                Self::start(config)
            }

            fn endpoint_addr(&self) -> std::net::SocketAddr {
                self.$addr()
            }

            fn metrics_addr(&self) -> Option<std::net::SocketAddr> {
                self.metrics_addr()
            }

            $(
                fn exit_future(
                    &mut self,
                ) -> std::pin::Pin<Box<dyn std::future::Future<Output = model::Result<()>> + Send>> {
                    let $this = self;
                    $exit
                }
            )?

            fn shutdown(self) -> impl std::future::Future<Output = model::Result<()>> + Send {
                self.shutdown()
            }
        }
    };
}
#[allow(unused_imports)]
pub(crate) use impl_async_gateway;

#[cfg(feature = "function")]
pub mod function;
#[cfg(feature = "kvstore")]
pub mod kvstore;
#[cfg(feature = "nfs")]
pub mod nfs;
pub mod protocol;
#[cfg(feature = "rdb")]
pub mod rdb;
#[cfg(feature = "registry")]
pub mod registry;
#[cfg(feature = "s3")]
pub mod s3;
#[cfg(feature = "sqs")]
pub mod sqs;
#[cfg(feature = "table")]
pub mod table;
#[cfg(feature = "webdav")]
pub mod webdav;

pub use protocol::{GATEWAY_ROLE_ENV, Protocol, resolve_role_and_args, run, run_with_env};
