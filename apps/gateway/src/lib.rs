#![forbid(unsafe_code)]
//! Unified stateless protocol gateway application (`gamja-gateway`).
//!
//! Composes `gateway-kit` with the compiled protocol role(s) (`s3`, `sqs`, `function`, `rdb`,
//! `kvstore`, `table`, `nfs`, `registry`, `webdav`). Production container images compile with
//! `--no-default-features --features <role>` so each deployment links only its own protocol
//! crate and rejects any other role at startup.

#[cfg(any(
    feature = "function",
    feature = "kvstore",
    feature = "rdb",
    feature = "registry",
    feature = "s3",
    feature = "sqs",
    feature = "table",
    feature = "webdav"
))]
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
#[cfg(any(
    feature = "function",
    feature = "kvstore",
    feature = "rdb",
    feature = "registry",
    feature = "s3",
    feature = "sqs",
    feature = "table",
    feature = "webdav"
))]
pub(crate) use impl_async_gateway;

/// Run two gateway listeners under one shared shutdown signal: when `stopping` fires or either
/// listener exits early, signal the sibling and run `on_drain` concurrently while waiting for the
/// remaining listener(s) to finish, returning an error on unexpected exit.
#[cfg(any(feature = "rdb", feature = "kvstore"))]
pub(crate) async fn serve_paired_listeners<A, B, D>(
    mut stopping: tokio::sync::watch::Receiver<bool>,
    unexpected_msg: &'static str,
    on_drain: impl FnOnce() -> D,
    make_a: impl FnOnce(tokio::sync::watch::Receiver<bool>) -> A,
    make_b: impl FnOnce(tokio::sync::watch::Receiver<bool>) -> B,
) -> model::Result<()>
where
    A: std::future::Future<Output = model::Result<()>>,
    B: std::future::Future<Output = model::Result<()>>,
    D: std::future::Future<Output = ()>,
{
    let (pair_stop, pair_rx) = tokio::sync::watch::channel(*stopping.borrow());
    let fut_a = make_a(pair_rx.clone());
    let fut_b = make_b(pair_rx);
    tokio::pin!(fut_a, fut_b);

    enum First {
        A(model::Result<()>),
        B(model::Result<()>),
        Stop,
    }

    let first = tokio::select! {
        res = &mut fut_a => First::A(res),
        res = &mut fut_b => First::B(res),
        _ = stopping.wait_for(|&stopped| stopped) => First::Stop,
    };
    let unexpected = !*stopping.borrow();
    pair_stop.send_replace(true);
    let drain_fut = on_drain();
    let combined = match first {
        First::Stop => {
            let (a, b, ()) = tokio::join!(fut_a, fut_b, drain_fut);
            a.and(b)
        }
        First::A(res_a) => {
            let (b, ()) = tokio::join!(fut_b, drain_fut);
            res_a.and(b)
        }
        First::B(res_b) => {
            let (a, ()) = tokio::join!(fut_a, drain_fut);
            res_b.and(a)
        }
    };
    combined?;
    if unexpected {
        return Err(model::Error::backend_message(unexpected_msg));
    }
    Ok(())
}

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
