#![forbid(unsafe_code)]
use std::process::ExitCode;

fn main() -> ExitCode {
    if std::env::args().nth(1).as_deref() == Some("_sandbox-worker") {
        #[cfg(feature = "function")]
        {
            return function::runtime::run_sandbox_worker_stdio();
        }
        #[cfg(not(feature = "function"))]
        {
            model::log::error(
                "gamja-gateway",
                "_sandbox-worker is only supported in function gateway builds",
                &[],
            );
            return ExitCode::FAILURE;
        }
    }
    gateway_kit::run_daemon("gamja-gateway", gamja_gateway::run)
}
