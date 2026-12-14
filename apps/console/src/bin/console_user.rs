#![forbid(unsafe_code)]
use gamja_console::{ConsoleUserNode as Node, launch};

const BINARY: &str = env!("CARGO_BIN_NAME");
const USAGE: &str = "Usage:
  gamja-console-user serve [config.toml]
  gamja-console-user check-config [config.toml]
  gamja-console-user probe <http://127.0.0.1:9090/readyz|livez>

Stateless Gamja User Portal: storage/files/registry browsers, resumable uploads,\nuser tables/volumes/webhooks, and session IAM/STS endpoints (:8080 HTTP + :9090 probes/metrics).
Connects to gamja-controller (:7443) or directly to gamja-agent (:7000).";

fn main() -> std::process::ExitCode {
    launch(BINARY, USAGE, Node::start, Node::shutdown, |node| {
        (node.http_addr(), node.metrics_addr())
    })
}
