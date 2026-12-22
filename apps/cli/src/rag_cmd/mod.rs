//! Storage-Native Auto-RAG CLI subcommands: `gamja rag ...`.

mod exec;
mod parse;

use crate::{output::OutputFormat, remote::ConnectionFlags};
use model::Result;
use std::ffi::OsString;

/// Parse and execute `gamja rag ...` subcommands.
pub fn run(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    if let Some((fmt, cmd)) = parse::parse_args(args, format)? {
        exec::execute(conn, fmt, cmd)?;
    }
    Ok(())
}
