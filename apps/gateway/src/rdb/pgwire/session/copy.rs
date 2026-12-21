//! PostgreSQL v3 COPY message classification, payload bounds, and response framing.

use super::super::codec::{BackendBuf, FrontendMessage};
use contracts::rdb::{RdbCommandTag, RdbCopyOutResp, RdbError, RdbResult};

const MAX_COPY_IN_BYTES: usize = 20 * 1024 * 1024;

pub(super) enum CopyInStep {
    Continue,
    Done,
    Terminate,
}

pub(super) fn push_copy_in(payload: &mut Vec<u8>, msg: FrontendMessage) -> RdbResult<CopyInStep> {
    match msg {
        FrontendMessage::CopyData(chunk) => {
            if payload.len().saturating_add(chunk.len()) > MAX_COPY_IN_BYTES {
                return Err(RdbError::invalid_text_rep("COPY IN payload exceeds 20 MiB"));
            }
            payload.extend_from_slice(&chunk);
            Ok(CopyInStep::Continue)
        }
        FrontendMessage::CopyDone => Ok(CopyInStep::Done),
        FrontendMessage::CopyFail(reason) => Err(RdbError::invalid_text_rep(format!(
            "COPY failed by client: {reason}"
        ))),
        // PostgreSQL COPY IN ignores Flush and Sync; abort on any other message.
        FrontendMessage::Flush | FrontendMessage::Sync => Ok(CopyInStep::Continue),
        FrontendMessage::Terminate => Ok(CopyInStep::Terminate),
        FrontendMessage::Password(_)
        | FrontendMessage::Query(_)
        | FrontendMessage::Parse { .. }
        | FrontendMessage::Bind { .. }
        | FrontendMessage::Describe { .. }
        | FrontendMessage::Execute { .. }
        | FrontendMessage::Close { .. } => Err(RdbError::syntax(
            "unexpected frontend message during COPY IN",
        )),
    }
}

pub(super) fn write_copy_out(out: &mut BackendBuf, resp: &RdbCopyOutResp) {
    out.copy_out_response(0);
    if !resp.payload.is_empty() {
        out.copy_data(&resp.payload);
    }
    out.copy_done();
    out.command_complete(&RdbCommandTag::Copy(resp.rows_exported).to_pg_tag());
}
