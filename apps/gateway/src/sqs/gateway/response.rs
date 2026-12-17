//! Wire response encoding and ReceiveMessage buffer accounting.

use crate::sqs::{
    error::SqsWireFormat, wire_json::encode_json_response, wire_xml::encode_xml_response,
};
use bytes::Bytes;
use contracts::sqs::{
    SqsError, SqsResult, SqsRpcResponse, estimate_receive_response_decoded_bytes,
};
use gateway_kit::http::{BodyBudgetGuard, BodyByteBudget};
use std::io::{self, Write};

pub(super) fn response_budget_exhausted() -> SqsError {
    SqsError::over_limit("Gateway in-flight ReceiveMessage response memory budget exhausted")
}

pub(super) fn encode_response(
    response: SqsRpcResponse,
    fmt: SqsWireFormat,
    op: &str,
    req_id: &str,
    budget: &BodyByteBudget,
    lease: Option<BodyBudgetGuard>,
) -> SqsResult<Bytes> {
    let Some(mut lease) = lease else {
        let mut bytes = Vec::new();
        write_response(&mut bytes, &response, fmt, op, req_id).map_err(encoding_error)?;
        return Ok(Bytes::from(bytes));
    };
    // Declare the payload after its lease so errors also drop the payload first.
    let payload = response;

    // Count with the same encoder so XML entities, JSON escapes and base64 are all charged.
    // The upfront lease already reserves decoded + encoded worst-case bytes so real RPC replies
    // never compete with `budget.available()` after `receive_count` has been committed.
    let payload_bytes = estimated_decoded_response_bytes(&payload);
    let reserved_output_headroom = lease.reserved().saturating_sub(payload_bytes);
    let mut size = ResponseSize {
        len: 0,
        limit: reserved_output_headroom.saturating_add(budget.available()),
    };
    write_response(&mut size, &payload, fmt, op, req_id).map_err(encoding_error)?;
    let extra_for_len = size.len.saturating_sub(reserved_output_headroom);
    if extra_for_len > 0 && !lease.try_grow(extra_for_len) {
        return Err(response_budget_exhausted());
    }
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(size.len)
        .map_err(|_| response_budget_exhausted())?;
    let extra_for_cap = bytes.capacity().saturating_sub(reserved_output_headroom);
    if extra_for_cap > extra_for_len && !lease.try_grow(extra_for_cap - extra_for_len) {
        return Err(response_budget_exhausted());
    }
    write_response(&mut ReservedOutput(&mut bytes), &payload, fmt, op, req_id)
        .map_err(encoding_error)?;
    debug_assert_eq!(bytes.len(), size.len);

    drop(payload);
    lease.shrink_to(bytes.capacity());
    // Hyper can keep the bytes after the handler and Full body have been dropped.
    Ok(Bytes::from_owner(LeasedResponse {
        bytes,
        _lease: lease,
    }))
}

fn estimated_decoded_response_bytes(response: &SqsRpcResponse) -> usize {
    match response {
        SqsRpcResponse::ReceiveMessage(resp) => estimate_receive_response_decoded_bytes(resp),
        _ => 0,
    }
}

fn write_response(
    out: &mut impl Write,
    response: &SqsRpcResponse,
    fmt: SqsWireFormat,
    op: &str,
    req_id: &str,
) -> io::Result<()> {
    match fmt {
        SqsWireFormat::Json10 => encode_json_response(out, response),
        SqsWireFormat::QueryXml => encode_xml_response(out, op, response, req_id),
    }
}

fn encoding_error(error: io::Error) -> SqsError {
    if error.kind() == io::ErrorKind::FileTooLarge {
        response_budget_exhausted()
    } else {
        SqsError::internal("Could not encode SQS response")
    }
}

struct LeasedResponse {
    bytes: Vec<u8>,
    _lease: BodyBudgetGuard,
}

impl AsRef<[u8]> for LeasedResponse {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

struct ResponseSize {
    len: usize,
    limit: usize,
}

impl Write for ResponseSize {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.len = self
            .len
            .checked_add(data.len())
            .filter(|&len| len <= self.limit)
            .ok_or(io::ErrorKind::FileTooLarge)?;
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct ReservedOutput<'a>(&'a mut Vec<u8>);

impl Write for ReservedOutput<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.len() > self.0.capacity() - self.0.len() {
            return Err(io::ErrorKind::WriteZero.into());
        }
        self.0.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
