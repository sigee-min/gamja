//! Sorted and extent-coalesced batch physical reads for `SnapshotReader`.

use super::*;

/// Conservative per-allocation heap metadata overhead for batch workspace vectors
/// and per-span aligned payload buffers.
const BATCH_HEAP_ALLOC_OVERHEAD: usize = 32;

/// Fixed per-flush workspace overhead covering up to four batch vectors
/// (`validated`, `spans`, `ops`, backend submit entries) plus one page of slack.
const BATCH_FIXED_WORKSPACE_BYTES: usize = PAGE_BYTES + 4 * BATCH_HEAP_ALLOC_OVERHEAD;

pub(crate) const BATCH_VALIDATED_REQ_BYTES: usize = std::mem::size_of::<ValidatedReq>();

/// Per-span simultaneously live workspace overhead during [`read_batch`]:
/// `CoalescedSpan`, `DirectOp`, backend per-span submit entry, and aligned buffer alloc metadata.
const BATCH_SPAN_WORKSPACE_BYTES: usize = std::mem::size_of::<CoalescedSpan>()
    + std::mem::size_of::<DirectOp<'_>>()
    + direct_io::BATCH_SUBMIT_ENTRY_BYTES
    + BATCH_HEAP_ALLOC_OVERHEAD;

/// Conservative upper bound on all simultaneously live heap allocations inside
/// [`read_batch`] for a flushed chunk with `non_empty_requests` non-empty entries
/// and `aligned_payload_bytes` total aligned payload bytes.
pub(crate) fn batch_workspace_bytes(
    non_empty_requests: usize,
    aligned_payload_bytes: usize,
) -> Option<usize> {
    let validated_bytes = non_empty_requests.checked_mul(BATCH_VALIDATED_REQ_BYTES)?;
    let max_live_spans = non_empty_requests.min(direct_io::MAX_BATCH_OPS);
    let span_workspace_bytes = max_live_spans.checked_mul(BATCH_SPAN_WORKSPACE_BYTES)?;
    aligned_payload_bytes
        .checked_add(validated_bytes)?
        .checked_add(span_workspace_bytes)?
        .checked_add(BATCH_FIXED_WORKSPACE_BYTES)
}

#[cfg(test)]
thread_local! {
    static BATCH_OBSERVED_FLUSHES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static BATCH_OBSERVED_MAX_REQUESTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn reset_batch_read_stats() {
    BATCH_OBSERVED_FLUSHES.with(|c| c.set(0));
    BATCH_OBSERVED_MAX_REQUESTS.with(|c| c.set(0));
}

#[cfg(test)]
pub(crate) fn batch_read_stats() -> (usize, usize) {
    (
        BATCH_OBSERVED_FLUSHES.with(std::cell::Cell::get),
        BATCH_OBSERVED_MAX_REQUESTS.with(std::cell::Cell::get),
    )
}

struct ValidatedReq {
    orig_idx: usize,
    device_idx: usize,
    page_offset: u64,
    in_page_offset: usize,
    aligned_end: u64,
    out_len: usize,
    max_transfer: usize,
}

struct CoalescedSpan {
    device_idx: usize,
    start: u64,
    end: u64,
    buf: AlignedBuf,
    members_range: std::ops::Range<usize>,
}

pub(super) fn read_batch(
    reader: &SnapshotReader,
    requests: &mut [(Address, &mut [u8])],
) -> Result<()> {
    if requests.is_empty() {
        return Ok(());
    }
    #[cfg(test)]
    {
        BATCH_OBSERVED_FLUSHES.with(|c| c.set(c.get().saturating_add(1)));
        BATCH_OBSERVED_MAX_REQUESTS.with(|c| c.set(c.get().max(requests.len())));
    }
    let non_empty_count = requests
        .iter()
        .filter(|(_, output)| !output.is_empty())
        .count();
    let mut validated = Vec::with_capacity(non_empty_count.min(direct_io::MAX_BATCH_OPS * 4));
    for (orig_idx, (address, output)) in requests.iter_mut().enumerate() {
        if crate::journal::is_segment_address(*address) {
            return Err(Error::InvalidArgument(
                "journal segment address is not valid for physical device batch read".into(),
            ));
        }
        let (device_idx, device) = reader
            .inner
            .devices
            .iter()
            .enumerate()
            .find(|(_, d)| d.header.id == address.device)
            .ok_or_else(|| {
                Error::Corruption("snapshot address references missing device".into())
            })?;
        let access = Access::snapshot(device, reader.inner.root.generation);
        validate_range(&access, *address, output.len())?;
        check_header(&access, *address)?;
        if output.is_empty() {
            continue;
        }
        let phys = format::physical(*address)?;
        let page_offset = phys & !(PAGE_BYTES as u64 - 1);
        let in_page_offset = (phys - page_offset) as usize;
        let aligned_len = in_page_offset
            .checked_add(output.len())
            .and_then(|n| n.checked_next_multiple_of(PAGE_BYTES))
            .ok_or(Error::InvalidArgument(
                "batched read alignment overflow".into(),
            ))?;
        let max_file_transfer = (device.file.max_transfer() / PAGE_BYTES).max(1) * PAGE_BYTES;
        if aligned_len > max_file_transfer {
            io::read(access.file, phys, output)?;
            continue;
        }
        validated.push(ValidatedReq {
            orig_idx,
            device_idx,
            page_offset,
            in_page_offset,
            aligned_end: page_offset + aligned_len as u64,
            out_len: output.len(),
            max_transfer: max_file_transfer,
        });
    }

    if validated.is_empty() {
        return Ok(());
    }

    validated.sort_unstable_by_key(|r| (r.device_idx, r.page_offset, r.aligned_end));

    let mut spans = Vec::with_capacity(validated.len().min(direct_io::MAX_BATCH_OPS));
    let mut pos = 0usize;
    while pos < validated.len() {
        let first = &validated[pos];
        let span_start = first.page_offset;
        let mut span_end = first.aligned_end;
        let mut end_idx = pos + 1;
        while end_idx < validated.len() {
            let next = &validated[end_idx];
            if next.device_idx != first.device_idx || next.page_offset > span_end {
                break;
            }
            let cand_end = span_end.max(next.aligned_end);
            if cand_end - span_start > first.max_transfer as u64 {
                break;
            }
            span_end = cand_end;
            end_idx += 1;
        }
        let span_len = (span_end - span_start) as usize;
        let buf = AlignedBuf::new_zeroed(span_len, None)?;
        spans.push(CoalescedSpan {
            device_idx: first.device_idx,
            start: span_start,
            end: span_end,
            buf,
            members_range: pos..end_idx,
        });
        pos = end_idx;

        if spans.len() == direct_io::MAX_BATCH_OPS || pos == validated.len() {
            submit_spans(reader, &validated, &mut spans, requests)?;
        }
    }
    Ok(())
}

fn submit_spans(
    reader: &SnapshotReader,
    validated: &[ValidatedReq],
    spans: &mut Vec<CoalescedSpan>,
    requests: &mut [(Address, &mut [u8])],
) -> Result<()> {
    let results = {
        let mut ops = Vec::with_capacity(spans.len());
        for span in spans.iter_mut() {
            ops.push(DirectOp::Read {
                file: &reader.inner.devices[span.device_idx].file,
                offset: span.start,
                buf: span.buf.as_mut_slice(),
                link: false,
            });
        }
        direct_io::submit_batch(&mut ops)?
    };
    for (idx, span) in spans.drain(..).enumerate() {
        let span_len = (span.end - span.start) as usize;
        results.check_exact(idx, span_len)?;
        for member in &validated[span.members_range] {
            let rel = (member.page_offset - span.start) as usize + member.in_page_offset;
            requests[member.orig_idx]
                .1
                .copy_from_slice(&span.buf[rel..rel + member.out_len]);
        }
    }
    Ok(())
}
