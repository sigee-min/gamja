//! Optional immutable byte ownership alongside generic Write streaming.
pub use bytes::Bytes;
use model::{ObjectInfo, PreparedReceipt, Result};
use std::any::Any;

/// Sink-issued single-use credit. Producers may only return it or drop it.
pub type FrameCredit = Box<dyn Any + Send>;
/// Credit-bounded receiver for immutable [`Bytes`] frames emitted by streaming reads.
///
/// Producers must call [`FrameSink::reserve_credit`] before reading or decoding each chunk
/// so queued and in-flight buffers share one explicit memory bound; failing to push
/// returns or drops the single-use [`FrameCredit`] without leaking capacity.
pub trait FrameSink {
    fn frame_bytes(&self) -> usize;
    /// Acquire before reading/decoding a new chunk; queued/in-flight frames share this bound.
    fn reserve_credit(&mut self) -> Result<FrameCredit>;
    fn push(&mut self, credit: FrameCredit, bytes: Bytes) -> Result<()>;
    /// Bounded fallback for reference/file implementations; HTTP sinks account/recycle payloads.
    fn push_copy(&mut self, credit: FrameCredit, bytes: &[u8]) -> Result<()> {
        self.push(credit, Bytes::copy_from_slice(bytes))
    }
    /// Fill one leased frame directly. None declines before consuming any input.
    /// Failed fills return their credit without publishing the frame.
    fn try_fill_frame(
        &mut self,
        _length: usize,
        _fill: &mut dyn FnMut(&mut [u8]) -> Result<()>,
    ) -> Option<Result<()>> {
        None
    }
}
pub struct CopyWriter<'a>(pub &'a mut dyn FrameSink);
impl std::io::Write for CopyWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        let frame = self.0.frame_bytes();
        if frame == 0 {
            return Err(std::io::Error::other("zero frame capacity"));
        }
        let chunk = &bytes[..bytes.len().min(frame)];
        let credit = self.0.reserve_credit().map_err(std::io::Error::other)?;
        self.0
            .push_copy(credit, chunk)
            .map_err(std::io::Error::other)?;
        Ok(chunk.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
/// Object-level zero-copy frame reader streaming verified byte ranges into a [`FrameSink`].
///
/// Enforces identical chunk, integrity, and length invariants to `get_range`; once any
/// frame has been emitted to the sink, errors must propagate directly without silent
/// fallback or retry.
pub trait VerifiedFrameSource: Send + Sync {
    /// Verify the same chunk/object/length/terminal invariants as get_range. Errors never
    /// authorize fallback or a second read after any output. Bytes owners retain their leases.
    fn get_range_frames(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        sink: &mut dyn FrameSink,
    ) -> Result<()>;
}
/// Blob-level zero-copy frame reader streaming verified [`PreparedReceipt`] byte ranges
/// into a [`FrameSink`] with checked range bounds and end-to-end integrity verification.
pub trait VerifiedBlobSource: Send + Sync {
    fn read_range_frames(
        &self,
        receipt: &PreparedReceipt,
        offset: u64,
        length: u64,
        sink: &mut dyn FrameSink,
    ) -> Result<()>;
}

