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

#[cfg(test)]
mod tests {
    use super::{Bytes, CopyWriter, FrameCredit, FrameSink};
    use model::{Error, Result};
    use std::{
        io::Write,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
    };

    struct Lease(Arc<AtomicUsize>);
    impl Drop for Lease {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }

    struct MockSink {
        frame_bytes: usize,
        published: Vec<Bytes>,
        fail_reserve_on: Option<usize>,
        fail_push_on: Option<usize>,
        reserve_calls: usize,
        push_calls: usize,
        active_credits: Arc<AtomicUsize>,
    }

    impl MockSink {
        fn new(frame_bytes: usize) -> Self {
            Self {
                frame_bytes,
                published: Vec::new(),
                fail_reserve_on: None,
                fail_push_on: None,
                reserve_calls: 0,
                push_calls: 0,
                active_credits: Arc::new(AtomicUsize::new(0)),
            }
        }
    }

    impl FrameSink for MockSink {
        fn frame_bytes(&self) -> usize {
            self.frame_bytes
        }

        fn reserve_credit(&mut self) -> Result<FrameCredit> {
            self.reserve_calls += 1;
            if self.fail_reserve_on == Some(self.reserve_calls) {
                return Err(Error::ResourceExhausted("simulated reserve failure".into()));
            }
            self.active_credits.fetch_add(1, Ordering::SeqCst);
            Ok(Box::new(Lease(self.active_credits.clone())))
        }

        fn push(&mut self, credit: FrameCredit, bytes: Bytes) -> Result<()> {
            drop(credit);
            self.push_calls += 1;
            if self.fail_push_on == Some(self.push_calls) {
                return Err(Error::Io(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "simulated push failure",
                )));
            }
            self.published.push(bytes);
            Ok(())
        }
    }

    #[test]
    fn copy_writer_reports_partial_progress_before_second_chunk_push_failure() {
        let mut sink = MockSink::new(4);
        sink.fail_push_on = Some(2);

        let written = CopyWriter(&mut sink).write(b"abcdefgh").unwrap();
        assert_eq!(written, 4);
        assert_eq!(sink.published, vec![Bytes::from_static(b"abcd")]);
        assert_eq!(sink.push_calls, 1);
        assert_eq!(sink.active_credits.load(Ordering::SeqCst), 0);

        let err = CopyWriter(&mut sink).write(b"efgh").unwrap_err();
        assert!(err.to_string().contains("simulated push failure"));
        assert_eq!(sink.published, vec![Bytes::from_static(b"abcd")]);
        assert_eq!(sink.push_calls, 2);
        assert_eq!(sink.active_credits.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn copy_writer_reports_partial_progress_before_second_chunk_reserve_failure() {
        let mut sink = MockSink::new(4);
        sink.fail_reserve_on = Some(2);

        let written = CopyWriter(&mut sink).write(b"abcdefgh").unwrap();
        assert_eq!(written, 4);
        assert_eq!(sink.published, vec![Bytes::from_static(b"abcd")]);
        assert_eq!(sink.reserve_calls, 1);
        assert_eq!(sink.active_credits.load(Ordering::SeqCst), 0);

        let err = CopyWriter(&mut sink).write(b"efgh").unwrap_err();
        assert!(err.to_string().contains("simulated reserve failure"));
        assert_eq!(sink.published, vec![Bytes::from_static(b"abcd")]);
        assert_eq!(sink.reserve_calls, 2);
        assert_eq!(sink.active_credits.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn copy_writer_returns_err_when_first_chunk_fails_with_zero_published_bytes() {
        let mut push_fail = MockSink::new(4);
        push_fail.fail_push_on = Some(1);
        assert!(CopyWriter(&mut push_fail).write(b"abcdefgh").is_err());
        assert!(push_fail.published.is_empty());
        assert_eq!(push_fail.active_credits.load(Ordering::SeqCst), 0);

        let mut reserve_fail = MockSink::new(4);
        reserve_fail.fail_reserve_on = Some(1);
        assert!(CopyWriter(&mut reserve_fail).write(b"abcdefgh").is_err());
        assert!(reserve_fail.published.is_empty());
        assert_eq!(reserve_fail.active_credits.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn copy_writer_write_all_streams_chunks_and_preserves_empty_and_zero_capacity() {
        let mut sink = MockSink::new(4);
        assert_eq!(CopyWriter(&mut sink).write(b"").unwrap(), 0);
        assert_eq!(sink.reserve_calls, 0);
        assert_eq!(sink.push_calls, 0);

        CopyWriter(&mut sink).write_all(b"abcdefghij").unwrap();
        assert_eq!(
            sink.published,
            vec![
                Bytes::from_static(b"abcd"),
                Bytes::from_static(b"efgh"),
                Bytes::from_static(b"ij"),
            ]
        );
        assert_eq!(sink.active_credits.load(Ordering::SeqCst), 0);

        let mut zero = MockSink::new(0);
        assert_eq!(CopyWriter(&mut zero).write(b"").unwrap(), 0);
        assert!(CopyWriter(&mut zero).write(b"a").is_err());
        assert_eq!(zero.reserve_calls, 0);
        assert_eq!(zero.push_calls, 0);
    }
}
