use crate::pool::Pool;
use bytes::Bytes;
use std::{
    io::{self, Write},
    sync::Arc,
};

pub struct Writer {
    sender: tokio::sync::mpsc::Sender<io::Result<Bytes>>,
    pool: Arc<Pool>,
    remaining: u64,
}
impl Writer {
    pub(crate) fn new(
        sender: tokio::sync::mpsc::Sender<io::Result<Bytes>>,
        pool: Arc<Pool>,
        remaining: u64,
    ) -> Self {
        Self {
            sender,
            pool,
            remaining,
        }
    }
    /// Completes the stream, forwarding storage errors and incomplete lengths.
    pub fn finish(self, result: io::Result<()>) {
        let result = result.and_then(|()| {
            if self.remaining == 0 {
                Ok(())
            } else {
                Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "stream producer truncated content",
                ))
            }
        });
        if let Err(error) = result {
            let _ = self.sender.blocking_send(Err(error));
        }
    }
}
impl Write for Writer {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        if input.is_empty() {
            return Ok(0);
        }
        if input.len() as u64 > self.remaining {
            return Err(io::Error::other(
                "stream producer exceeded expected content length",
            ));
        }
        let chunk = &input[..input.len().min(self.pool.size())];
        let bytes = self.pool.acquire()?.copy(chunk).map_err(io::Error::other)?;
        self.sender.blocking_send(Ok(bytes)).map_err(|_| {
            io::Error::new(io::ErrorKind::BrokenPipe, "stream consumer disconnected")
        })?;
        self.remaining -= chunk.len() as u64;
        Ok(chunk.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

