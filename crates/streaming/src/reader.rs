use crate::pool::Pool;
use bytes::Bytes;
use std::{
    io::{self, Read},
    sync::{Arc, Weak},
    task::{Context, Poll, ready},
};

pub struct Receiver {
    receiver: tokio::sync::mpsc::Receiver<io::Result<Bytes>>,
    // Cancellation needs access only while a producer or a frame still owns the pool.
    pool: Weak<Pool>,
    remaining: u64,
    terminal: bool,
}
impl Receiver {
    pub(crate) fn new(
        receiver: tokio::sync::mpsc::Receiver<io::Result<Bytes>>,
        pool: Arc<Pool>,
        remaining: u64,
    ) -> Self {
        Self {
            receiver,
            pool: Arc::downgrade(&pool),
            remaining,
            terminal: false,
        }
    }
    fn received(&mut self, item: Option<io::Result<Bytes>>) -> Option<io::Result<Bytes>> {
        match item {
            Some(Ok(bytes)) if bytes.len() as u64 <= self.remaining => {
                self.remaining -= bytes.len() as u64;
                Some(Ok(bytes))
            }
            Some(Ok(_)) => {
                self.close();
                Some(Err(io::Error::other(
                    "stream producer exceeded expected content length",
                )))
            }
            Some(Err(error)) => {
                self.close();
                Some(Err(error))
            }
            None => {
                self.close();
                if self.remaining == 0 {
                    None
                } else {
                    Some(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "stream producer truncated content",
                    )))
                }
            }
        }
    }
    pub async fn recv(&mut self) -> Option<io::Result<Bytes>> {
        std::future::poll_fn(|cx| self.poll_recv(cx)).await
    }
    pub fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<Option<io::Result<Bytes>>> {
        if self.terminal {
            return Poll::Ready(None);
        }
        let item = ready!(self.receiver.poll_recv(cx));
        Poll::Ready(self.received(item))
    }
    pub fn blocking_recv(&mut self) -> Option<io::Result<Bytes>> {
        if self.terminal {
            return None;
        }
        let item = self.receiver.blocking_recv();
        self.received(item)
    }
    pub fn into_reader(self) -> Reader {
        Reader {
            receiver: self,
            current: Bytes::new(),
        }
    }
    fn close(&mut self) {
        self.terminal = true;
        if let Some(pool) = self.pool.upgrade() {
            pool.close();
        }
        self.receiver.close();
    }
}
impl Drop for Receiver {
    fn drop(&mut self) {
        self.close();
    }
}
pub struct Reader {
    receiver: Receiver,
    current: Bytes,
}
impl Read for Reader {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        while self.current.is_empty() {
            // Drop the exhausted owner before waiting: count=1 must also progress.
            self.current = Bytes::new();
            match self.receiver.blocking_recv() {
                Some(bytes) => self.current = bytes?,
                None => return Ok(0),
            }
        }
        let count = output.len().min(self.current.len());
        output[..count].copy_from_slice(&self.current[..count]);
        let _ = self.current.split_to(count);
        Ok(count)
    }
}
