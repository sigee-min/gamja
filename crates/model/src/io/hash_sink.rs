#![forbid(unsafe_code)]
//! Streaming [`std::io::Write`] adapter computing a BLAKE3 digest and exact byte count.

use crate::ChunkId;
use std::io::{self, Write};

/// Streaming [`Write`] sink that feeds written bytes directly into a [`blake3::Hasher`]
/// without retaining payload bytes in memory.
#[derive(Default)]
pub struct Blake3Sink {
    hasher: blake3::Hasher,
    written: u64,
}

impl Blake3Sink {
    /// Create a new empty [`Blake3Sink`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Return the total number of bytes hashed so far.
    pub const fn bytes_written(&self) -> u64 {
        self.written
    }

    /// Finalize the stream and return the 32-byte BLAKE3 digest as a [`ChunkId`].
    pub fn finalize(&self) -> ChunkId {
        ChunkId(*self.hasher.finalize().as_bytes())
    }

    /// Finalize the stream and return the raw 32-byte BLAKE3 digest.
    pub fn finalize_bytes(&self) -> [u8; 32] {
        *self.hasher.finalize().as_bytes()
    }
}

impl Write for Blake3Sink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.hasher.update(buf);
        self.written = self.written.saturating_add(buf.len() as u64);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

