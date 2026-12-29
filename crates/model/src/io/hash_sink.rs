#![forbid(unsafe_code)]
//! Streaming [`std::io::Write`] adapter computing a BLAKE3 digest.

use crate::ChunkId;
use std::io::{self, Write};

/// Streaming [`Write`] sink that feeds written bytes directly into a [`blake3::Hasher`]
/// without retaining payload bytes in memory.
#[derive(Default)]
pub struct Blake3Sink {
    hasher: blake3::Hasher,
}

impl Blake3Sink {
    /// Create a new empty [`Blake3Sink`].
    pub fn new() -> Self {
        Self::default()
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
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
