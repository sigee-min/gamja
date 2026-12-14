use super::{AttributeValue, Error, Result, decode_attribute_input};
use bytes::Bytes;

/// Decode a frame split across ordered extents without joining it into a second buffer.
pub fn decode_attribute_chunks_with_limit(
    chunks: &[Bytes],
    max_bytes: usize,
) -> Result<AttributeValue> {
    decode_attribute_input(FrameInput::from_chunks(chunks)?, max_bytes)
}

impl<'a> FrameInput<'a> {
    pub(super) fn from_chunks(chunks: &'a [Bytes]) -> Result<Self> {
        let remaining = chunks
            .iter()
            .try_fold(0usize, |n, chunk| n.checked_add(chunk.len()))
            .ok_or_else(|| Error::corruption("table wire frame size overflow"))?;
        Ok(Self {
            head: &[],
            chunks,
            remaining,
        })
    }
}

pub(super) struct FrameInput<'a> {
    head: &'a [u8],
    chunks: &'a [Bytes],
    remaining: usize,
}

impl<'a> From<&'a [u8]> for FrameInput<'a> {
    fn from(head: &'a [u8]) -> Self {
        Self {
            head,
            chunks: &[],
            remaining: head.len(),
        }
    }
}

impl FrameInput<'_> {
    pub(super) fn len(&self) -> usize {
        self.remaining
    }

    pub(super) fn read_into(&mut self, mut out: &mut [u8]) -> Result<()> {
        while !out.is_empty() {
            if self.head.is_empty() {
                let (chunk, tail) = self
                    .chunks
                    .split_first()
                    .ok_or_else(|| Error::corruption("truncated table wire frame"))?;
                self.head = chunk;
                self.chunks = tail;
                continue;
            }
            let n = self.head.len().min(out.len());
            out[..n].copy_from_slice(&self.head[..n]);
            self.head = &self.head[n..];
            self.remaining -= n;
            out = &mut out[n..];
        }
        Ok(())
    }

    pub(super) fn read_vec(&mut self, len: usize) -> Result<Vec<u8>> {
        if let Some((head, rest)) = self.head.split_at_checked(len) {
            self.head = rest;
            self.remaining -= len;
            return Ok(head.to_vec());
        }
        let mut out = vec![0; len];
        self.read_into(&mut out)?;
        Ok(out)
    }
}
