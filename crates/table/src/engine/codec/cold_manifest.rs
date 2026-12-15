//! One forward-only decoder for inline and slab-backed cold manifest frames.
//! Visitors must keep their results private until the trailer has been verified.

use crate::{
    engine::{hybrid::codec::ColdSparseManifest, vector_tiering::ColdVectorManifest},
    keys::ColdManifestKind,
};
use bytes::{Buf, Bytes};
use contracts::slab::{ExtentPtr, PTR_DELTA_BYTES, SlabPort};
use model::{
    Error, Result,
    binary::{BinaryReader, Endian},
};

pub(crate) struct ManifestReader<'a> {
    inline: &'a [u8],
    chunks: Box<dyn Iterator<Item = Result<Bytes>> + 'a>,
    chunk: Bytes,
    hash: blake3::Hasher,
}

impl<'a> ManifestReader<'a> {
    pub(crate) fn inline(bytes: &'a [u8]) -> Self {
        Self {
            inline: bytes,
            chunks: Box::new(std::iter::empty()),
            chunk: Bytes::new(),
            hash: blake3::Hasher::new(),
        }
    }

    pub(crate) fn stored(raw: &'a [u8], source: &'a [ExtentPtr], slab: &'a dyn SlabPort) -> Self {
        if source.is_empty() {
            return Self::inline(raw);
        }
        let chunks = source.iter().map(move |ptr| {
            let bytes = slab.get(ptr)?;
            if bytes.len() != ptr.raw_len as usize {
                return Err(Error::corruption("cold manifest chunk length mismatch"));
            }
            #[cfg(test)]
            PEAK_CHUNK.set(PEAK_CHUNK.get().max(bytes.len()));
            Ok(bytes)
        });
        Self {
            chunks: Box::new(chunks),
            ..Self::inline(&[])
        }
    }

    fn fill(&mut self, mut out: &mut [u8]) -> Result<()> {
        while !out.is_empty() {
            if self.inline.is_empty() && self.chunk.is_empty() {
                self.chunk = self
                    .chunks
                    .next()
                    .ok_or_else(|| Error::corruption("truncated cold manifest"))??;
                continue;
            }
            let n = if self.inline.is_empty() {
                let n = out.len().min(self.chunk.len());
                self.chunk.copy_to_slice(&mut out[..n]);
                n
            } else {
                let n = out.len().min(self.inline.len());
                out[..n].copy_from_slice(&self.inline[..n]);
                self.inline = &self.inline[n..];
                n
            };
            self.hash.update(&out[..n]);
            out = &mut out[n..];
        }
        Ok(())
    }

    fn read<const N: usize>(&mut self) -> Result<[u8; N]> {
        let mut bytes = [0; N];
        self.fill(&mut bytes)?;
        Ok(bytes)
    }

    pub(crate) fn header(&mut self, magic: &[u8; 6], expected: u16) -> Result<u64> {
        let found = self.read::<6>()?;
        let version = u16::from_le_bytes(self.read()?);
        if found != *magic {
            return Err(Error::corruption("invalid cold manifest header"));
        }
        if version != expected {
            return Err(Error::corruption(format!(
                "unsupported cold manifest version {version}, expected {expected}"
            )));
        }
        self.u64()
    }

    pub(crate) fn count(&mut self, max: usize, label: &'static str) -> Result<usize> {
        BinaryReader::new(&self.read::<4>()?, "cold manifest").read_len_u32(
            max,
            label,
            Endian::Little,
        )
    }

    pub(crate) fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.read()?))
    }

    pub(crate) fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.read()?))
    }

    // Both encoders walk a BTreeMap. Strict order also detects duplicates in O(1) space.
    pub(crate) fn next_id(&mut self, previous: &mut Option<u32>) -> Result<u32> {
        let id = self.u32()?;
        if previous.replace(id).is_some_and(|last| last >= id) {
            return Err(Error::corruption("unordered cold manifest ids"));
        }
        Ok(id)
    }

    pub(crate) fn pointer(&mut self) -> Result<ExtentPtr> {
        let len = usize::from(self.read::<1>()?[0]);
        let mut bytes = [0; PTR_DELTA_BYTES];
        let ptr = bytes
            .get_mut(..len)
            .ok_or_else(|| Error::corruption("oversized cold manifest pointer"))?;
        self.fill(ptr)?;
        ExtentPtr::decode(ptr)
    }

    pub(crate) fn finish(mut self) -> Result<()> {
        let expected = self.hash.finalize();
        if self.read::<{ blake3::OUT_LEN }>()? != *expected.as_bytes()
            || !self.inline.is_empty()
            || !self.chunk.is_empty()
            || self.chunks.next().is_some()
        {
            return Err(Error::corruption(
                "invalid cold manifest checksum or trailing bytes",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
thread_local! {
    pub(crate) static PEAK_CHUNK: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The owner and all nested pointers are authoritative only on success.
pub(crate) fn visit_nested(
    kind: ColdManifestKind,
    raw: &[u8],
    source: &[ExtentPtr],
    slab: &dyn SlabPort,
    mut visit: impl FnMut(ExtentPtr) -> Result<()>,
) -> Result<()> {
    let reader = ManifestReader::stored(raw, source, slab);
    match kind {
        ColdManifestKind::Dense => ColdVectorManifest::visit(reader, |_, ptr, _| visit(ptr))?,
        ColdManifestKind::Sparse => ColdSparseManifest::visit(reader, |_, ptr| visit(ptr))?,
    };
    Ok(())
}

/// Stream inner references first, then the extents holding the manifest itself.
/// Only the terminal callback (no next ordinal) may make staged releases visible.
pub(crate) fn visit_release_batches(
    key: &[u8],
    raw: &[u8],
    slab: &dyn SlabPort,
    resume: u64,
    capacity: usize,
    mut emit: impl FnMut(&[ExtentPtr], Option<u64>) -> Result<()>,
) -> Result<()> {
    let source = super::decode_slab_row_ptrs(raw)?;
    let kind = ColdManifestKind::from_key(key)
        .ok_or_else(|| Error::corruption("invalid drop manifest key"))?;
    let mut seen = 0u64;
    let mut batch = Vec::with_capacity(capacity);
    {
        let mut visit = |ptr| -> Result<()> {
            seen += 1;
            if seen > resume {
                batch.push(ptr);
                if batch.len() == capacity {
                    emit(&batch, Some(seen))?;
                    batch.clear();
                }
            }
            Ok(())
        };
        visit_nested(kind, raw, &source, slab, &mut visit)?;
        for ptr in source {
            visit(ptr)?;
        }
    }
    if seen < resume {
        return Err(Error::corruption("drop cursor exceeds manifest"));
    }
    emit(&batch, None)
}
