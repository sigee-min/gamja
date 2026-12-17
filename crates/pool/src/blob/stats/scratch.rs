//! Merges fixed-width sorted runs in at most two anonymous temporary files.
//! Runs are consecutive and all except the last have the same length, so the
//! file needs no index or retained table of run boundaries.

use super::chunks::Chunk;
use contracts::slab::ContentId;
use model::{Error, Result, binary};
use std::{
    cmp::Reverse,
    collections::BinaryHeap,
    fs::File,
    io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Take, Write},
    mem::size_of,
};

const FAN_IN: usize = 32;
const BUFFER_BYTES: usize = 16 << 10;
const RECORD_BYTES: usize = size_of::<[u8; 32]>() + 2 * size_of::<u32>();
const CHECK_RECORDS: usize = 4096;

type Reader<'a> = BufReader<Take<Positioned<'a>>>;
type Head = Reverse<(ContentId, usize, Chunk)>;

// One output buffer, a bounded group of input buffers, and the merge heap.
pub(super) const MEMORY_BYTES: usize =
    BUFFER_BYTES + FAN_IN * (BUFFER_BYTES + size_of::<Reader<'static>>() + size_of::<Head>());

pub(super) fn writer() -> Result<BufWriter<File>> {
    Ok(BufWriter::with_capacity(
        BUFFER_BYTES,
        tempfile::tempfile()?,
    ))
}

pub(super) fn write_chunk(output: &mut impl Write, chunk: Chunk) -> Result<()> {
    let mut record = [0; RECORD_BYTES];
    record[..32].copy_from_slice(&chunk.id.0);
    record[32..36].copy_from_slice(&chunk.raw_len.to_be_bytes());
    record[36..].copy_from_slice(&chunk.stored_len.to_be_bytes());
    output.write_all(&record)?;
    Ok(())
}

fn read_chunk(input: &mut Reader<'_>) -> Result<Option<Chunk>> {
    if input.get_ref().limit() == 0 && input.buffer().is_empty() {
        return Ok(None);
    }
    let mut record = [0; RECORD_BYTES];
    input.read_exact(&mut record)?;
    Ok(Some(Chunk {
        id: ContentId(binary::read_bytes::<32>(&record[..32])?),
        raw_len: binary::read_u32_be(&record[32..36])?,
        stored_len: binary::read_u32_be(&record[36..])?,
    }))
}

pub(super) fn merge(
    input: BufWriter<File>,
    entries: u64,
    mut width: u64,
    check: &mut impl FnMut() -> Result<()>,
    visit: &mut impl FnMut(Chunk) -> Result<()>,
) -> Result<()> {
    let bytes = entries.checked_mul(RECORD_BYTES as u64).ok_or_else(|| {
        Error::ResourceExhausted("native Blob stats scratch file is too large".into())
    })?;
    let mut input = input.into_inner().map_err(|err| err.into_error())?;
    width *= RECORD_BYTES as u64;
    while bytes.div_ceil(width) > FAN_IN as u64 {
        let mut output = writer()?;
        merge_pass(&input, bytes, width, check, &mut |chunk| {
            write_chunk(&mut output, chunk)
        })?;
        input = output.into_inner().map_err(|err| err.into_error())?;
        width *= FAN_IN as u64;
    }
    merge_pass(&input, bytes, width, check, visit)
}

fn merge_pass(
    input: &File,
    bytes: u64,
    width: u64,
    check: &mut impl FnMut() -> Result<()>,
    visit: &mut impl FnMut(Chunk) -> Result<()>,
) -> Result<()> {
    check()?;
    let mut begin = 0;
    let mut readers = Vec::with_capacity(FAN_IN);
    let mut heads = BinaryHeap::with_capacity(FAN_IN);
    while begin < bytes {
        for index in 0..FAN_IN {
            if begin == bytes {
                break;
            }
            let size = width.min(bytes - begin);
            let data = Positioned {
                input,
                offset: begin,
            };
            let mut reader = BufReader::with_capacity(BUFFER_BYTES, data.take(size));
            if let Some(chunk) = read_chunk(&mut reader)? {
                heads.push(Reverse((chunk.id, index, chunk)));
            }
            readers.push(reader);
            begin += size;
        }
        let mut processed = 0usize;
        while let Some(Reverse((_, index, chunk))) = heads.pop() {
            // Equal IDs retain the order of their source runs across passes.
            visit(chunk)?;
            if let Some(next) = read_chunk(&mut readers[index])? {
                heads.push(Reverse((next.id, index, next)));
            }
            processed += 1;
            if processed.is_multiple_of(CHECK_RECORDS) {
                check()?;
            }
        }
        readers.clear();
        check()?;
    }
    Ok(())
}

/// Each buffered reader has its own logical cursor. The merge is synchronous,
/// so seeking the shared file is only needed on a buffer refill.
struct Positioned<'a> {
    input: &'a File,
    offset: u64,
}

impl Read for Positioned<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut input = self.input;
        input.seek(SeekFrom::Start(self.offset))?;
        let bytes = input.read(buf)?;
        self.offset += bytes as u64;
        Ok(bytes)
    }
}

