//! Deterministic Function packages. The caller owns file discovery and upload.

use sha2::{Digest, Sha256};
use std::{
    borrow::Borrow,
    collections::BTreeMap,
    io::{self, Read},
};

// Match the Function runtime's entry limits and the direct/S3 ZIP size cap.
pub const MAX_ENTRIES: usize = 4096;
const MAX_ENTRY: usize = 32 << 20;
const MAX_ZIP: usize = 50 << 20;
const SCRATCH_CAP: usize = 64 << 10;

pub struct Package {
    pub bytes: Vec<u8>,
    /// Lowercase SHA-256 of the exact ZIP bytes, for the content-addressed key.
    pub sha256: String,
}

/// Pack relative UTF-8 paths with '/' separators. STORE avoids compressor
/// version differences and fixes the wire bytes independently of host metadata.
pub fn pack<'a>(files: impl IntoIterator<Item = (&'a str, &'a [u8])>) -> io::Result<Package> {
    pack_readers(
        files
            .into_iter()
            .map(|(name, data)| (name, data.len() as u64, move || Ok(data))),
    )
}

/// Pack discovered entries by opening one bounded reader at a time so callers
/// never need to buffer all source payloads simultaneously.
pub fn pack_readers<S, F, R>(files: impl IntoIterator<Item = (S, u64, F)>) -> io::Result<Package>
where
    S: Borrow<str> + Ord,
    F: FnOnce() -> io::Result<R>,
    R: Read,
{
    let mut sorted = BTreeMap::new();
    let mut remaining = MAX_ZIP - 22; // end of central directory
    let mut max_entry = 0usize;
    let mut dir_len = 0usize;
    for (name, len, open) in files {
        let s = name.borrow();
        if s.len() > u16::MAX as usize
            || s.contains(['\\', '\0', ':'])
            || s.split('/').any(|part| matches!(part, "" | "." | ".."))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid function file path",
            ));
        }
        // Local header, data descriptor, central header and extended timestamp.
        let overhead = 30 + 16 + 46 + 9 + 2 * s.len();
        let bounded = usize::try_from(len)
            .ok()
            .filter(|&n| n <= MAX_ENTRY)
            .and_then(|n| n.checked_add(overhead).map(|total| (n, total)))
            .filter(|&(_, total)| total <= remaining);
        let Some((size, total)) = (sorted.len() < MAX_ENTRIES).then_some(bounded).flatten() else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "function package exceeds limits",
            ));
        };
        remaining -= total;
        max_entry = max_entry.max(size);
        dir_len += 46 + 9 + s.len();
        if sorted.insert(name, (size, open)).is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "duplicate function file",
            ));
        }
    }
    if sorted.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty function package",
        ));
    }

    // A file cannot also be a directory. Look up the entire prefix range:
    // "lib.js" can sort between "lib" and "lib/index.js".
    for name in sorted.keys() {
        let prefix = format!("{}/", name.borrow());
        if sorted
            .range::<str, _>((
                std::ops::Bound::Included(prefix.as_str()),
                std::ops::Bound::Unbounded,
            ))
            .next()
            .is_some_and(|(path, _)| path.borrow().starts_with(&prefix))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "function file shadows directory",
            ));
        }
    }
    // ZIP32 STORE. The limits above keep counts, offsets and lengths in range.
    let count = (sorted.len() as u16).to_le_bytes();
    let mut bytes = Vec::with_capacity(MAX_ZIP - remaining);
    let mut directory = Vec::with_capacity(dir_len);
    let mut scratch = vec![0u8; max_entry.clamp(1, SCRATCH_CAP)];
    for (name, (len, open)) in sorted {
        let name = name.borrow();
        let offset = (bytes.len() as u32).to_le_bytes();
        let name_len = (name.len() as u16).to_le_bytes();
        let size = (len as u32).to_le_bytes();
        // Version 2.0, trailing descriptor, UTF-8 for non-ASCII names,
        // stored data and DOS midnight on 1980-01-01.
        let fields = [
            20,
            0,
            8,
            if name.is_ascii() { 0 } else { 8 },
            0,
            0,
            0,
            0,
            33,
            0,
        ];
        bytes.extend_from_slice(b"PK\x03\x04");
        bytes.extend(fields);
        bytes.extend([0; 12]);
        bytes.extend(name_len);
        bytes.extend([0; 2]);
        bytes.extend_from_slice(name.as_bytes());
        let mut reader = open()?;
        let mut crc = u32::MAX;
        let mut read_total = 0usize;
        while read_total < len {
            let want = (len - read_total).min(scratch.len());
            let n = match reader.read(&mut scratch[..want]) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "function file shorter than expected",
                    ));
                }
                Ok(n) => n,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            };
            let chunk = &scratch[..n];
            crc = crc32_update(crc, chunk);
            bytes.extend_from_slice(chunk);
            read_total += n;
        }
        loop {
            match reader.read(&mut scratch[..1]) {
                Ok(0) => break,
                Ok(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "function file grew during packaging",
                    ));
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            }
        }
        let crc = (!crc).to_le_bytes();
        bytes.extend_from_slice(b"PK\x07\x08");
        bytes.extend(crc);
        bytes.extend(size);
        bytes.extend(size);

        directory.extend_from_slice(b"PK\x01\x02\x14\x03"); // Unix creator
        directory.extend(fields);
        directory.extend(crc);
        directory.extend(size);
        directory.extend(size);
        directory.extend(name_len);
        directory.extend(9u16.to_le_bytes());
        directory.extend([0; 6]); // comment length, disk and internal attributes
        directory.extend((0o644u32 << 16).to_le_bytes());
        directory.extend(offset);
        directory.extend_from_slice(name.as_bytes());
        directory.extend_from_slice(b"UT\x05\0\x01");
        directory.extend(315_532_800u32.to_le_bytes());
    }
    let start = (bytes.len() as u32).to_le_bytes();
    bytes.extend_from_slice(&directory);
    bytes.extend_from_slice(b"PK\x05\x06\0\0\0\0");
    bytes.extend(count);
    bytes.extend(count);
    bytes.extend((directory.len() as u32).to_le_bytes());
    bytes.extend(start);
    bytes.extend([0; 2]);
    Ok(Package {
        sha256: model::hex::encode(&Sha256::digest(&bytes)),
        bytes,
    })
}

// Reflected IEEE CRC-32 required by ZIP, distinct from CRC-32C.
fn crc32_update(crc: u32, data: &[u8]) -> u32 {
    const TABLE: [u32; 256] = {
        let mut table = [0; 256];
        let mut i = 0;
        while i < 256 {
            let mut word = i as u32;
            let mut bit = 0;
            while bit < 8 {
                word = (word >> 1) ^ if word & 1 == 1 { 0xedb8_8320 } else { 0 };
                bit += 1;
            }
            table[i] = word;
            i += 1;
        }
        table
    };
    data.iter().fold(crc, |crc, &byte| {
        (crc >> 8) ^ TABLE[usize::from(crc as u8 ^ byte)]
    })
}
