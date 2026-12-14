//! Deterministic Function packages. The caller owns file discovery and upload.

use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, io};

// Match the Function runtime's entry limits and the direct/S3 ZIP size cap.
const MAX_ENTRIES: usize = 4096;
const MAX_ENTRY: usize = 32 << 20;
const MAX_ZIP: usize = 50 << 20;

pub struct Package {
    pub bytes: Vec<u8>,
    /// Lowercase SHA-256 of the exact ZIP bytes, for the content-addressed key.
    pub sha256: String,
}

/// Pack relative UTF-8 paths with '/' separators. STORE avoids compressor
/// version differences and fixes the wire bytes independently of host metadata.
pub fn pack<'a>(files: impl IntoIterator<Item = (&'a str, &'a [u8])>) -> io::Result<Package> {
    let mut sorted = BTreeMap::new();
    let mut remaining = MAX_ZIP - 22; // end of central directory
    for (name, data) in files {
        if name.len() > u16::MAX as usize
            || name.contains(['\\', '\0', ':'])
            || name.split('/').any(|part| matches!(part, "" | "." | ".."))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid function file path",
            ));
        }
        // Local header, data descriptor, central header and extended timestamp.
        let overhead = 30 + 16 + 46 + 9 + 2 * name.len();
        if sorted.len() >= MAX_ENTRIES
            || data.len() > MAX_ENTRY
            || data.len() + overhead > remaining
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "function package exceeds limits",
            ));
        }
        remaining -= data.len() + overhead;
        if sorted.insert(name, data).is_some() {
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
        let prefix = format!("{name}/");
        if sorted
            .range(prefix.as_str()..)
            .next()
            .is_some_and(|(path, _)| path.starts_with(&prefix))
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
    let mut directory = Vec::new();
    for (name, data) in sorted {
        let offset = (bytes.len() as u32).to_le_bytes();
        let name_len = (name.len() as u16).to_le_bytes();
        let size = (data.len() as u32).to_le_bytes();
        let crc = crc32(data).to_le_bytes();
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
        bytes.extend_from_slice(data);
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
fn crc32(data: &[u8]) -> u32 {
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
    !data.iter().fold(u32::MAX, |crc, &byte| {
        (crc >> 8) ^ TABLE[usize::from(crc as u8 ^ byte)]
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zip_is_canonical_and_content_addressed() {
        let files = [
            ("lib/helper.js", b"export default 42;".as_slice()),
            ("index.js", b"import './lib/helper.js';"),
        ];
        let package = pack(files).unwrap();
        assert_eq!(package.bytes, pack(files.into_iter().rev()).unwrap().bytes);
        assert_ne!(
            package.sha256,
            pack([files[0], ("index.js", b"changed")]).unwrap().sha256
        );
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
        let zip = &package.bytes;
        let mut central =
            u32::from_le_bytes(zip[zip.len() - 6..zip.len() - 2].try_into().unwrap()) as usize;
        for (path, bytes) in files.into_iter().rev() {
            let header = &zip[central..];
            assert_eq!(&header[..4], b"PK\x01\x02");
            assert_eq!(&header[12..16], &[0, 0, 33, 0]);
            assert_eq!(&header[40..42], &0o644u16.to_le_bytes());
            assert_eq!(&header[46..46 + path.len()], path.as_bytes());
            let local = u32::from_le_bytes(header[42..46].try_into().unwrap()) as usize;
            let body = local + 30 + path.len();
            assert_eq!(&zip[body..body + bytes.len()], bytes);
            assert_eq!(&header[16..20], &crc32(bytes).to_le_bytes());
            central += 46 + path.len() + 9;
        }
        assert_eq!(central, zip.len() - 22);
        assert_eq!(
            package.sha256,
            "efdeef920ff48c9d10b7b2f359caafe53145532dd33562f41018839a12c290ed"
        );
    }

    #[test]
    fn enforces_runtime_and_upload_limits_before_writing() {
        let paths: Vec<_> = (0..=MAX_ENTRIES).map(|i| format!("{i}.js")).collect();
        assert!(pack(paths.iter().map(|p| (p.as_str(), &[][..]))).is_err());
        let data = vec![0; MAX_ENTRY + 1];
        assert!(pack([("a", data.as_slice())]).is_err());
        assert!(
            pack([
                ("a", &data[..MAX_ENTRY]),
                ("b", &data[..MAX_ZIP - MAX_ENTRY])
            ])
            .is_err()
        );
    }

    #[test]
    fn rejects_ambiguous_or_unsafe_entries() {
        assert!(pack([]).is_err());
        for path in [
            "", "/abs", "../a", "a/./b", "a//b", "a/", "a\\b", "C:a", "a\0",
        ] {
            assert!(pack([(path, &[][..])]).is_err());
        }
        let file = ("index.js", b"".as_slice());
        assert!(pack([file, file]).is_err());
    }
}
