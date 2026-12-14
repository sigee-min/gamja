//! Deterministic Function packages. The caller owns file discovery and upload.

use rawzip::{ZipArchiveWriter, time::UtcDateTime};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    io::{self, Write},
};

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
    let mut remaining = MAX_ZIP;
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
        if sorted.len() >= MAX_ENTRIES
            || data.len() > MAX_ENTRY
            || data.len() + 2 * name.len() > remaining
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "function package exceeds limits",
            ));
        }
        remaining -= data.len() + 2 * name.len();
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
    let mut archive = ZipArchiveWriter::new(Vec::new());
    for (name, data) in sorted {
        let (mut entry, config) = archive
            .new_file(name)
            .last_modified(UtcDateTime::from_unix(315_532_800)) // 1980-01-01 UTC
            .unix_permissions(0o644)
            .start()
            .map_err(io::Error::other)?;
        let mut writer = config.wrap(&mut entry);
        writer.write_all(data)?;
        let (_, output) = writer.finish().map_err(io::Error::other)?;
        entry.finish(output).map_err(io::Error::other)?;
    }
    let bytes = archive.finish().map_err(io::Error::other)?;
    if bytes.len() > MAX_ZIP {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "function ZIP exceeds upload limit",
        ));
    }
    Ok(Package {
        sha256: model::hex::encode(&Sha256::digest(&bytes)),
        bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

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
        let archive = rawzip::ZipArchive::from_slice(&package.bytes).unwrap();
        let mut entries = archive.entries();
        for (path, bytes) in files.into_iter().rev() {
            let header = entries.next_entry().unwrap().unwrap();
            assert_eq!(header.file_path().as_ref(), path.as_bytes());
            assert_eq!(header.mode().permissions(), 0o644);
            assert_eq!(header.last_modified_dos().year(), 1980);
            let entry = archive.get_entry(header.wayfinder()).unwrap();
            let mut body = vec![];
            entry
                .verifying_reader(entry.data())
                .read_to_end(&mut body)
                .unwrap();
            assert_eq!(body, bytes);
        }
        assert!(entries.next_entry().unwrap().is_none());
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
