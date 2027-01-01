//! Exact on-disk membership/counters: 25-byte full keys, no probabilistic deletion decisions.
use model::{Error, Result};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};
use volume::{PAGE_BYTES, Store, budget::MemoryLease};

const HEADER: usize = 64;
const SLOT: usize = 32;
const PER_PAGE: usize = (PAGE_BYTES - HEADER) / SLOT;
const MAX_VALUE: u64 = (1u64 << 48) - 1;
pub(crate) type Key = [u8; 25];

struct ProbeLayout {
    slots: u64,
    probes: u64,
}

impl ProbeLayout {
    fn new(pages: u64, max_probes: u64) -> Result<Self> {
        let slots = pages
            .checked_mul(PER_PAGE as u64)
            .ok_or(Error::InvalidArgument("GC mark capacity overflow".into()))?;
        if slots == 0 || max_probes == 0 {
            return Err(Error::InvalidArgument(
                "invalid GC mark capacity/probe limit".into(),
            ));
        }
        Ok(Self {
            slots,
            probes: max_probes.min(slots),
        })
    }

    fn init_page(&self, ordinal: u64) -> [u8; PAGE_BYTES] {
        let mut page = [0u8; PAGE_BYTES];
        page[..8].copy_from_slice(model::binary::Magic::PoolGcMarkPage.as_bytes());
        page[8..16].copy_from_slice(&ordinal.to_be_bytes());
        page[16..24].copy_from_slice(&self.slots.to_be_bytes());
        seal(&mut page);
        page
    }

    fn find(
        &self,
        key: &Key,
        mut read_page: impl FnMut(u64) -> Result<[u8; PAGE_BYTES]>,
    ) -> Result<(u64, Option<u64>)> {
        let hash = blake3::hash(key);
        let [b0, b1, b2, b3, b4, b5, b6, b7, ..] = *hash.as_bytes();
        let start = u64::from_be_bytes([b0, b1, b2, b3, b4, b5, b6, b7]) % self.slots;
        let mut ordinal = u64::MAX;
        let mut page = [0; PAGE_BYTES];
        for probe in 0..self.probes {
            let slot = (start + probe) % self.slots;
            let wanted = slot / PER_PAGE as u64;
            if wanted != ordinal {
                page = read_page(wanted)?;
                ordinal = wanted;
            }
            let offset = HEADER + (slot % PER_PAGE as u64) as usize * SLOT;
            let stored = &page[offset..offset + SLOT];
            match stored[0] {
                0 => {
                    if stored[1..].iter().any(|byte| *byte != 0) {
                        return Err(Error::Corruption("nonzero empty GC mark slot".into()));
                    }
                    return Ok((slot, None));
                }
                1 => {
                    if stored[1..26] == key[..] {
                        let mut bytes = [0; 8];
                        bytes[2..].copy_from_slice(&stored[26..]);
                        return Ok((slot, Some(u64::from_be_bytes(bytes))));
                    }
                }
                _ => return Err(Error::Corruption("unknown GC mark slot state".into())),
            }
        }
        Err(Error::ResourceExhausted(
            "GC exact mark probe budget exhausted".into(),
        ))
    }

    fn write_slot(&self, slot: u64, key: &Key, value: u64, file: &mut File) -> Result<()> {
        if value > MAX_VALUE {
            return Err(Error::InvalidArgument(
                "GC mark value exceeds 48 bits".into(),
            ));
        }
        let ordinal = slot / PER_PAGE as u64;
        let mut page = read_file_page(file, ordinal, self.slots)?;
        let offset = HEADER + (slot % PER_PAGE as u64) as usize * SLOT;
        page[offset] = 1;
        page[offset + 1..offset + 26].copy_from_slice(key);
        page[offset + 26..offset + SLOT].copy_from_slice(&value.to_be_bytes()[2..]);
        seal(&mut page);
        write_file_page(file, ordinal, &page)
    }
}

fn seal(page: &mut [u8; PAGE_BYTES]) {
    let mut hash = blake3::Hasher::new();
    hash.update(&page[..32]);
    hash.update(&page[HEADER..]);
    page[32..HEADER].copy_from_slice(hash.finalize().as_bytes());
}

fn verify(page: &[u8; PAGE_BYTES], ordinal: u64, slots: u64) -> Result<()> {
    let mut hash = blake3::Hasher::new();
    hash.update(&page[..32]);
    hash.update(&page[HEADER..]);
    if &page[..8] != model::binary::Magic::PoolGcMarkPage.as_bytes()
        || page[8..16] != ordinal.to_be_bytes()
        || page[16..24] != slots.to_be_bytes()
        || page[24..32] != [0; 8]
        || page[32..HEADER] != hash.finalize().as_bytes()[..]
    {
        return Err(Error::Corruption("invalid GC exact mark page".into()));
    }
    Ok(())
}

pub(crate) fn operation(dataset: model::DatasetId, operation: model::OperationId) -> Key {
    let mut key = [0; 25];
    key[0] = 1;
    key[1..9].copy_from_slice(&dataset.0.to_be_bytes());
    key[9..].copy_from_slice(&operation.0.to_be_bytes());
    key
}

pub(crate) fn manifest(dataset: model::DatasetId, manifest: super::native::ManifestId) -> Key {
    let mut key = operation(dataset, model::OperationId(manifest.0));
    key[0] = 5;
    key
}

pub(crate) fn segment(address: volume::Address) -> Key {
    let mut key = [0; 25];
    key[0] = 3;
    key[1..5].copy_from_slice(&address.device.to_be_bytes());
    key[5..13].copy_from_slice(&address.segment.to_be_bytes());
    key[13..21].copy_from_slice(&address.generation.to_be_bytes());
    key
}

/// Non-blocking exact on-disk mark table for online GC: identical `GCMARK01` 4 KiB page format,
/// 25-byte exact keys, 48-bit counters, and per-page BLAKE3 checksums, backed by an unlinked
/// scratch file so Phase 1 Mark uses `O(1)` RAM without ever taking `volume::Group` locks.
pub(crate) struct OnlineMarks {
    file: File,
    cleanup_path: Option<PathBuf>,
    layout: ProbeLayout,
    _memory: MemoryLease,
    /// Highest extent of the scratch file, counted where it grows.
    scratch_bytes: u64,
}

impl Drop for OnlineMarks {
    fn drop(&mut self) {
        if let Some(path) = self.cleanup_path.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

impl OnlineMarks {
    pub(crate) fn pages_for(items: u64) -> Result<u64> {
        items
            .checked_mul(2)
            .ok_or(Error::InvalidArgument("GC mark capacity overflow".into()))
            .map(|slots| slots.max(1).div_ceil(PER_PAGE as u64))
    }

    pub(crate) fn create(
        store: &Store,
        pages: u64,
        max_probes: u64,
        scratch_dir: Option<&Path>,
    ) -> Result<Self> {
        let layout = ProbeLayout::new(pages, max_probes)?;
        let memory = store.reserve_memory(2 * PAGE_BYTES)?;
        let dir = scratch_dir
            .map(Path::to_path_buf)
            .unwrap_or_else(std::env::temp_dir);
        let (file, path) = create_unique_scratch_file(&dir)?;
        #[cfg(unix)]
        let cleanup_path = {
            // Unlink immediately on Unix so even SIGKILL leaves zero temp files behind.
            let _ = std::fs::remove_file(&path);
            None
        };
        #[cfg(not(unix))]
        let cleanup_path = Some(path);

        Ok(Self {
            file,
            cleanup_path,
            layout,
            _memory: memory,
            scratch_bytes: 0,
        })
    }

    pub(crate) fn initialize(&mut self, ordinal: u64) -> Result<bool> {
        if ordinal >= self.layout.slots / PER_PAGE as u64 {
            return Ok(false);
        }
        self.file.write_all(&self.layout.init_page(ordinal))?;
        // Every later write lands inside these pages.
        self.scratch_bytes += PAGE_BYTES as u64;
        Ok(true)
    }

    pub(crate) fn scratch_bytes(&self) -> u64 {
        self.scratch_bytes
    }

    pub(crate) fn get(&mut self, key: &Key) -> Result<Option<u64>> {
        self.layout
            .find(key, |ordinal| {
                read_file_page(&mut self.file, ordinal, self.layout.slots)
            })
            .map(|found| found.1)
    }

    pub(crate) fn insert(&mut self, key: &Key, value: u64) -> Result<bool> {
        let slots = self.layout.slots;
        let file = &mut self.file;
        let (slot, old) = self
            .layout
            .find(key, |ordinal| read_file_page(file, ordinal, slots))?;
        if old.is_some() {
            return Ok(false);
        }
        self.layout.write_slot(slot, key, value, &mut self.file)?;
        Ok(true)
    }
}

fn read_file_page(file: &mut File, ordinal: u64, slots: u64) -> Result<[u8; PAGE_BYTES]> {
    let offset = ordinal
        .checked_mul(PAGE_BYTES as u64)
        .ok_or(Error::InvalidArgument(
            "GC mark page offset overflow".into(),
        ))?;
    file.seek(SeekFrom::Start(offset))?;
    let mut page = [0u8; PAGE_BYTES];
    file.read_exact(&mut page)?;
    verify(&page, ordinal, slots)?;
    Ok(page)
}

fn write_file_page(file: &mut File, ordinal: u64, page: &[u8; PAGE_BYTES]) -> Result<()> {
    let offset = ordinal
        .checked_mul(PAGE_BYTES as u64)
        .ok_or(Error::InvalidArgument(
            "GC mark page offset overflow".into(),
        ))?;
    file.seek(SeekFrom::Start(offset))?;
    file.write_all(page)?;
    Ok(())
}

fn create_unique_scratch_file(dir: &Path) -> Result<(File, PathBuf)> {
    for _ in 0..16 {
        let mut random = [0u8; 12];
        getrandom::fill(&mut random).map_err(Error::backend)?;
        let hex = model::hex::encode(&random);
        let path = dir.join(format!("gamja-online-gc-mark-{hex}.tmp"));
        match OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(file) => return Ok((file, path)),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error.into()),
        }
    }
    Err(Error::ResourceExhausted(
        "failed to create unique online GC mark scratch file".into(),
    ))
}
