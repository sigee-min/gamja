//! Binary codec for the SPFresh [`CentroidDirectory`] (`GJSPCD01`).

#![forbid(unsafe_code)]

use super::{read_f32_vec, write_f32_slice};
use crate::{
    DistanceMetric, Error, QuantizerKind, RawEncoding, Result,
    spfresh::{CentroidDirectory, DIRECTORY_MAGIC, DirEntry, NlistTarget, SpfreshConfig},
};
use model::{
    binary::{ByteCursor, seal_blake3_frame_with, verify_blake3_frame},
    int_hash_set_with_capacity,
};

const DIR_FORMAT_VERSION: u32 = 2;
const TARGET_LEN: usize = 3;

// Directory header: magic(8) + ver(4) + max(4) + min(4) + kneigh(4) + dim(4)
//   + metric(1) + qkind(1) + raw(1) + nlist_target(3)
//   + seed(8) + next_id(4) + global_ver(8) + count(4) = 58 bytes
const DIR_HEADER_LEN: usize = 58;

impl CentroidDirectory {
    /// Encodes the directory into `GJSPCD01` bytes with a trailing 32-byte BLAKE3 checksum.
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.config.validate()?;
        let entry_count = u32::try_from(self.entries.len())
            .map_err(|_| Error::InvalidArgument("directory entry count exceeds u32::MAX".into()))?;
        for entry in &self.entries {
            if entry.centroid.len() != self.config.dim {
                return Err(Error::InvalidArgument(
                    "directory entry centroid dimension mismatch".into(),
                ));
            }
        }

        let entry_bytes = 4usize
            .checked_add(8)
            .and_then(|v| v.checked_add(4))
            .and_then(|v| v.checked_add(self.config.dim.checked_mul(4)?))
            .ok_or(Error::InvalidArgument(
                "directory entry size overflow".into(),
            ))?;
        let body_len = DIR_HEADER_LEN
            .checked_sub(DIRECTORY_MAGIC.len())
            .and_then(|hdr| hdr.checked_add(self.entries.len().checked_mul(entry_bytes)?))
            .ok_or(Error::InvalidArgument(
                "directory byte size overflow".into(),
            ))?;

        seal_blake3_frame_with(&DIRECTORY_MAGIC, body_len, |out| {
            out.extend_from_slice(&DIR_FORMAT_VERSION.to_le_bytes());
            out.extend_from_slice(&(self.config.max_list_size as u32).to_le_bytes());
            out.extend_from_slice(&(self.config.min_list_size as u32).to_le_bytes());
            out.extend_from_slice(&(self.config.k_neighbors as u32).to_le_bytes());
            out.extend_from_slice(&(self.config.dim as u32).to_le_bytes());
            out.push(self.config.metric as u8);
            out.push(self.config.quantizer_kind as u8);
            out.push(self.config.raw_encoding as u8);
            out.extend_from_slice(&encode_nlist_target(self.config.nlist_target));
            out.extend_from_slice(&self.config.rotation_seed.to_le_bytes());
            out.extend_from_slice(&self.next_list_id.to_le_bytes());
            out.extend_from_slice(&self.global_version.to_le_bytes());
            out.extend_from_slice(&entry_count.to_le_bytes());

            for entry in &self.entries {
                out.extend_from_slice(&entry.list_id.to_le_bytes());
                out.extend_from_slice(&entry.version.to_le_bytes());
                out.extend_from_slice(&entry.count.to_le_bytes());
                write_f32_slice(&entry.centroid, out);
            }
            Ok(())
        })
    }

    /// Decodes a `GJSPCD01` directory and verifies its 32-byte BLAKE3 checksum fail-closed.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let body = verify_blake3_frame(
            bytes,
            &DIRECTORY_MAGIC,
            DIR_HEADER_LEN - DIRECTORY_MAGIC.len(),
        )?;
        let mut cur = ByteCursor::new(body);

        let version = cur.read_u32_le()?;
        if version != DIR_FORMAT_VERSION {
            return Err(Error::Corruption(
                format!("unsupported SPFresh directory format version {version}").into(),
            ));
        }
        let max_list_size = cur.read_u32_le()? as usize;
        let min_list_size = cur.read_u32_le()? as usize;
        let k_neighbors = cur.read_u32_le()? as usize;
        let dim = cur.read_u32_le()? as usize;
        let metric = DistanceMetric::from_u8(cur.read_u8()?)?;
        let quantizer_kind = QuantizerKind::from_u8(cur.read_u8()?)?;
        let raw_encoding = RawEncoding::from_u8(cur.read_u8()?)?;
        let tag = cur.read_u8()?;
        let nlist = cur.read_u16_le()?;
        let nlist_target = match (tag, nlist) {
            (0, 0) => NlistTarget::Unconfigured,
            (1, nlist) => NlistTarget::Configured(nlist),
            _ => {
                return Err(Error::corruption(
                    "invalid SPFresh nlist target tag or padding",
                ));
            }
        };
        let rotation_seed = cur.read_u64_le()?;
        let next_list_id = cur.read_u32_le()?;
        let global_version = cur.read_u64_le()?;
        let entry_count = cur.read_u32_le()? as usize;

        let config = SpfreshConfig {
            max_list_size,
            min_list_size,
            k_neighbors,
            dim,
            metric,
            quantizer_kind,
            raw_encoding,
            rotation_seed,
            nlist_target,
        };
        config
            .validate()
            .map_err(|e| Error::Corruption(format!("invalid directory config: {e}").into()))?;

        let centroid_bytes = dim
            .checked_mul(4)
            .ok_or_else(|| Error::Corruption("centroid byte length overflow".into()))?;
        let per_entry = 16usize
            .checked_add(centroid_bytes)
            .ok_or_else(|| Error::Corruption("directory entry byte length overflow".into()))?;
        let expected_rem = entry_count
            .checked_mul(per_entry)
            .ok_or_else(|| Error::Corruption("directory entries length overflow".into()))?;
        if cur.len() != expected_rem {
            return Err(Error::Corruption(
                format!(
                    "SPFresh directory length mismatch: expected {expected_rem} entry bytes, got {}",
                    cur.len()
                )
                .into(),
            ));
        }

        let mut entries = Vec::with_capacity(entry_count);
        let mut seen_ids = int_hash_set_with_capacity(entry_count);
        for _ in 0..entry_count {
            let list_id = cur.read_u32_le()?;
            if !seen_ids.insert(list_id) {
                return Err(Error::Corruption(
                    format!("duplicate list_id {list_id} in SPFresh directory").into(),
                ));
            }
            let entry_version = cur.read_u64_le()?;
            let count = cur.read_u32_le()?;
            let centroid = read_f32_vec(&mut cur, dim)?;
            entries.push(DirEntry {
                list_id,
                version: entry_version,
                count,
                centroid,
            });
        }
        cur.finish()?;

        Ok(Self {
            config,
            next_list_id,
            global_version,
            entries,
        })
    }
}

fn encode_nlist_target(target: NlistTarget) -> [u8; TARGET_LEN] {
    match target {
        NlistTarget::Unconfigured => [0, 0, 0],
        NlistTarget::Configured(nlist) => {
            let [low, high] = nlist.to_le_bytes();
            [1, low, high]
        }
    }
}
