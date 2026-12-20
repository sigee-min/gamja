//! Single-record and batch swap-repack removal operations for [`PostingList`].

#![forbid(unsafe_code)]

use model::IntHashSet;

use super::super::VectorRecordId;
use super::PostingList;
use crate::{QuantizerKind, fastscan::FASTSCAN_BLOCK_LANES, quantizer::make_quantizer};

#[derive(Clone, Copy)]
struct PayloadStrides {
    raw: usize,
    bin: usize,
    std_code: usize,
    std_meta: usize,
}

impl PostingList {
    /// Removes the record matching `id`, swap-repacking compressed codes so `FastScanBlock32`
    /// remains contiguous and valid. Returns `(record_version, pk_hash, raw_f32)` if found.
    pub fn remove_record(&mut self, id: VectorRecordId) -> Option<(u64, u64, Vec<f32>)> {
        self.remove_one(id, true)
    }

    /// Removes the record matching `id` without decoding or allocating its raw vector.
    /// Returns `true` if a matching record was removed.
    pub fn remove_record_discard(&mut self, id: VectorRecordId) -> bool {
        self.remove_one(id, false).is_some()
    }

    /// Removes all records matching any ID in `ids` in a single `O(D + L)` swap-repack pass
    /// without allocating temporary raw vectors. Returns the number of removed records and
    /// bumps `self.version` once when at least one record is removed.
    pub fn remove_records_batch(&mut self, ids: &[VectorRecordId]) -> usize {
        if ids.is_empty() || self.record_ids.is_empty() {
            return 0;
        }
        if ids.len() == 1 {
            return usize::from(self.remove_one(ids[0], false).is_some());
        }

        let targets: IntHashSet<VectorRecordId> = ids.iter().copied().collect();
        self.remove_slots(0, Some(&targets))
    }

    fn remove_one(
        &mut self,
        id: VectorRecordId,
        extract_raw: bool,
    ) -> Option<(u64, u64, Vec<f32>)> {
        let slot = self.record_ids.iter().position(|&rid| rid == id)?;
        let mut raw = Vec::new();
        if extract_raw {
            raw.resize(self.spec.dim, 0.0);
            self.extract_raw_f32(slot, &mut raw).ok()?;
        }
        let rec_ver = self.slot_meta.record_versions[slot];
        let pk_hash = self.slot_meta.pk_hashes[slot];
        self.remove_slots(slot, None);
        Some((rec_ver, pk_hash, raw))
    }

    /// Removes matching slots from `i` onward (`None` removes only slot `i`).
    fn remove_slots(
        &mut self,
        mut i: usize,
        targets: Option<&IntHashSet<VectorRecordId>>,
    ) -> usize {
        let strides = self.payload_strides();
        let is_rabitq4 = self.spec.quantizer_kind == QuantizerKind::RaBitQ4;
        let mut len = self.record_ids.len();
        let mut removed = 0;

        while i < len {
            if targets.is_some_and(|set| !set.contains(&self.record_ids[i])) {
                i += 1;
                continue;
            }
            loop {
                len -= 1;
                removed += 1;
                if i < len && targets.is_none_or(|set| !set.contains(&self.record_ids[len])) {
                    self.copy_slot(i, len, strides);
                    break;
                }
                if is_rabitq4 {
                    self.clear_fastscan_lane(len);
                }
                if i == len {
                    break;
                }
            }
            if targets.is_none() {
                break;
            }
            i += 1;
        }
        if removed > 0 {
            self.truncate_slots(len, strides);
            self.version = self.version.saturating_add(1);
        }
        removed
    }

    fn payload_strides(&self) -> PayloadStrides {
        let (std_code, std_meta) = match self.spec.quantizer_kind {
            QuantizerKind::RaBitQ4 => (0, 0),
            QuantizerKind::Float32 | QuantizerKind::Float16 | QuantizerKind::Int8Scalar => {
                let q = make_quantizer(self.spec.quantizer_kind, self.spec.dim);
                (q.code_bytes(), q.meta_bytes())
            }
        };
        PayloadStrides {
            raw: self.spec.raw_encoding.bytes_per_vec(self.spec.dim),
            bin: self.binary_code_stride(),
            std_code,
            std_meta,
        }
    }

    fn copy_slot(&mut self, dst: usize, src: usize, strides: PayloadStrides) {
        self.record_ids[dst] = self.record_ids[src];
        self.slot_meta.record_versions[dst] = self.slot_meta.record_versions[src];
        self.slot_meta.pk_hashes[dst] = self.slot_meta.pk_hashes[src];

        if strides.raw > 0 {
            self.raw_vecs.copy_within(
                src * strides.raw..(src + 1) * strides.raw,
                dst * strides.raw,
            );
        }

        match self.spec.quantizer_kind {
            QuantizerKind::RaBitQ4 => {
                const META_STRIDE: usize = 16;
                self.rabitq4_metas.copy_within(
                    src * META_STRIDE..(src + 1) * META_STRIDE,
                    dst * META_STRIDE,
                );
                if strides.bin > 0 {
                    self.rabitq1_codes.copy_within(
                        src * strides.bin..(src + 1) * strides.bin,
                        dst * strides.bin,
                    );
                }
                self.move_fastscan_lane(dst, src);
            }
            QuantizerKind::Float32 | QuantizerKind::Float16 | QuantizerKind::Int8Scalar => {
                if strides.std_code > 0 {
                    self.std_codes.copy_within(
                        src * strides.std_code..(src + 1) * strides.std_code,
                        dst * strides.std_code,
                    );
                }
                if strides.std_meta > 0 {
                    self.std_metas.copy_within(
                        src * strides.std_meta..(src + 1) * strides.std_meta,
                        dst * strides.std_meta,
                    );
                }
            }
        }
    }

    fn truncate_slots(&mut self, new_len: usize, strides: PayloadStrides) {
        self.record_ids.truncate(new_len);
        self.slot_meta.record_versions.truncate(new_len);
        self.slot_meta.pk_hashes.truncate(new_len);
        self.raw_vecs.truncate(new_len * strides.raw);

        match self.spec.quantizer_kind {
            QuantizerKind::RaBitQ4 => {
                const META_STRIDE: usize = 16;
                self.rabitq4_metas.truncate(new_len * META_STRIDE);
                if strides.bin > 0 {
                    self.rabitq1_codes.truncate(new_len * strides.bin);
                }
                self.packed_fastscan
                    .truncate(new_len.div_ceil(FASTSCAN_BLOCK_LANES));
            }
            QuantizerKind::Float32 | QuantizerKind::Float16 | QuantizerKind::Int8Scalar => {
                self.std_codes.truncate(new_len * strides.std_code);
                self.std_metas.truncate(new_len * strides.std_meta);
            }
        }
    }

    fn move_fastscan_lane(&mut self, dst: usize, src: usize) {
        if self.packed_fastscan.is_empty() || dst == src {
            return;
        }
        let dst_block = dst / FASTSCAN_BLOCK_LANES;
        let dst_lane = dst % FASTSCAN_BLOCK_LANES;
        let src_block = src / FASTSCAN_BLOCK_LANES;
        let src_lane = src % FASTSCAN_BLOCK_LANES;

        if src_block == dst_block {
            for block in self.packed_fastscan[dst_block].as_blocks_mut() {
                let val = block.0[src_lane];
                block.0[dst_lane] = val;
                block.0[src_lane] = 0;
            }
        } else {
            let (lo, hi) = (dst_block.min(src_block), dst_block.max(src_block));
            let (left, right) = self.packed_fastscan.split_at_mut(hi);
            let (dst_blocks, src_blocks) = if dst_block < src_block {
                (left[lo].as_blocks_mut(), right[0].as_blocks_mut())
            } else {
                (right[0].as_blocks_mut(), left[lo].as_blocks_mut())
            };
            for (d, s) in dst_blocks.iter_mut().zip(src_blocks.iter_mut()) {
                d.0[dst_lane] = s.0[src_lane];
                s.0[src_lane] = 0;
            }
        }
    }

    fn clear_fastscan_lane(&mut self, slot: usize) {
        if self.packed_fastscan.is_empty() {
            return;
        }
        let block_idx = slot / FASTSCAN_BLOCK_LANES;
        let lane = slot % FASTSCAN_BLOCK_LANES;
        for block in self.packed_fastscan[block_idx].as_blocks_mut() {
            block.0[lane] = 0;
        }
    }
}
