//! Deterministic `codec` (`model::binary`) and `volume` (`volume::Store`) hot-path scenarios.

use super::{DeterministicRng, Result, open_temp_store};
use model::binary::{
    BinaryReader, BinaryWriter, Decode, Encode, Endian, Magic, open_sealed_frame,
    seal_blake3_frame, seal_versioned_frame, verify_blake3_frame,
};
use std::{hint::black_box, time::Duration};
use volume::KvOp;

const CODEC_SEED: u64 = 0xC0DE_C526_0001;
const CODEC_ITERS: u64 = 200;
const CODEC_PAYLOAD_LEN: usize = 256;
const CODEC_VERSION: u16 = 1;

const VOLUME_SEED: u64 = 0x7010_0526_0002;
const VOLUME_BATCHES: usize = 4;
const VOLUME_OPS_PER_BATCH: usize = 16;
const VOLUME_VALUE_LEN: usize = 128;

#[derive(Debug, PartialEq, Eq)]
struct SmokeRecord {
    id: u64,
    epoch: u32,
    key: String,
    payload: Vec<u8>,
}

impl Encode for SmokeRecord {
    fn encode(&self, writer: &mut BinaryWriter) -> model::Result<()> {
        writer.write_u64_be(self.id);
        writer.write_u32_be(self.epoch);
        writer.write_str_u16(&self.key, 1024, "key", Endian::Big)?;
        writer.write_bytes_u32(&self.payload, 4096, "payload", Endian::Big)?;
        Ok(())
    }
}

impl Decode for SmokeRecord {
    fn decode(reader: &mut BinaryReader<'_>) -> model::Result<Self> {
        let id = reader.read_u64_be()?;
        let epoch = reader.read_u32_be()?;
        let key = reader.read_str_u16(1024, "key", Endian::Big)?.to_owned();
        let payload = reader
            .read_bytes_u32(4096, "payload", Endian::Big)?
            .to_vec();
        Ok(Self {
            id,
            epoch,
            key,
            payload,
        })
    }
}

pub(super) fn run_codec(
    _branch_frame_format: &contracts::branch::BranchFrameFormatSource,
) -> Result<u64> {
    let mut rng = DeterministicRng::new(CODEC_SEED);
    let payload_template = rng.fill_bytes(CODEC_PAYLOAD_LEN);
    let magic = Magic::VolumeJournalRecord.as_bytes();
    let mut ops = 0u64;

    for i in 0..CODEC_ITERS {
        let record = SmokeRecord {
            id: i,
            epoch: (i % 7) as u32,
            key: format!("ci-metrics/codec/{i:06}"),
            payload: payload_template.clone(),
        };

        // 1. Versioned Encode + open_sealed_frame + Decode round-trip.
        let sealed = seal_versioned_frame(
            magic,
            CODEC_VERSION,
            Endian::Big,
            64 + CODEC_PAYLOAD_LEN,
            |writer| record.encode(writer),
        )?;
        let mut reader = open_sealed_frame(&sealed, magic, CODEC_VERSION, Endian::Big, "smoke")?;
        let decoded = SmokeRecord::decode(&mut reader)?;
        reader.finish()?;
        if decoded != record {
            return Err("codec round-trip mismatch".into());
        }
        black_box(&decoded);

        // 2. Raw seal_blake3_frame + verify_blake3_frame round-trip.
        let raw_sealed = seal_blake3_frame(magic, &record.payload);
        let verified = verify_blake3_frame(&raw_sealed, magic, CODEC_PAYLOAD_LEN)?;
        if verified.len() != CODEC_PAYLOAD_LEN {
            return Err("raw sealed frame length mismatch".into());
        }
        black_box(verified);

        ops += 2;
    }

    Ok(ops)
}

pub(super) fn run_volume(
    _branch_frame_format: &contracts::branch::BranchFrameFormatSource,
) -> Result<u64> {
    let dir = tempfile::tempdir()?;
    let store = open_temp_store(dir.path(), "volume-metrics.img", 16 << 20)?;
    let mut rng = DeterministicRng::new(VOLUME_SEED);
    let value_template = rng.fill_bytes(VOLUME_VALUE_LEN);
    let timeout = Duration::from_secs(5);
    let mut ops = 0u64;

    let mut keys: Vec<Vec<u8>> = Vec::with_capacity(VOLUME_BATCHES * VOLUME_OPS_PER_BATCH);
    for batch in 0..VOLUME_BATCHES {
        let start_idx = keys.len();
        for j in 0..VOLUME_OPS_PER_BATCH {
            let id = batch * VOLUME_OPS_PER_BATCH + j;
            keys.push(format!("ci/vol/{id:08}").into_bytes());
        }
        let kv_ops: Vec<KvOp<'_>> = keys[start_idx..]
            .iter()
            .map(|k| KvOp::Put(k.as_slice(), value_template.as_slice()))
            .collect();
        store.commit_kv_ops(&kv_ops, timeout)?;
        ops += kv_ops.len() as u64;
    }

    let snap = store.snapshot()?;
    for key in &keys {
        let len = snap.get_with(key, |val| Ok(val.len()))?;
        if len != Some(VOLUME_VALUE_LEN) {
            return Err("volume snapshot get_with value length mismatch".into());
        }
        black_box(len);
        ops += 1;
    }

    Ok(ops)
}
