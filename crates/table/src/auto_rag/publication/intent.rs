//! Fixed-size digests bind a bounded intent to a preflighted row plan and index.
use super::*;
use contracts::{auto_rag::MAX_AUTO_RAG_ID_BYTES, validation::MAX_OBJECT_KEY_BYTES};
use model::binary::{BinaryReader, BinaryWriter, Endian, seal_blake3_frame, verify_blake3_frame};

#[derive(Debug, PartialEq)]
pub(crate) struct Intent {
    pub(crate) policy: String,
    pub(super) bucket: String,
    pub(super) key: String,
    pub(crate) generation: u64,
    pub(super) repair: bool,
    pub(super) table: TableId,
    pub(super) expected: TargetRevision,
    pub(super) next: TargetRevision,
    pub(super) prior: [u8; 32],
    pub(super) policy_revision: [u8; 32],
    pub(super) plan: [u8; 32],
    pub(super) index: Option<[u8; 32]>,
    pub(super) indexed: u64,
    pub(super) skipped: u64,
    pub(super) timestamp: u64,
}

impl Intent {
    pub(super) fn object(&self) -> [u8; 32] {
        object_id(&self.bucket, &self.key)
    }
    pub(super) fn intent_key(&self) -> Vec<u8> {
        [
            pending_prefix().as_slice(),
            &self.table.0.to_be_bytes(),
            &self.object(),
        ]
        .concat()
    }
    pub(super) fn candidate(&self) -> Vec<u8> {
        [AUTO_RAG_PUBLICATION_PREFIX, b"candidate/", &self.next.0].concat()
    }
    pub(super) fn index_key(&self) -> Vec<u8> {
        idx_key_for_generation(&self.policy, self.generation, &self.bucket, &self.key)
    }
    pub(crate) fn encode(&self) -> Result<Vec<u8>> {
        let mut w = BinaryWriter::with_capacity(320);
        w.write_str_u16(&self.policy, MAX_AUTO_RAG_ID_BYTES, "policy", Endian::Big)?;
        w.write_str_u16(&self.bucket, MAX_OBJECT_KEY_BYTES, "bucket", Endian::Big)?;
        w.write_str_u16(&self.key, MAX_OBJECT_KEY_BYTES, "key", Endian::Big)?;
        for n in [
            self.generation,
            self.table.0,
            self.indexed,
            self.skipped,
            self.timestamp,
        ] {
            w.write_u64_be(n);
        }
        for bytes in [
            self.expected.0,
            self.next.0,
            self.prior,
            self.policy_revision,
            self.plan,
        ] {
            w.write_bytes(&bytes);
        }
        w.write_u8(u8::from(self.repair));
        if let Some(hash) = self.index {
            w.write_bytes(&hash);
        }
        Ok(seal_blake3_frame(AUTO_RAG_PUBLICATION_PREFIX, w.as_bytes()))
    }
    pub(crate) fn decode(bytes: &[u8]) -> Result<Self> {
        let body = verify_blake3_frame(bytes, AUTO_RAG_PUBLICATION_PREFIX, 206)?;
        let mut r = BinaryReader::new(body, "Auto-RAG publication");
        let intent = Self {
            policy: r
                .read_str_u16(MAX_AUTO_RAG_ID_BYTES, "policy", Endian::Big)?
                .to_owned(),
            bucket: r
                .read_str_u16(MAX_OBJECT_KEY_BYTES, "bucket", Endian::Big)?
                .to_owned(),
            key: r
                .read_str_u16(MAX_OBJECT_KEY_BYTES, "key", Endian::Big)?
                .to_owned(),
            generation: r.read_u64_be()?,
            table: TableId(r.read_u64_be()?),
            indexed: r.read_u64_be()?,
            skipped: r.read_u64_be()?,
            timestamp: r.read_u64_be()?,
            expected: TargetRevision(r.read_bytes()?),
            next: TargetRevision(r.read_bytes()?),
            prior: r.read_bytes()?,
            policy_revision: r.read_bytes()?,
            plan: r.read_bytes()?,
            repair: match r.read_u8()? {
                0 => false,
                1 => true,
                _ => return Err(Error::corruption("invalid publication mode")),
            },
            index: if r.is_empty() {
                None
            } else {
                Some(r.read_bytes()?)
            },
        };
        r.finish()?;
        Ok(intent)
    }
}
