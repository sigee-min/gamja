use super::*;
use contracts::table::TransactWriteAction;
use flate2::read::MultiGzDecoder;
use sha2::{Digest, Sha256};
use stack::spec::MAX_SPEC_BYTES;
use std::io::Read;
use transport::ext_rpc::stack::REQUEST_LIMIT;

const CHUNK: usize = 256 * 1024;
#[derive(Serialize, Deserialize)]
pub(super) struct Manifest {
    generation: u64,
    chunks: usize,
    sha256: [u8; 32],
}

impl Db<'_> {
    fn chunk(&self, generation: u64, n: usize) -> String {
        format!("{}{generation:020}/{n:02}", self.prefix("spec"))
    }
    pub(super) fn drop_spec(&self, h: &Header) -> Vec<TransactWriteAction> {
        let Some(m) = &h.spec else { return vec![] };
        (0..m.chunks)
            .map(|n| self.write(self.chunk(m.generation, n), None, None))
            .collect()
    }
    pub(super) fn replace_spec(
        &self,
        h: &mut Header,
        generation: u64,
        gz: &[u8],
    ) -> Result<Vec<TransactWriteAction>> {
        if gz.len() > REQUEST_LIMIT {
            return Err(StateError::SpecTooLarge {
                bytes: gz.len(),
                limit: REQUEST_LIMIT,
            });
        }
        let bytes = std::io::copy(
            &mut MultiGzDecoder::new(gz).take(MAX_SPEC_BYTES as u64 + 1),
            &mut std::io::sink(),
        )
        .map_err(storage)? as usize;
        if bytes > MAX_SPEC_BYTES {
            return Err(StateError::SpecTooLarge {
                bytes,
                limit: MAX_SPEC_BYTES,
            });
        }
        let mut actions = self.drop_spec(h);
        let chunks = gz.len().div_ceil(CHUNK);
        let limit = (contracts::table::MAX_TRANSACT_WRITE_ITEMS - 1 - actions.len()) * CHUNK;
        if gz.len() > limit {
            return Err(StateError::SpecTooLarge {
                bytes: gz.len(),
                limit,
            });
        }
        for (n, chunk) in gz.chunks(CHUNK).enumerate() {
            actions.push(self.write(self.chunk(generation, n), Some(chunk.to_vec()), None));
        }
        h.spec = Some(Manifest {
            generation,
            chunks,
            sha256: Sha256::digest(gz).into(),
        });
        Ok(actions)
    }
    pub(super) fn read_spec(&self, h: &Header) -> Result<Vec<u8>> {
        let Some(m) = &h.spec else { return Ok(vec![]) };
        let mut bytes = Vec::new();
        for n in 0..m.chunks {
            let chunk = self
                .get(&self.chunk(m.generation, n))?
                .ok_or_else(|| storage("missing spec chunk"))?;
            if n == 0 {
                bytes = chunk;
            } else {
                bytes.extend(chunk);
            }
        }
        if <[u8; 32]>::from(Sha256::digest(&bytes)) != m.sha256 {
            return Err(storage("spec checksum mismatch"));
        }
        Ok(bytes)
    }
}
