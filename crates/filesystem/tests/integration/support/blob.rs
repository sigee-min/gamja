#![allow(clippy::disallowed_methods)]
use ::model::{ChunkId, DatasetId, Error, OperationDecision, OperationId, PreparedReceipt, Result};
use contracts::BlobPort;
use std::{
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
};

pub struct TestBlob(PathBuf);
impl TestBlob {
    pub fn new(root: &Path) -> Self {
        Self::create(root.join("blobs"))
    }
    pub fn create(dir: impl AsRef<Path>) -> Self {
        let p = dir.as_ref().to_path_buf();
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
    fn path(&self, d: DatasetId, o: OperationId) -> PathBuf {
        self.0.join(format!("{}_{}.bin", d.0, o.0))
    }
    fn put(&self, p: &Path, b: &[u8]) -> Result<()> {
        let tmp = p.with_extension("tmp");
        let mut f = fs::File::create(&tmp)?;
        f.write_all(b)?;
        f.sync_all()?;
        fs::rename(tmp, p)?;
        Ok(())
    }
    #[allow(dead_code, clippy::disallowed_methods)]
    pub fn corrupt_first_slice(&self) {
        let p = fs::read_dir(&self.0)
            .unwrap()
            .filter_map(|e| e.ok().map(|e| e.path()))
            .find(|p| {
                p.extension().is_some_and(|e| e == "bin") && fs::metadata(p).unwrap().len() > 33
            })
            .expect("stored blob");
        let mut b = fs::read(&p).unwrap();
        *b.last_mut().unwrap() ^= 1;
        fs::write(p, b).unwrap();
    }
}
#[allow(clippy::disallowed_methods)]
impl contracts::storage::ImmutableReferences for TestBlob {
    fn publish(
        &self,
        _: &dyn contracts::storage::Transaction,
        receipt: &PreparedReceipt,
    ) -> Result<()> {
        self.read_range(receipt, 0, 0, &mut std::io::sink())
    }
    fn cancel(
        &self,
        _: &dyn contracts::storage::Transaction,
        dataset_id: DatasetId,
        operation_id: OperationId,
    ) -> Result<()> {
        self.apply_decision(&OperationDecision::Aborted(model::UploadRequest {
            dataset_id,
            operation_id,
            key: "block".into(),
            expected_generation: 0,
        }))
    }
}
impl BlobPort for TestBlob {
    fn prepare_with_size(
        &self,
        d: DatasetId,
        o: OperationId,
        input: &mut dyn Read,
    ) -> Result<contracts::PreparedBlob> {
        let mut data = Vec::new();
        input.read_to_end(&mut data)?;
        let (h, len, p) = (
            ChunkId::from_bytes(&data),
            data.len() as u64,
            self.path(d, o),
        );
        if let Ok(ex) = fs::read(&p) {
            if ex.len() < 33 || ex[0] == 2 || ex[1..33] != h.0 || (ex.len() - 33) as u64 != len {
                return Err(Error::Conflict("prepare".into()));
            }
            return Ok(contracts::PreparedBlob {
                receipt: PreparedReceipt {
                    dataset_id: d,
                    operation_id: o,
                    content_hash: h,
                    logical_bytes: len,
                },
                stored_bytes: len,
            });
        }
        let mut raw = Vec::with_capacity(33 + data.len());
        raw.push(0);
        raw.extend_from_slice(&h.0);
        raw.extend_from_slice(&data);
        self.put(&p, &raw)?;
        Ok(contracts::PreparedBlob {
            receipt: PreparedReceipt {
                dataset_id: d,
                operation_id: o,
                content_hash: h,
                logical_bytes: len,
            },
            stored_bytes: len,
        })
    }
    fn read_range(
        &self,
        r: &PreparedReceipt,
        off: u64,
        len: u64,
        out: &mut dyn Write,
    ) -> Result<()> {
        let raw = fs::read(self.path(r.dataset_id, r.operation_id)).map_err(|_| Error::NotFound)?;
        if raw.is_empty() || raw[0] == 2 {
            return Err(Error::NotFound);
        }
        if raw.len() < 33
            || raw[1..33] != r.content_hash.0
            || (raw.len() - 33) as u64 != r.logical_bytes
        {
            return Err(Error::Corruption("receipt".into()));
        }
        let payload = &raw[33..];
        if ChunkId::from_bytes(payload) != r.content_hash {
            return Err(Error::Corruption("corrupted".into()));
        }
        let end = off
            .checked_add(len)
            .ok_or(Error::InvalidArgument("overflow".into()))?;
        if end > r.logical_bytes {
            return Err(Error::InvalidArgument("oob".into()));
        }
        out.write_all(&payload[off as usize..end as usize])?;
        Ok(())
    }
    fn apply_decision(&self, decision: &OperationDecision) -> Result<()> {
        match decision {
            OperationDecision::Pending(_) => Ok(()),
            OperationDecision::Committed(obj) => {
                let p = self.path(obj.dataset_id, obj.receipt.operation_id);
                let mut raw = fs::read(&p).map_err(|_| Error::NotFound)?;
                if raw.len() < 33
                    || raw[0] == 2
                    || raw[1..33] != obj.receipt.content_hash.0
                    || (raw.len() - 33) as u64 != obj.receipt.logical_bytes
                {
                    return Err(Error::Conflict("commit".into()));
                }
                raw[0] = 1;
                self.put(&p, &raw)
            }
            OperationDecision::Aborted(req) => {
                let p = self.path(req.dataset_id, req.operation_id);
                if let Ok(raw) = fs::read(&p)
                    && raw.first() == Some(&1)
                {
                    return Err(Error::Conflict("committed".into()));
                }
                self.put(&p, &[2])
            }
        }
    }
}
