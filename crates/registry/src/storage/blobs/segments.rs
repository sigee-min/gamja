//! An approval journal PUT is bounded by MAX_BUFFERED_PUT_BYTES. On owners
//! without durable reference cloning, write full segments then a final root.
//! The reservation covers the entire nonce prefix before the first write.
use super::*;
use contracts::{ObjectService, shard::ReadBody};
use sha2::{Digest, Sha256};
use std::{
    io::{self, Write},
    sync::Arc,
};

impl Stage {
    pub(super) fn segmented(&self) -> bool {
        self.size > self.segment_bytes
    }
    pub(super) fn root_size(&self) -> u64 {
        if self.size == 0 {
            0
        } else {
            (self.size - 1) % self.segment_bytes + 1
        }
    }
    fn part(&self, n: u64) -> String {
        format!("{}/s{n:016}", self.key())
    }
    fn row(&self, n: u64) -> String {
        format!("segments-{}/{n:016}", self.nonce)
    }

    pub(crate) fn materialize(&self, state: &State, sources: &[ObjectInfo]) -> Result<ObjectInfo> {
        if !sources.is_empty()
            && !self.segmented()
            && let Some(cap) = state
                .objects
                .durable_cloning()
                .filter(|c| c.max_bytes() >= self.size)
        {
            self.require_pending(state)?;
            let target = self.key();
            let metadata = self.digest.as_bytes();
            return Ok(if let [one] = sources {
                cap.clone_object(
                    cap.domain_id(),
                    one,
                    &target,
                    ObjectCondition::Missing,
                    metadata,
                )?
            } else {
                cap.compose_objects(
                    cap.domain_id(),
                    sources,
                    &target,
                    ObjectCondition::Missing,
                    metadata,
                )?
            });
        }
        self.copy_sources(state, sources)
    }
    pub(super) fn copy_sources(&self, state: &State, sources: &[ObjectInfo]) -> Result<ObjectInfo> {
        self.copy(state, |writer| {
            for source in sources {
                // Return the source read lock before flushing a destination segment.
                let mut buf = Vec::new();
                let mut offset = 0;
                while offset < source.size {
                    let n = (source.size - offset).min(contracts::MAX_BUFFERED_PUT_BYTES as u64);
                    buf.clear();
                    state.objects.get_range(source, offset, n, &mut buf)?;
                    if buf.len() as u64 != n {
                        return Err(Error::unknown());
                    }
                    writer.write_all(&buf)?;
                    offset += n;
                }
            }
            Ok(())
        })
    }
    pub(super) fn copy(
        &self,
        state: &State,
        produce: impl FnOnce(&mut dyn Write) -> Result<()>,
    ) -> Result<ObjectInfo> {
        if self.segment_bytes > contracts::MAX_BUFFERED_PUT_BYTES as u64 {
            return Err(Error::busy());
        }
        let cap = self.segment_bytes as usize;
        let _memory = if self.segmented() {
            state
                .config
                .memory_reserve
                .as_ref()
                .map(|reserve| reserve(cap * 2))
                .transpose()?
        } else {
            None
        };
        let mut sink = Sink {
            stage: self,
            state,
            hash: Sha256::new(),
            next: 0,
            buffer: Vec::with_capacity(cap),
        };
        produce(&mut sink)?;
        if sink.next * self.segment_bytes + sink.buffer.len() as u64 != self.size
            || model::hex::encode(&sink.hash.finalize()) != wire::digest_hex(&self.digest)
        {
            return Err(Error::new(
                400,
                "DIGEST_INVALID",
                "private copy size or digest mismatch",
            ));
        }
        self.require_pending(state)?;
        Ok(state
            .objects
            .put_object_bytes(
                state.config.dataset,
                &self.key(),
                &sink.buffer,
                ObjectCondition::Missing,
                self.digest.as_bytes(),
            )?
            .into_info())
    }
}

struct Sink<'a> {
    state: &'a State,
    stage: &'a Stage,
    hash: Sha256,
    next: u64,
    buffer: Vec<u8>,
}
impl Sink<'_> {
    fn segment(&mut self) -> Result<()> {
        let s = self.stage;
        s.require_pending(self.state)?;
        let k = s.part(self.next);
        let info = self
            .state
            .objects
            .put_object_bytes(
                self.state.config.dataset,
                &k,
                &self.buffer,
                ObjectCondition::Missing,
                s.digest.as_bytes(),
            )?
            .into_info();
        if info.key != k || info.dataset_id.0 != s.dataset || info.size != s.segment_bytes {
            return Err(Error::unknown());
        }
        let rev = ChunkId::from_bytes(&encoded(&Obligation::Pending(s.clone()))?);
        self.state.tables.transact_upload(vec![
            Action::ConditionCheck {
                table_id: self.state.tables.uploads()?,
                key: upload_key(&s.entry()),
                condition: rev_cond(rev),
            },
            put(self.state, &s.row(self.next), &info.version.0, None)?,
        ])?;
        self.buffer.clear();
        self.next += 1;
        Ok(())
    }
}
impl Write for Sink<'_> {
    fn write(&mut self, src: &[u8]) -> io::Result<usize> {
        let width = self.stage.segment_bytes;
        if self.buffer.len() as u64 == width {
            if (self.next + 1) * width >= self.stage.size {
                return Err(io::Error::other("excess layer data"));
            }
            self.segment()
                .map_err(|err| io::Error::other(model::Error::from(err)))?;
        }
        let n = src.len().min(width as usize - self.buffer.len());
        self.hash.update(&src[..n]);
        self.buffer.extend_from_slice(&src[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(super) struct Segments {
    objects: Arc<dyn ObjectService>,
    tables: RegistryTables,
    stage: Stage,
    root: ObjectInfo,
}
impl Segments {
    pub(super) fn new(state: &State, stage: &Stage, root: ObjectInfo) -> Self {
        Self {
            objects: state.objects.clone(),
            tables: state.tables.clone(),
            stage: stage.clone(),
            root,
        }
    }
}
impl ReadBody for Segments {
    fn copy(
        self: Box<Self>,
        mut offset: u64,
        mut length: u64,
        out: &mut dyn Write,
    ) -> model::Result<()> {
        let s = &self.stage;
        if offset.checked_add(length).is_none_or(|end| end > s.size) {
            return Err(model::Error::InvalidArgument(
                "layer range exceeds size".into(),
            ));
        }
        while length > 0 {
            let i = offset / s.segment_bytes;
            let start = offset % s.segment_bytes;
            let n = length.min(s.segment_bytes - start);
            if (i + 1) * s.segment_bytes >= s.size {
                self.objects.get_range(&self.root, start, n, out)?;
            } else {
                let (version, _) = uploads::load_row::<[u8; 32]>(&self.tables, &s.row(i))?
                    .ok_or(model::Error::NotFound)?;
                let read = contracts::shard::read(
                    &self.objects,
                    contracts::shard::ReadRequest {
                        dataset: self.root.dataset_id,
                        key: &s.part(i),
                        expected_version: Some(ObjectVersion(version)),
                    },
                )?;
                read.body.copy(start, n, out)?;
            }
            offset += n;
            length -= n;
        }
        Ok(())
    }
}

pub(super) fn retire(state: &State, s: Stage) -> Result<()> {
    if !s.segmented() {
        return Ok(());
    }
    let prefix = format!("{}/s", s.key());
    loop {
        let page = state
            .objects
            .list_objects(state.config.dataset, &prefix, None, 32)?;
        if page.objects.is_empty() {
            return Ok(());
        }
        for info in page.objects {
            let n = info
                .key
                .strip_prefix(&prefix)
                .and_then(|x| x.parse().ok())
                .ok_or_else(Error::unknown)?;
            if s.part(n) != info.key || info.application_metadata != s.digest.as_bytes() {
                return Err(Error::unknown());
            }
            let row = s.row(n);
            if let Some((version, rev)) = load_upload_kv::<[u8; 32]>(state, &row)? {
                if version != info.version.0 {
                    return Err(Error::unknown());
                }
                uploads::delete_intent(state, &row, rev)?;
            }
            state.objects.delete_object(
                state.config.dataset,
                &info.key,
                ObjectCondition::Version(info.version),
            )?;
        }
    }
}
