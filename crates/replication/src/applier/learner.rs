//! Transfer a pinned logical cut. The receiver builds pages on its own devices.
use super::*;
use contracts::replication::{CheckpointPage, CheckpointRequest, Member};
use std::io::{BufReader, Read, Seek, Write};

pub const PROOF_KEY: &[u8] = b"\x80replication/learner-proof";
const PAGE: usize = 128 * 1024;

pub(crate) struct Transfer {
    export: Option<volume::Export>,
    learner: Member,
    last: CheckpointPage,
    pub(crate) expires: std::time::Duration,
}

impl ReplicaApplier {
    pub(super) fn require_proof(&self, active: &Configuration) -> Result<()> {
        if !active.learners.contains_key(&self.replica) {
            return Ok(());
        }
        let expected = crate::state::Installed::new(active.clone())?.id();
        if self
            .state
            .store()
            .get(PROOF_KEY)?
            .is_some_and(|raw| raw.as_ref() == expected)
        {
            return Ok(());
        }
        Err(Error::conflict(
            "learner body verification in progress; retry",
        ))
    }

    pub(super) fn prove_snapshot(&self) -> Result<()> {
        let Some(active) = self.state.configuration()? else {
            return Ok(());
        };
        if self.require_proof(&active).is_ok() {
            return Ok(());
        }
        let next = active.joint_configuration()?;
        let held = self.runtime.verify_stored(&next)?;
        let _apply = self.log.apply_lock.lock();
        held.validate()?;
        if self.state.configuration()?.as_ref() != Some(&active) {
            return Err(Error::conflict("learner changed during verification"));
        }
        let id = crate::state::Installed::new(active)?.id();
        self.state
            .store()
            .transaction_wait(crate::WRITE_WAIT, |tx| tx.put(PROOF_KEY, &id))
    }

    pub(super) fn transfer(&self, req: CheckpointRequest) -> Result<CheckpointPage> {
        if req.group != self.group || req.learner.replica == self.replica {
            return Err(Error::conflict("wrong checkpoint participant"));
        }
        let leader = self
            .coordinator_ref()
            .ok_or_else(|| Error::conflict("checkpoint requires the elected leader"))?;
        let term = leader.begin_batch()?;
        let cfg = leader.configuration();
        if term != req.term || cfg.store(req.learner.replica) != Some(req.learner.store) {
            return Err(Error::conflict("unknown checkpoint requester"));
        }
        let order = (req.page == 0).then(|| leader.order_batch()).transpose()?;
        let mut active = leader
            .transfer
            .try_lock()
            .ok_or_else(|| Error::conflict("checkpoint in progress"))?;
        if let Some(cut) = active.as_mut() {
            if cut.expires <= leader.checkpoint_time() {
                active.take();
            } else if cut.learner == req.learner
                // A whole cut is only replayed while it is still the newest.
                && (req.page > 0
                    || !cut.last.complete
                    || cut.last.cursor.order == leader.committed_order())
                && cut.last.page == req.page
                && cut.last.membership == *cfg
                && cut.last.term == term
                && (req.page == 0 || req.generation == cut.last.generation)
            {
                leader.begin_batch()?;
                cut.expires = leader.checkpoint_deadline();
                return Ok(cut.last.clone());
            }
        }
        let (mut export, cursor) = if req.page == 0 {
            active.take();
            // A freshly elected leader may need a lagging voter's help to
            // replicate its barrier. Only export the projected committed cut.
            let order = self.applied_order();
            let last = LogCursor::new(
                self.log
                    .term_at(order)?
                    .ok_or_else(|| Error::conflict("missing checkpoint term"))?,
                order,
            );
            if order != leader.committed_order()
                || leader.configuration() != cfg
                || self.state.configuration()?.as_ref() != Some(cfg.as_ref())
            {
                return Err(Error::conflict("unsettled checkpoint source"));
            }
            (self.runtime.checkpoint_view(last)?.export(None)?, last)
        } else {
            let cut = active
                .as_mut()
                .filter(|cut| {
                    cut.learner == req.learner
                        && cut.last.page.checked_add(1) == Some(req.page)
                        && cut.last.membership == *cfg
                        && cut.last.term == term
                        && cut.last.generation == req.generation
                })
                .ok_or_else(|| Error::conflict("checkpoint cut changed"))?;
            (
                cut.export
                    .take()
                    .ok_or_else(|| Error::conflict("checkpoint already complete"))?,
                cut.last.cursor,
            )
        };
        drop(order);
        let mut bytes = Vec::with_capacity(PAGE);
        let mut complete = false;
        while bytes.len() < PAGE {
            let Some(row) = export.next_row()? else {
                complete = true;
                break;
            };
            if CheckpointRows::local(row.key()) || row.key() == PROOF_KEY {
                continue;
            }
            bytes.extend_from_slice(&(row.key().len() as u32).to_be_bytes());
            bytes.extend_from_slice(&(row.value().len() as u32).to_be_bytes());
            bytes.extend_from_slice(row.key());
            bytes.extend_from_slice(row.value());
        }
        leader.begin_batch()?;
        let reply = CheckpointPage {
            source: self.state.member(self.replica),
            term,
            generation: export.generation(),
            page: req.page,
            cursor,
            membership: cfg.as_ref().clone(),
            complete,
            digest: *blake3::hash(&bytes).as_bytes(),
            rows: bytes.into(),
        };
        *active = Some(Transfer {
            learner: req.learner,
            export: (!complete).then_some(export),
            last: reply.clone(),
            expires: leader.checkpoint_deadline(),
        });
        Ok(reply)
    }

    /// Replace the replicated prefix and retain the receiver’s own authority metadata.
    pub fn install_snapshot(
        &self,
        peer: &dyn QuorumReplica,
        term: AuthorityTerm,
    ) -> Result<LogCursor> {
        term.validate()?;
        let previous = self.state.configuration()?;
        let known = match &previous {
            Some(config) => self.follows(config, peer.replica_id())?,
            None => false,
        };
        if !known && !self.bootstrap.contains(&peer.replica_id()) {
            return Err(Error::conflict("unknown checkpoint source"));
        }
        let learner = self.state.member(self.replica);
        let mut req = CheckpointRequest {
            group: self.group,
            learner,
            term,
            generation: 0,
            page: 0,
        };
        let mut file = self.log.archive().checkpoint_file()?;
        let mut checksum = blake3::Hasher::new();
        let mut expected = None;
        let mut length = 0u64;
        let (cursor, membership) = loop {
            let page = match peer.checkpoint_page(req) {
                Err(err)
                    if matches!(
                        err.kind(),
                        model::ErrorKind::Io
                            | model::ErrorKind::OutcomeUnknown
                            | model::ErrorKind::Backend
                    ) =>
                {
                    peer.checkpoint_page(req)?
                }
                result => result?,
            };
            page.membership.validate()?;
            if page.source.replica != peer.replica_id()
                || page.membership.store(page.source.replica) != Some(page.source.store)
                || !page.membership.is_voter(page.source.replica)
                || page.membership.disks.get(&learner.replica) != Some(&self.disks)
                || page.membership.store(learner.replica) != Some(learner.store)
                || (previous.is_none() && !page.membership.learners.contains_key(&learner.replica))
                || page.term != term
                || page.cursor.term == AuthorityTerm::ZERO
                || page.cursor.term > term
                || page.cursor.order < page.membership.order
                || page.page != req.page
                || page.rows.len()
                    > PAGE + 8 + volume::tree::MAX_KEY_BYTES + volume::tree::MAX_VALUE_BYTES
                || (!page.complete && page.rows.is_empty())
                || page.digest != *blake3::hash(&page.rows).as_bytes()
            {
                return Err(Error::corruption("invalid checkpoint page"));
            }
            let cut = (page.cursor, &page.membership, page.generation);
            let held = expected
                .get_or_insert_with(|| (page.cursor, page.membership.clone(), page.generation));
            if (held.0, &held.1, held.2) != cut {
                return Err(Error::conflict("checkpoint changed during transfer"));
            }
            checksum.update(&page.rows);
            file.write_all(&page.rows)?;
            length = length
                .checked_add(page.rows.len() as u64)
                .ok_or_else(|| Error::corruption("checkpoint size overflow"))?;
            if page.complete {
                break (page.cursor, page.membership);
            }
            req.generation = page.generation;
            req.page += 1;
        };
        file.rewind()?;
        let mut rows = CheckpointRows {
            reader: BufReader::new(file),
            remaining: length,
            checksum: blake3::Hasher::new(),
            expected: checksum.finalize(),
            membership: Some(membership),
        };
        let mut matched = self.log.apply_lock.lock();
        if self.current_term()? > term
            || self.state.configuration()? != previous
            || cursor.order <= self.log.committed_floor()?
        {
            return Err(Error::conflict("member advanced during transfer"));
        }
        let meta = self.state.bind_leader(term, peer.replica_id())?;
        self.runtime
            .lane()
            .send(crate::lane::Event::Observe(term, meta.voted_for))?;
        self.runtime.install_checkpoint(cursor, &mut rows)?;
        *matched = Default::default();
        self.runtime.restore_checkpoint()?;
        self.log.archive().anchor(cursor.order)?;
        drop(matched);
        self.prove_snapshot()?;
        Ok(cursor)
    }
}

pub struct CheckpointRows {
    reader: BufReader<std::fs::File>,
    remaining: u64,
    checksum: blake3::Hasher,
    expected: blake3::Hash,
    membership: Option<Configuration>,
}
impl CheckpointRows {
    pub fn local(key: &[u8]) -> bool {
        key == crate::META_KEY
            || contracts::ops::is_local_telemetry(key)
            || key == b"\x80pool/format"
            || key == b"\x80pool/shared-approval-instance"
            || key == b"\x80pool/microstore/shard/v1/self"
            || key.starts_with(b"\x80volume/shard-")
            || key.starts_with(b"\x80slab/")
            || key.starts_with(b"\x80pool/files-move/")
    }

    pub fn next_row(&mut self) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        if self.remaining == 0 {
            if self.membership.is_some() || self.expected != self.checksum.finalize() {
                return Err(Error::corruption("checkpoint contents changed"));
            }
            return Ok(None);
        }
        let mut header = [0; 8];
        self.reader.read_exact(&mut header)?;
        let k = model::binary::read_u32_be(&header[..4])? as usize;
        let v = model::binary::read_u32_be(&header[4..])? as usize;
        if k > volume::tree::MAX_KEY_BYTES || v > volume::tree::MAX_VALUE_BYTES {
            return Err(Error::corruption("checkpoint row exceeds tree limits"));
        }
        self.remaining = self
            .remaining
            .checked_sub((8 + k + v) as u64)
            .ok_or_else(|| Error::corruption("partial checkpoint row"))?;
        let (mut key, mut value) = (vec![0; k], vec![0; v]);
        self.reader.read_exact(&mut key)?;
        self.reader.read_exact(&mut value)?;
        self.checksum.update(&header).update(&key).update(&value);
        if key == PROOF_KEY {
            return Err(Error::corruption("checkpoint contains local proof"));
        }
        if key == Configuration::KEY
            && self.membership.take() != Some(Configuration::decode(&value)?)
        {
            return Err(Error::corruption("different checkpoint configuration"));
        }
        Ok(Some((key, value)))
    }
}
