//! Completed responses in FIFO order, with one byte ledger for live and restored entries.
use bytes::Bytes;
use std::{collections::VecDeque, net::IpAddr};

pub(crate) const MAX_REPLAY_ENTRIES: usize = 128;

pub(crate) struct Replay {
    pub(crate) peer: IpAddr,
    pub(crate) digest: [u8; 32],
    pub(crate) response: Bytes,
}

pub(crate) struct ReplayLog {
    entries: VecDeque<Replay>,
    bytes: usize,
    max_bytes: usize,
}

impl ReplayLog {
    pub(crate) fn new(max_bytes: usize) -> Self {
        Self {
            entries: VecDeque::new(),
            bytes: 0,
            max_bytes,
        }
    }

    pub(crate) fn entries(&self) -> &VecDeque<Replay> {
        &self.entries
    }

    pub(crate) fn bytes(&self) -> usize {
        self.bytes
    }

    fn can_append(&self, bytes: usize) -> bool {
        self.entries.len() < MAX_REPLAY_ENTRIES && bytes <= self.max_bytes - self.bytes
    }

    fn append(&mut self, peer: IpAddr, digest: [u8; 32], response: Bytes) {
        self.bytes += response.len();
        self.entries.push_back(Replay {
            peer,
            digest,
            response,
        });
    }

    /// A handoff must restore the entire log and must never discard a serialized reply.
    pub(crate) fn restore(&mut self, peer: IpAddr, digest: [u8; 32], response: &[u8]) -> bool {
        if !self.can_append(response.len()) {
            return false;
        }
        self.append(peer, digest, Bytes::copy_from_slice(response));
        true
    }

    pub(crate) fn remember(&mut self, peer: IpAddr, digest: [u8; 32], response: Bytes) {
        // A reply that cannot fit in an empty log must not evict replayable writes.
        if response.len() > self.max_bytes {
            return;
        }
        while !self.can_append(response.len()) {
            let Some(entry) = self.entries.pop_front() else {
                return;
            };
            self.bytes -= entry.response.len();
        }
        self.append(peer, digest, response);
    }
}

