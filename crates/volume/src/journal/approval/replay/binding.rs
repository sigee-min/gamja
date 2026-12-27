//! Each approval carries its issuing position and the immutable payload digest.
use super::{BARRIER, Decision};
use crate::{Error, Result};

const BINDING: usize = 16 + 8 + 8 + 4 + 1 + 32;

impl<'a> Decision<'a> {
    pub fn bind(
        descriptor: &[u8],
        payload: &[u8],
        lane: [u8; 16],
        serial: u64,
        term: u64,
        participant: u32,
    ) -> Result<Vec<u8>> {
        let mut bytes = Vec::with_capacity(descriptor.len() + BINDING);
        bytes.extend_from_slice(descriptor);
        Self::bind_record(&mut bytes, payload, lane, serial, term, participant)?;
        Ok(bytes)
    }

    /// Append the same binding to caller-owned decision scratch.
    pub fn bind_record(
        bytes: &mut Vec<u8>,
        payload: &[u8],
        lane: [u8; 16],
        serial: u64,
        term: u64,
        participant: u32,
    ) -> Result<()> {
        if lane == [0; 16] || serial == 0 || term == 0 {
            return Err(Error::conflict("invalid decision identity"));
        }
        let barrier = bytes.as_slice() == BARRIER;
        bytes.extend_from_slice(&lane);
        bytes.extend_from_slice(&serial.to_be_bytes());
        bytes.extend_from_slice(&term.to_be_bytes());
        bytes.extend_from_slice(&participant.to_be_bytes());
        bytes.push(u8::from(barrier));
        bytes.extend_from_slice(blake3::hash(payload).as_bytes());
        Ok(())
    }

    pub fn barrier(lane: [u8; 16], sequence: u64, term: u64) -> Result<Vec<u8>> {
        Self::bind(BARRIER, &[], lane, sequence, term, 0)
    }

    pub fn descriptor_bytes(mutation: &'a [u8]) -> Result<&'a [u8]> {
        mutation
            .split_last_chunk::<BINDING>()
            .map(|(descriptor, _)| descriptor)
            .filter(|descriptor| !descriptor.is_empty())
            .ok_or_else(|| Error::corruption("invalid approval descriptor"))
    }

    pub fn descriptor(&self) -> Result<&'a [u8]> {
        Self::descriptor_bytes(self.mutation)
    }

    pub(super) fn identity(&self) -> Result<[u8; 32]> {
        let descriptor = self.descriptor()?;
        let binding = &self.mutation[descriptor.len()..];
        let barrier = contracts::storage::decode_shard_route(descriptor)
            .map_or(descriptor, |(_, inner)| inner)
            == BARRIER;
        if binding[..16] == [0; 16]
            || binding[16..24] == [0; 8]
            || binding[24..32] != self.term.to_be_bytes()
            || binding[36] != u8::from(barrier)
            || (barrier && binding[32..36] != [0; 4])
        {
            return Err(Error::conflict("inconsistent decision binding"));
        }
        Ok(*blake3::hash(&binding[..37]).as_bytes())
    }

    pub(super) fn verify_record(&self, hash: [u8; 32]) -> Result<()> {
        if !self.mutation.ends_with(&hash) {
            return Err(Error::conflict("approval payload binding"));
        }
        Ok(())
    }
}
