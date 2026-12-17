use crate::wire::*;
use std::{collections::BTreeSet, time::Duration};

pub(super) fn validate_limits(clients: usize, states: usize, lease: Duration) -> Result<()> {
    if clients == 0 || clients > 1024 || states == 0 || states > 8192 || lease.is_zero() {
        Err(NfsError(INVAL))
    } else {
        Ok(())
    }
}

pub(super) fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|_| NfsError(SERVERFAULT))?;
    if bytes.iter().all(|b| *b == 0) {
        return Err(NfsError(RESOURCE));
    }
    Ok(bytes)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Control {
    pub(super) export: [u8; 16],
    pub(super) secret: [u8; 32],
    pub(super) epoch: u32,
    pub(super) sequence: u64,
    pub(super) owner: [u8; 16],
    pub(super) frozen: Option<[u8; 16]>,
    pub(super) identities: BTreeSet<[u8; 32]>,
}

impl Control {
    pub(super) fn encode(&self) -> Result<Vec<u8>> {
        if self.identities.len() > 2048 {
            return Err(NfsError(RESOURCE));
        }
        let mut out = Encoder::default();
        out.fixed(model::binary::Magic::NfsControlV2.as_bytes());
        out.fixed(&self.export);
        out.fixed(&self.secret);
        out.u32(self.epoch);
        out.u64(self.sequence);
        out.fixed(&self.owner);
        out.bool(self.frozen.is_some());
        out.fixed(&self.frozen.unwrap_or([0; 16]));
        let identity_count =
            u32::try_from(self.identities.len()).map_err(|_| NfsError(RESOURCE))?;
        out.u32(identity_count);
        for identity in &self.identities {
            out.fixed(identity);
        }
        let sum = blake3::hash(&out.bytes);
        out.fixed(sum.as_bytes());
        Ok(out.bytes)
    }

    pub(super) fn decode(bytes: &[u8], export: [u8; 16]) -> Result<Self> {
        if bytes.len() < 32
            || bytes.len() > 128 + 2048 * 32 + 256
            || blake3::hash(&bytes[..bytes.len() - 32]).as_bytes() != &bytes[bytes.len() - 32..]
        {
            return Err(NfsError(SERVERFAULT));
        }
        let mut input = Decoder::new(&bytes[..bytes.len() - 32]);
        let magic = input.fixed(8)?;
        if magic != model::binary::Magic::NfsControlV2.as_bytes() {
            return Err(NfsError(SERVERFAULT));
        }
        if input.fixed(16)? != export {
            return Err(NfsError(SERVERFAULT));
        }
        let secret = input.array()?;
        let epoch = input.u32()?;
        let sequence = input.u64()?;
        let owner = input.array()?;
        let present = input.bool()?;
        let token = input.array()?;
        if !present && token != [0; 16] {
            return Err(NfsError(SERVERFAULT));
        }
        let frozen = if present { Some(token) } else { None };
        let count = input.u32()? as usize;
        if count > 2048 || count.checked_mul(32).is_none_or(|n| n > input.remaining()) {
            return Err(NfsError(SERVERFAULT));
        }
        let mut identities = BTreeSet::new();
        for _ in 0..count {
            if !identities.insert(input.array()?) {
                return Err(NfsError(SERVERFAULT));
            }
        }
        input.finish()?;
        Ok(Self {
            export,
            secret,
            epoch,
            sequence,
            owner,
            frozen,
            identities,
        })
    }
}

