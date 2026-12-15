//! Explicit planned transfer, distinct from crash recovery. No serde/unbounded lengths.
use contracts::files::FileKind;
mod decode;
mod encode;

use super::{Control, ServingLifecycle, State, persistence::Persistence};
use crate::{filesystem::FileSystem, replay_log::ReplayLog, server::Config, wire::*};
use contracts::secret::REDACTED;
use decode::decode;
use encode::{Writer, serialize};
use model::crypto::ct_eq;
use std::{fmt, time::Instant};

#[derive(Clone, PartialEq, Eq)]
pub struct HandoffToken {
    pub export: [u8; 16],
    pub id: [u8; 16],
    pub digest: [u8; 32],
}

impl fmt::Debug for HandoffToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HandoffToken")
            .field("export", &self.export)
            .field("id", &REDACTED)
            .field("digest", &REDACTED)
            .finish()
    }
}
impl HandoffToken {
    pub fn encode(&self) -> [u8; 64] {
        let mut bytes = [0; 64];
        bytes[..16].copy_from_slice(&self.export);
        bytes[16..32].copy_from_slice(&self.id);
        bytes[32..].copy_from_slice(&self.digest);
        bytes
    }
    pub fn decode(bytes: &[u8]) -> std::io::Result<Self> {
        let invalid = || {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "handoff token must contain64 bytes",
            )
        };
        if bytes.len() != 64 {
            return Err(invalid());
        }
        let mut cursor = model::binary::ByteCursor::new(bytes);
        Ok(Self {
            export: cursor.read_bytes().map_err(|_| invalid())?,
            id: cursor.read_bytes().map_err(|_| invalid())?,
            digest: cursor.read_bytes().map_err(|_| invalid())?,
        })
    }
}
pub(super) struct Capture {
    pub(super) instant: Instant,
    pub(super) wall: u64,
}
struct Decoded {
    state: State,
    replays: ReplayLog,
    control: Vec<u8>,
}

impl State {
    pub(crate) fn freeze_snapshot(
        &mut self,
        replays: &ReplayLog,
        config: &Config,
    ) -> Result<HandoffToken> {
        if !self.io_clients.is_empty() {
            return Err(NfsError(DELAY));
        }
        self.next_expiry = None;
        match self.lifecycle {
            ServingLifecycle::Frozen { id, digest } => {
                let bytes = self
                    .persistence
                    .load_handoff(id)?
                    .ok_or(NfsError(SERVERFAULT))?;
                if digest != *blake3::hash(&bytes).as_bytes() {
                    return Err(NfsError(SERVERFAULT));
                }
                let current = self
                    .persistence
                    .load_control()?
                    .ok_or(NfsError(SERVERFAULT))?;
                if current != self.control().encode()? {
                    let control = Control::decode(&current, self.export)?;
                    if control.owner != self.owner_instance
                        || control.epoch != self.epoch
                        || control.frozen.is_some()
                        || control.sequence >= self.handoff_sequence
                    {
                        return Err(NfsError(STALE_CLIENTID));
                    }
                    self.persist()?;
                }
                return Ok(HandoffToken {
                    export: self.export,
                    id,
                    digest,
                });
            }
            ServingLifecycle::Fenced => return Err(NfsError(IO)),
            ServingLifecycle::Active => {}
        }
        let id = super::random()?;
        let sequence = self
            .handoff_sequence
            .checked_add(1)
            .ok_or(NfsError(RESOURCE))?;
        let mut control = self.control();
        control.sequence = sequence;
        control.frozen = Some(id);
        let control = control.encode()?;
        let capture = Capture {
            instant: Instant::now(),
            wall: wall()?,
        };
        let mut count = Writer::count();
        serialize(&mut count, self, replays, config, &capture, id, &control)?;
        let mut output = Writer::allocated(count.length + 32);
        serialize(&mut output, self, replays, config, &capture, id, &control)?;
        let mut bytes = output.into_bytes()?;
        let checksum = blake3::hash(&bytes);
        bytes.extend_from_slice(checksum.as_bytes());
        let digest = *blake3::hash(&bytes).as_bytes();
        self.persistence.save_handoff(id, &bytes)?;
        self.handoff_sequence = sequence;
        self.lifecycle = ServingLifecycle::Frozen { id, digest };
        self.persist()?;
        Ok(HandoffToken {
            export: self.export,
            id,
            digest,
        })
    }
    pub(crate) fn cancel_handoff(&mut self) -> Result<()> {
        self.next_expiry = None;
        let current = self
            .persistence
            .load_control()?
            .ok_or(NfsError(SERVERFAULT))?;
        let control = Control::decode(&current, self.export)?;
        if control.owner != self.owner_instance
            || control.epoch != self.epoch
            || !ct_eq(&control.secret, &self.secret)
        {
            return Err(NfsError(STALE_CLIENTID));
        }
        if let Some(id) = control.frozen
            && self.lifecycle.frozen_id() != Some(id)
        {
            return Err(NfsError(STALE_CLIENTID));
        }
        let stale_snapshot = self.lifecycle.frozen_id();
        self.handoff_sequence = control.sequence;
        self.lifecycle = ServingLifecycle::Active;
        self.persist()?;
        if let Some(id) = stale_snapshot {
            let _ = self.persistence.remove_handoff(id);
        }
        Ok(())
    }
    pub(crate) fn export_snapshot(&self, token: &HandoffToken) -> Result<bytes::Bytes> {
        if token.export != self.export || self.lifecycle.frozen_id() != Some(token.id) {
            return Err(NfsError(STALE_CLIENTID));
        }
        let bytes = self
            .persistence
            .load_handoff(token.id)?
            .ok_or(NfsError(NOENT))?;
        if blake3::hash(&bytes).as_bytes() != &token.digest {
            return Err(NfsError(SERVERFAULT));
        }
        Ok(bytes)
    }
    pub(crate) fn restore(
        persistence: Persistence,
        fs: &dyn FileSystem,
        config: &Config,
        token: &HandoffToken,
    ) -> Result<(Self, ReplayLog)> {
        let (current, incarnations) = persistence
            .load_control_with_incarnations()?
            .ok_or(NfsError(STALE_CLIENTID))?;
        let bytes = persistence.load_handoff(token.id)?.ok_or(NfsError(NOENT))?;
        let mut decoded = decode(persistence, fs.export_id(), config, token, &bytes)?;
        if current != decoded.control {
            return Err(NfsError(STALE_CLIENTID));
        }
        decoded.state.recovery_incarnations = incarnations;
        let mut opened = Vec::with_capacity(decoded.state.opens.len());
        for open in decoded.state.opens.values() {
            let attrs = match fs.getattr(open.inode) {
                Ok(attrs) => attrs,
                Err(error) => {
                    close_all(fs, &opened);
                    return Err(error);
                }
            };
            if attrs.generation != open.generation || attrs.kind != FileKind::File {
                close_all(fs, &opened);
                return Err(NfsError(STALE));
            }
            if let Err(error) = fs.open(open.inode) {
                close_all(fs, &opened);
                return Err(error);
            }
            opened.push(open.inode);
        }
        decoded.state.owner_instance = match super::random() {
            Ok(id) if id != decoded.state.owner_instance => id,
            Ok(_) => {
                close_all(fs, &opened);
                return Err(NfsError(RESOURCE));
            }
            Err(error) => {
                close_all(fs, &opened);
                return Err(error);
            }
        };
        decoded.state.lifecycle = ServingLifecycle::Active;
        if let Err(error) = decoded.state.persist() {
            close_all(fs, &opened);
            return Err(error);
        }
        let _ = decoded.state.persistence.remove_handoff(token.id);
        Ok((decoded.state, decoded.replays))
    }
    pub(crate) fn import(
        persistence: Persistence,
        export: [u8; 16],
        config: &Config,
        token: &HandoffToken,
        bytes: &[u8],
    ) -> Result<()> {
        let current = persistence.load_control()?;
        let decoded = decode(persistence, export, config, token, bytes)?;
        if current
            .as_ref()
            .is_some_and(|body| body != &decoded.control)
        {
            return Err(NfsError(STALE_CLIENTID));
        }
        decoded.state.persistence.save_handoff(token.id, bytes)?;
        if current.is_none() {
            decoded
                .state
                .persistence
                .replace_control(&decoded.control)?;
        }
        Ok(())
    }
}

fn close_all(fs: &dyn FileSystem, inodes: &[u64]) {
    for inode in inodes.iter().rev() {
        let _ = fs.close(*inode);
    }
}

pub(super) fn age(now: Instant, touched: Instant) -> u64 {
    let duration = now.saturating_duration_since(touched);
    u64::try_from(duration.as_millis())
        .unwrap_or(u64::MAX)
        .saturating_add(u64::from(
            !duration.subsec_nanos().is_multiple_of(1_000_000),
        ))
}

pub(super) fn wall() -> Result<u64> {
    Ok(model::time::now_ms())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handoff_token_debug_redacts_id_and_digest() {
        let token = HandoffToken {
            export: [0x11; 16],
            id: [0xAA; 16],
            digest: [0xCC; 32],
        };
        let dbg = format!("{token:?}");
        assert!(dbg.contains(REDACTED));
        assert!(!dbg.contains("170, 170"));
        assert!(!dbg.contains("204, 204"));
    }
}
