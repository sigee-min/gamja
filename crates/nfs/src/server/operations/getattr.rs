//! Requested-field encoding and one successful post-commit snapshot per atomic group.
use super::{Handle, HandleAuthority, attrs, sign_handle};
use crate::{
    filesystem::FileSystem,
    server::Config,
    wire::{Encoder, NfsError, Result, SERVERFAULT, attributes},
};
use contracts::files::FileAttributes;

const FSID: u64 = 1 << 8;
const FILEHANDLE: u64 = 1 << 19;

pub(in crate::server) struct Snapshot {
    attrs: FileAttributes,
    fsid: Option<[u8; 16]>,
    handle: Option<[u8; 32]>,
}
impl Snapshot {
    fn new(attrs: FileAttributes) -> Self {
        Self {
            attrs,
            fsid: None,
            handle: None,
        }
    }
    fn matches(&self, current: Option<Handle>) -> bool {
        current == Some((self.attrs.inode, self.attrs.generation))
    }
    fn encode(
        &mut self,
        requested: u64,
        fs: &dyn FileSystem,
        authority: HandleAuthority<'_>,
        config: &Config,
    ) -> Result<Encoder> {
        // Unrequested fields use placeholders that attributes::encode never reads.
        let signed = if requested & FILEHANDLE != 0 {
            self.handle
                .get_or_insert_with(|| {
                    sign_handle(
                        (self.attrs.inode, self.attrs.generation),
                        authority.secret,
                        fs.export_id(),
                    )
                })
                .as_slice()
        } else {
            &[]
        };
        let fsid = if requested & FSID != 0 {
            match self.fsid {
                Some(fsid) => fsid,
                None => *self.fsid.insert(fs.fsid(self.attrs.inode)?),
            }
        } else {
            [0; 16]
        };
        attributes::encode(
            requested,
            &self.attrs,
            signed,
            fsid,
            authority.lease_secs,
            config.max_io_bytes,
        )
    }
}

pub(in crate::server) fn encode(
    requested: u64,
    current: Option<Handle>,
    fs: &dyn FileSystem,
    authority: HandleAuthority<'_>,
    config: &Config,
    cached: Option<&mut Option<Snapshot>>,
) -> Result<Encoder> {
    if let Some(cached) = cached {
        if !cached
            .as_ref()
            .is_some_and(|snapshot| snapshot.matches(current))
        {
            // A failed read leaves the cache unchanged; the next RPC gets its own attempt.
            *cached = Some(Snapshot::new(attrs(current, fs)?));
        }
        cached
            .as_mut()
            .ok_or(NfsError(SERVERFAULT))?
            .encode(requested, fs, authority, config)
    } else {
        Snapshot::new(attrs(current, fs)?).encode(requested, fs, authority, config)
    }
}

pub(super) fn encode_known(
    requested: u64,
    attrs: FileAttributes,
    fs: &dyn FileSystem,
    authority: HandleAuthority<'_>,
    config: &Config,
) -> Result<Encoder> {
    Snapshot::new(attrs).encode(requested, fs, authority, config)
}

