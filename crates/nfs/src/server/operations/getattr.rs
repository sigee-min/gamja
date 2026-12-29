//! Requested-field attribute encoding for GETATTR, VERIFY, and READDIR.
use super::{Handle, HandleAuthority, attrs, sign_handle};
use crate::{
    filesystem::FileSystem,
    server::Config,
    wire::{Encoder, Result, attributes},
};
use contracts::files::FileAttributes;

const FSID: u64 = 1 << 8;
const FILEHANDLE: u64 = 1 << 19;

pub(in crate::server) fn encode(
    requested: u64,
    current: Option<Handle>,
    fs: &dyn FileSystem,
    authority: HandleAuthority<'_>,
    config: &Config,
) -> Result<Encoder> {
    encode_known(requested, attrs(current, fs)?, fs, authority, config)
}

pub(super) fn encode_known(
    requested: u64,
    attrs: FileAttributes,
    fs: &dyn FileSystem,
    authority: HandleAuthority<'_>,
    config: &Config,
) -> Result<Encoder> {
    // Unrequested fields use placeholders that attributes::encode never reads.
    let signed = (requested & FILEHANDLE != 0).then(|| {
        sign_handle(
            (attrs.inode, attrs.generation),
            authority.secret,
            fs.export_id(),
        )
    });
    let fsid = if requested & FSID != 0 {
        fs.fsid(attrs.inode)?
    } else {
        [0; 16]
    };
    attributes::encode(
        requested,
        &attrs,
        signed.as_ref().map_or(&[][..], |s| s.as_slice()),
        fsid,
        authority.lease_secs,
        config.max_io_bytes,
    )
}
