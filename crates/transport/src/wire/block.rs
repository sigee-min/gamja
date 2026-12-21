use super::{Decoder, Encoder, MAX_MESSAGE};
use contracts::{
    block::{
        Access, Attachment, MAX_BLOCK_IO_BYTES, MAX_RELOCATION_SECTORS, Relocation,
        RelocationAction, RelocationChange, RelocationImport, RelocationRow, RelocationState,
        RelocationTicket, SECTOR_BYTES, VolumeId,
    },
    routing::{OwnerEpoch, ShardId},
};
use model::{Error, Result, binary::read_bytes};
use std::io::{self, Chain, Cursor, Read};

pub(crate) const PATH: &str = "/v1/block";
pub(crate) const PATH_READ: &str = "/v1/block/read";
pub(crate) const PATH_ADMIN: &str = "/v1/block/admin";
pub(crate) const READ: u8 = 30;
pub(crate) const WRITE: u8 = 31;
pub(crate) const DISCARD: u8 = 32;
pub(crate) const FLUSH: u8 = 33;
pub(crate) const LIMIT: u8 = 34;
pub(crate) const WRITE_AND_FLUSH: u8 = 35;

const CHANGE_HEADER_BYTES: usize = 9;
const ACTIONS: [RelocationAction; 5] = [
    RelocationAction::Prepare,
    RelocationAction::CatchUp,
    RelocationAction::Finish,
    RelocationAction::Status,
    RelocationAction::Abort,
];
// Request envelope, volume, shard, owner epoch, generation, writer, offset and length.
const WRITE_HEADER: usize = 11 + 16 + 4 + 8 + 8 + 16 + 8 + 4;
pub(crate) const WIRE_LIMIT: usize = {
    let message = (MAX_MESSAGE - WRITE_HEADER) / SECTOR_BYTES * SECTOR_BYTES;
    if message < MAX_BLOCK_IO_BYTES {
        message
    } else {
        MAX_BLOCK_IO_BYTES
    }
};

pub(crate) fn io_limit(owner_max: usize, max_stream_bytes: u64) -> usize {
    owner_max
        .min(WIRE_LIMIT)
        .min(max_stream_bytes.min(usize::MAX as u64) as usize)
}

/// Canonical inventory of all 12 admin & import commands (`36..=47`).
/// Data commands (`30..=35`) are decoded by `decode_data` / encoded by `encode_io`.
macro_rules! for_each_admin_op {
    ($cb:ident $(, $ctx:ident)?) => {
        $cb! {
            $($ctx;)?
            36 => Create, admin, (bytes: u64) => unit;
            37 => Grant, admin, (att: att) => unit;
            38 => Revoke, admin, (att: att) => unit;
            39 => Delete, admin, () => unit;
            40 => VerifyRelocation, admin, (proof: reloc) => unit;
            41 => BeginImport, import, (resume: flag) => ticket;
            42 => ImportRows, import, (revision: u64, after: opt_u64) => rows;
            43 => ImportBatch, import, (revision: u64, sequence: u64, changes: changes) => unit;
            44 => CheckImport, import, (revision: u64, sequence: u64) => unit;
            45 => PublishImport, import, (revision: u64, sequence: u64) => unit;
            46 => Relocate, admin, (action: action, id: b16, target_pool: b16, att: att) => state;
            47 => ActivateRelocation, admin, (proof: reloc, writer: b16) => unit;
        }
    };
}
pub(crate) use for_each_admin_op;

macro_rules! field_ty {
    (u64) => { u64 };
    (b16) => { [u8; 16] };
    (flag) => { bool };
    (opt_u64) => { Option<u64> };
    (att) => { Attachment };
    (reloc) => { Relocation };
    (action) => { RelocationAction };
}

macro_rules! enc_field {
    ($e:expr, u64, $v:expr) => { $e.u64($v) };
    ($e:expr, b16, $v:expr) => { $e.fixed(&$v) };
    ($e:expr, flag, $v:expr) => { $e.u8(u8::from($v)) };
    ($e:expr, opt_u64, $v:expr) => {{ $e.u8(u8::from($v.is_some())); if let Some(x) = $v { $e.u64(x); } }};
    ($e:expr, att, $v:expr) => {{ $e.u64($v.generation); $e.fixed(&$v.writer); }};
    ($e:expr, reloc, $v:expr) => {{ $e.fixed(&$v.source_pool); $e.u64($v.bytes); $e.u64($v.writer_generation); }};
    ($e:expr, action, $v:expr) => { $crate::wire::block::encode_action($e, $v) };
}

pub(crate) type Scope = (VolumeId, ShardId, OwnerEpoch, [u8; 16]);

macro_rules! define_admin_ops {
    ($( $tag:literal => $name:ident, $grp:ident, ( $( $f:ident : $k:ident ),* ) => $r:ident; )*) => {
        $( define_admin_ops!(@enc $tag, $name, $grp, ( $( $f : $k ),* )); )*
    };
    (@enc $tag:literal, ImportBatch, import, ( $( $f:ident : $k:ident ),* )) => {
        const IMPORT_BATCH: u8 = $tag;
    };
    (@enc $tag:literal, $name:ident, admin, ( $( $f:ident : $k:ident ),* )) => {
        #[allow(non_snake_case, unused_mut)]
        pub(crate) fn $name(scope: Scope, $( $f: field_ty!($k), )*) -> Encoder {
            let mut e = encode_admin_head($tag, scope);
            $( enc_field!(&mut e, $k, $f); )*
            e
        }
    };
    (@enc $tag:literal, $name:ident, import, ( $( $f:ident : $k:ident ),* )) => {
        #[allow(non_snake_case, unused_mut)]
        pub(crate) fn $name(import: RelocationImport, shard: ShardId, pool: [u8; 16], $( $f: field_ty!($k), )*) -> Encoder {
            let mut e = encode_admin_head($tag, (import.volume, shard, import.epoch, pool));
            encode_import(&mut e, import);
            $( enc_field!(&mut e, $k, $f); )*
            e
        }
    };
}
for_each_admin_op!(define_admin_ops);

macro_rules! dec_field {
    ($d:expr, u64) => { $d.u64()? };
    ($d:expr, b16) => { model::binary::read_bytes($d.take(16)?)? };
    ($d:expr, flag) => { $crate::wire::block::flag($d)? };
    ($d:expr, opt_u64) => { $crate::wire::block::flag($d)?.then(|| $d.u64()).transpose()? };
    ($d:expr, att) => { $crate::wire::block::decode_attachment($d, true)? };
    ($d:expr, reloc) => { contracts::block::Relocation { source_pool: model::binary::read_bytes($d.take(16)?)?, bytes: $d.u64()?, writer_generation: $d.u64()? } };
    ($d:expr, action) => { $crate::wire::block::decode_action($d)? };
    ($d:expr, changes) => { $crate::wire::block::decode_import_changes($d)? };
}
pub(crate) use dec_field;

macro_rules! enc_reply {
    ($e:expr, unit, $v:expr) => { let () = $v; };
    ($e:expr, state, $v:expr) => { $crate::wire::block::encode_state($e, $v) };
    ($e:expr, ticket, $v:expr) => { $crate::wire::block::encode_ticket($e, $v)? };
    ($e:expr, rows, $v:expr) => { $crate::wire::block::encode_rows($e, &$v)? };
}
pub(crate) use enc_reply;

fn encode_admin_head(tag: u8, (volume, shard, epoch, pool): Scope) -> Encoder {
    let mut e = Encoder::request(tag);
    e.fixed(&volume.0);
    e.u32(shard.0);
    e.u64(epoch.0);
    e.fixed(&pool);
    e
}

pub(crate) fn decode_admin_head(
    bytes: &[u8],
    expected_shard: ShardId,
    expected_pool: [u8; 16],
) -> Result<(u8, VolumeId, ShardId, OwnerEpoch, Decoder<'_>)> {
    let (cmd, mut d) = Decoder::request(bytes)?;
    let volume = VolumeId(read_bytes(d.take(16)?)?);
    volume.validate()?;
    let (shard, epoch, pool) = (ShardId(d.u32()?), OwnerEpoch(d.u64()?), read_bytes(d.take(16)?)?);
    if epoch.0 == 0 || shard != expected_shard || pool != expected_pool {
        return Err(Error::InvalidArgument(
            "Block administration scope does not match owner".into(),
        ));
    }
    Ok((cmd, volume, shard, epoch, d))
}

pub(crate) fn decode_attachment(d: &mut Decoder<'_>, validate: bool) -> Result<Attachment> {
    let a = Attachment { generation: d.u64()?, writer: read_bytes(d.take(16)?)? };
    if validate {
        a.validate()?;
    }
    Ok(a)
}

pub(crate) fn encode_import(e: &mut Encoder, import: RelocationImport) {
    e.fixed(&import.source_pool);
    e.u64(import.bytes);
    enc_field!(e, att, import.attachment);
}

pub(crate) fn decode_import(
    d: &mut Decoder<'_>,
    volume: VolumeId,
    epoch: OwnerEpoch,
) -> Result<RelocationImport> {
    Ok(RelocationImport {
        volume,
        epoch,
        source_pool: read_bytes(d.take(16)?)?,
        bytes: d.u64()?,
        attachment: decode_attachment(d, false)?,
    })
}

pub(crate) fn encode_io(
    cmd: u8,
    access: Access,
    range: Option<(u64, usize)>,
    limit: usize,
) -> Result<Encoder> {
    let mut e = Encoder::request(cmd);
    e.fixed(&access.volume.0);
    e.u32(access.shard.0);
    e.u64(access.owner_epoch.0);
    enc_field!(e, att, access.attachment);
    if let Some((offset, length)) = range {
        bounds(offset, length, limit)?;
        e.u64(offset);
        e.u32(length as u32);
    }
    Ok(e)
}

pub(crate) type DecodedIo = (u8, Option<(Access, Option<(u64, usize)>)>, usize);

pub(crate) fn decode_io(bytes: &[u8], writer: [u8; 16], maximum: usize) -> Result<DecodedIo> {
    let (cmd, mut d) = Decoder::request(bytes)?;
    if cmd == LIMIT {
        d.finish()?;
        return Ok((cmd, None, 0));
    }
    if !matches!(cmd, READ | WRITE | WRITE_AND_FLUSH | DISCARD | FLUSH) {
        return Err(Error::InvalidArgument("unknown block RPC command".into()));
    }
    let access = Access {
        volume: VolumeId(read_bytes(d.take(16)?)?),
        shard: ShardId(d.u32()?),
        owner_epoch: OwnerEpoch(d.u64()?),
        attachment: decode_attachment(&mut d, false)?,
    };
    access.volume.validate()?;
    access.attachment.validate()?;
    if access.owner_epoch.0 == 0 {
        return Err(Error::InvalidArgument("invalid block owner epoch".into()));
    }
    if access.attachment.writer != writer {
        return Err(Error::Unauthorized);
    }
    if cmd == FLUSH {
        d.finish()?;
        return Ok((cmd, Some((access, None)), 0));
    }
    let (offset, length) = (d.u64()?, d.u32()? as usize);
    bounds(offset, length, maximum)?;
    if matches!(cmd, WRITE | WRITE_AND_FLUSH) {
        d.take(length)?;
    }
    d.finish()?;
    Ok((cmd, Some((access, Some((offset, length)))), bytes.len().saturating_sub(length)))
}

pub(crate) fn encode_action(e: &mut Encoder, action: RelocationAction) {
    e.u8(ACTIONS.iter().position(|&a| a == action).map_or(0, |i| i + 1) as u8);
}

pub(crate) fn decode_action(d: &mut Decoder<'_>) -> Result<RelocationAction> {
    ACTIONS
        .get(d.u8()?.wrapping_sub(1) as usize)
        .copied()
        .ok_or(Error::InvalidArgument("unknown Block relocation action".into()))
}

pub(crate) fn encode_state(e: &mut Encoder, state: RelocationState) {
    match state {
        RelocationState::Idle => e.u8(0),
        RelocationState::Prepared => e.u8(1),
        RelocationState::Published(epoch) => {
            e.u8(2);
            e.u64(epoch.0);
        }
    }
}

pub(crate) fn decode_state(d: &mut Decoder<'_>) -> Result<RelocationState> {
    match d.u8()? {
        0 => Ok(RelocationState::Idle),
        1 => Ok(RelocationState::Prepared),
        2 => Ok(RelocationState::Published(OwnerEpoch(d.u64()?))),
        _ => Err(Error::Corruption("invalid Block relocation status".into())),
    }
}

pub(crate) fn encode_ticket(e: &mut Encoder, ticket: RelocationTicket) -> Result<()> {
    validate_ticket(ticket.revision, ticket.batch_sectors)?;
    e.u64(ticket.revision);
    e.u8(model::binary::checked_u8_len(ticket.batch_sectors, "block import batch sectors")?);
    e.u8(u8::from(ticket.empty));
    Ok(())
}

pub(crate) fn decode_ticket(d: &mut Decoder<'_>) -> Result<RelocationTicket> {
    let (revision, batch_sectors, empty) = (d.u64()?, d.u8()? as usize, flag(d)?);
    validate_ticket(revision, batch_sectors)?;
    Ok(RelocationTicket { revision, batch_sectors, empty })
}

pub(crate) fn encode_rows(e: &mut Encoder, rows: &[RelocationRow]) -> Result<()> {
    if rows.len() > MAX_RELOCATION_SECTORS {
        return Err(Error::Corruption("Block import backend exceeded row limit".into()));
    }
    e.u8(model::binary::checked_u8_len(rows.len(), "block import rows")?);
    for row in rows {
        e.u64(row.index);
        e.fixed(&row.digest);
    }
    Ok(())
}

pub(crate) fn decode_rows(d: &mut Decoder<'_>) -> Result<Vec<RelocationRow>> {
    let count = d.u8()? as usize;
    if count > MAX_RELOCATION_SECTORS {
        return Err(Error::Corruption("Block import row limit exceeded".into()));
    }
    (0..count)
        .map(|_| Ok(RelocationRow { index: d.u64()?, digest: read_bytes(d.take(32)?)? }))
        .collect()
}

pub(crate) fn encode_import_batch<'a>(
    scope: Scope,
    import: RelocationImport,
    revision: u64,
    sequence: u64,
    changes: &'a [RelocationChange<'a>],
) -> Result<(Vec<u8>, usize, ImportBody<'a>)> {
    validate_batch_len(changes.len())?;
    let mut e = encode_admin_head(IMPORT_BATCH, scope);
    encode_import(&mut e, import);
    e.u64(revision);
    e.u64(sequence);
    e.u8(model::binary::checked_u8_len(changes.len(), "block import batch")?);
    let header = e.finish()?;
    let len = header.len()
        + changes
            .iter()
            .map(|c| CHANGE_HEADER_BYTES + c.data.map_or(0, |_| SECTOR_BYTES))
            .sum::<usize>();
    Ok((header, len, ImportBody { remaining: changes.iter(), current: None }))
}

pub(crate) fn decode_import_changes<'a>(d: &mut Decoder<'a>) -> Result<Vec<RelocationChange<'a>>> {
    let count = d.u8()? as usize;
    validate_batch_len(count)?;
    (0..count)
        .map(|_| {
            let index = d.u64()?;
            let data = flag(d)?
                .then(|| {
                    d.take(SECTOR_BYTES).and_then(|s| {
                        s.try_into()
                            .map_err(|_| Error::InvalidArgument("expected exact sector width".into()))
                    })
                })
                .transpose()?;
            Ok(RelocationChange { index, data })
        })
        .collect()
}

pub(crate) fn flag(d: &mut Decoder<'_>) -> Result<bool> {
    match d.u8()? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(Error::InvalidArgument("invalid Block import flag".into())),
    }
}

fn validate_ticket(revision: u64, batch_sectors: usize) -> Result<()> {
    if revision == 0 || !(1..=MAX_RELOCATION_SECTORS).contains(&batch_sectors) {
        return Err(Error::Corruption("invalid Block import ticket".into()));
    }
    Ok(())
}

fn validate_batch_len(len: usize) -> Result<()> {
    if !(1..=MAX_RELOCATION_SECTORS).contains(&len) {
        return Err(Error::InvalidArgument("invalid Block import batch size".into()));
    }
    Ok(())
}

pub(crate) fn bounds(offset: u64, length: usize, limit: usize) -> Result<()> {
    if length > limit {
        return Err(Error::InvalidArgument("block RPC exceeds owner transfer limit".into()));
    }
    contracts::block::checked_end(u64::MAX, offset, length)?;
    Ok(())
}

pub(crate) struct ImportBody<'a> {
    remaining: std::slice::Iter<'a, RelocationChange<'a>>,
    current: Option<Chain<Cursor<[u8; CHANGE_HEADER_BYTES]>, &'a [u8]>>,
}

impl Read for ImportBody<'_> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        loop {
            if let Some(frame) = &mut self.current {
                let read = frame.read(output)?;
                if read != 0 {
                    return Ok(read);
                }
            }
            let Some(change) = self.remaining.next() else {
                return Ok(0);
            };
            let mut header = [0; CHANGE_HEADER_BYTES];
            header[..8].copy_from_slice(&change.index.to_le_bytes());
            header[8] = u8::from(change.data.is_some());
            let data = change.data.map_or(&[][..], <[u8; SECTOR_BYTES]>::as_slice);
            self.current = Some(Cursor::new(header).chain(data));
        }
    }
}
