//! Where the chunks of a moved stripe now lie. One ledger row per moved stripe,
//! keyed by its old place; it leaves with the last slab it points into.
use super::{ContentId, SlabRef, publication::Epoch};
use model::{Error, Result, binary::BinaryReader};

pub const PREFIX: &[u8] = b"\x80repl/slab/forward/v1/";
/// Every move or give-up increments this version in the same decision as its open pages.
pub const RETIRED_KEY: &[u8] = b"\x80repl/slab/retired/v1";
/// An absent page or a set bit means open or unknown. Only a decision can clear a bit.
pub const OPEN_PREFIX: &[u8] = b"\x80repl/slab/open/";
/// Pages of the same shape as the open pages. A cleared bit orders the slab
/// sealed: its bytes take no new stripe, only copies of the ones it holds.
pub const SEALED_PREFIX: &[u8] = b"\x80repl/slab/sealed/";
pub const PAGE_BYTES: usize = 512;

pub fn open_bit(slab: SlabRef) -> (SlabRef, usize) {
    let mut page = slab;
    let bit = slab.slot.0 % (PAGE_BYTES * 8) as u64;
    page.slot.0 -= bit;
    (page, bit as usize)
}

pub fn open_key(page: SlabRef) -> Vec<u8> {
    [OPEN_PREFIX, &page.to_bytes()].concat()
}

pub fn open_page(key: &[u8]) -> Option<SlabRef> {
    page_of(OPEN_PREFIX, key)
}

pub fn sealed_key(page: SlabRef) -> Vec<u8> {
    [SEALED_PREFIX, &page.to_bytes()].concat()
}

pub fn sealed_page(key: &[u8]) -> Option<SlabRef> {
    page_of(SEALED_PREFIX, key)
}

fn page_of(prefix: &[u8], key: &[u8]) -> Option<SlabRef> {
    let page = SlabRef::from_bytes(key.strip_prefix(prefix)?.try_into().ok()?).ok()?;
    (page.store.0 != [0; 16] && open_bit(page).1 == 0).then_some(page)
}

/// Slabs one lane has ordered closed to new references, each with the version
/// its pass was planned under. A closing holds until a later version does not
/// retire the slab.
pub const CLOSED_KEY: &[u8] = b"\x80repl/slab/closed/v1";
/// Chunks of one stripe beyond this take a further row.
pub const ROW_PIECES: usize = 512;
const KEY_BYTES: usize = SlabRef::BYTES + 4;
const VERSION_BYTES: usize = 8;
const CLOSING_BYTES: usize = SlabRef::BYTES + VERSION_BYTES;
const PIECE_BYTES: usize = 32 + 4 + SlabRef::BYTES + 4;

/// One chunk: its offset in the row's source slab and where it lies now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Piece {
    pub content: ContentId,
    pub from: u32,
    pub to: SlabRef,
    pub at: u32,
}

/// The source slab and first source offset a row is kept under.
pub type RowKey = (SlabRef, u32);

pub fn row_key((source, first): RowKey) -> Vec<u8> {
    [PREFIX, &source.to_bytes(), &first.to_be_bytes()].concat()
}

pub fn parse_row_key(key: &[u8]) -> Result<RowKey> {
    let rest = key
        .strip_prefix(PREFIX)
        .filter(|rest| rest.len() == KEY_BYTES)
        .ok_or_else(invalid)?;
    let mut reader = BinaryReader::new(rest, "move row key");
    Ok((SlabRef::read(&mut reader)?, reader.read_u32_be()?))
}

pub fn row_forward_key(key: &[u8]) -> bool {
    key.strip_prefix(PREFIX)
        .is_some_and(|rest| rest.len() == KEY_BYTES)
}

pub fn encode_row(pieces: &[Piece]) -> Vec<u8> {
    let mut out = Vec::with_capacity(pieces.len() * PIECE_BYTES);
    for piece in pieces {
        out.extend_from_slice(&piece.content.0);
        out.extend_from_slice(&piece.from.to_be_bytes());
        out.extend_from_slice(&piece.to.to_bytes());
        out.extend_from_slice(&piece.at.to_be_bytes());
    }
    out
}

pub fn decode_row(value: &[u8]) -> Result<Vec<Piece>> {
    if value.is_empty() || !value.len().is_multiple_of(PIECE_BYTES) {
        return Err(invalid());
    }
    let mut reader = BinaryReader::new(value, "move row");
    (0..value.len() / PIECE_BYTES)
        .map(|_| {
            Ok(Piece {
                content: ContentId(reader.read_bytes()?),
                from: reader.read_u32_be()?,
                to: SlabRef::read(&mut reader)?,
                at: reader.read_u32_be()?,
            })
        })
        .collect()
}

pub fn retired_version(value: &[u8]) -> u64 {
    value.first_chunk().copied().map_or(0, u64::from_be_bytes)
}

pub fn retired_after(held: &[u8]) -> Vec<u8> {
    (retired_version(held) + 1).to_be_bytes().to_vec()
}

pub fn decode_closed(value: &[u8]) -> Result<Vec<(SlabRef, u64)>> {
    if !value.len().is_multiple_of(CLOSING_BYTES) {
        return Err(invalid());
    }
    let mut reader = BinaryReader::new(value, "closed slabs");
    (0..value.len() / CLOSING_BYTES)
        .map(|_| Ok((SlabRef::read(&mut reader)?, reader.read_u64_be()?)))
        .collect()
}

/// `held` with `slab` closed by a pass planned under `version`.
pub fn closed_with(held: &[u8], slab: SlabRef, version: u64) -> Vec<u8> {
    // An advanced version ends all earlier passes. Never evict a standing closing.
    let mut out = Vec::new();
    for record in held.as_chunks::<CLOSING_BYTES>().0 {
        if record[SlabRef::BYTES..] >= version.to_be_bytes()[..]
            && !record.starts_with(&slab.to_bytes())
        {
            out.extend_from_slice(record);
        }
    }
    out.extend_from_slice(&slab.to_bytes());
    out.extend_from_slice(&version.to_be_bytes());
    out
}

fn invalid() -> Error {
    Error::corruption("invalid move row")
}

/// One row a decision changes; `before` is what the planner read.
pub struct Write {
    pub key: Vec<u8>,
    pub before: Option<Vec<u8>>,
    pub after: Option<Vec<u8>>,
}

/// What a move was planned against; the decision refuses it otherwise.
pub struct Plan {
    pub epoch: Epoch,
    pub configuration: Option<Vec<u8>>,
}

/// The one order in which slabs move and retire.
pub trait MoveLedger: Send + Sync {
    /// `None` when this member may not decide a move.
    fn plan(&self) -> Result<Option<Plan>>;
    /// Returns once this member has projected every row.
    fn decide(&self, plan: &Plan, rows: &[Write]) -> Result<()>;
    /// Visit each physical owner once, even when several names share a manifest.
    fn visit_owners(&self, emit: &mut dyn FnMut(super::ExtentPtr) -> Result<()>) -> Result<()>;
    /// The stored [`CLOSED_KEY`] list of this lane.
    fn closed(&self) -> Result<Option<Vec<u8>>>;
}
