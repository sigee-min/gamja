use crate::wire::*;
use std::time::Instant;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct OwnerKey {
    pub kind: u8,
    pub client: u64,
    /// AUTH_SYS user ownership is independent of the machine-scoped clientid.
    pub uid: u32,
    pub name: Vec<u8>,
}
#[derive(Clone)]
pub struct Cached {
    pub sequence: u32,
    pub digest: [u8; 32],
    pub status: u32,
    pub payload: Vec<u8>,
    pub current: Option<(u64, u64)>,
    pub token: Option<u64>,
}
pub struct Owner {
    pub confirmed: bool,
    pub cached: Option<Cached>,
    pub touched: Instant,
}
impl Default for Owner {
    fn default() -> Self {
        Self {
            confirmed: false,
            cached: None,
            touched: Instant::now(),
        }
    }
}
pub struct Client {
    pub identity: [u8; 32],
    pub owner_identity: [u8; 32],
    pub confirm: [u8; 8],
    pub uid: u32,
    pub confirmed: bool,
    pub touched: Instant,
}
pub struct Open {
    pub inode: u64,
    pub generation: u64,
    pub owner: OwnerKey,
    pub access: u32,
    pub deny: u32,
    pub sequence: u32,
    pub confirmed: bool,
}
#[derive(Clone, Debug)]
pub struct LockRange {
    pub offset: u64,
    pub end: u64,
    pub kind: u32,
}
pub struct Lock {
    pub inode: u64,
    pub owner: OwnerKey,
    pub open_token: u64,
    pub sequence: u32,
    pub ranges: Vec<LockRange>,
}
#[derive(Clone, Debug)]
pub struct Denied {
    pub offset: u64,
    pub length: u64,
    pub kind: u32,
    pub client: u64,
    pub owner: Vec<u8>,
}

pub fn write_lock(kind: u32) -> bool {
    kind == 2 || kind == 4
}
pub fn range(offset: u64, length: u64, kind: u32) -> Result<LockRange> {
    if !(1..=4).contains(&kind) || length == 0 {
        return Err(NfsError(INVAL));
    }
    let end = if length == u64::MAX {
        u64::MAX
    } else {
        offset.checked_add(length).ok_or(NfsError(INVAL))?
    };
    if end <= offset {
        return Err(NfsError(INVAL));
    }
    Ok(LockRange { offset, end, kind })
}
