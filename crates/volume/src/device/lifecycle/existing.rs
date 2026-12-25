//! Members of an existing group: locked and only read until the group is opened.
use super::super::*;
use super::open::{Headers, check_member_count};
use crate::block_container::read_superblock_for;
use model::binary::Magic;

/// One initialized backing file or device, exclusively owned and not yet written.
/// Opening it uses this handle, so a later change of the path has no effect.
pub struct LockedMember {
    pub(super) physical: Physical,
    header: DeviceHeader,
    capacity: u64,
    container: bool,
}

impl LockedMember {
    /// Lock `path` and require what [`Group::open_locked`] starts from. Creates nothing.
    pub fn lock(path: &Path) -> Result<Self> {
        let physical = Physical::open(path)?;
        let mut page = AlignedPage::zeroed();
        io::read(&physical.file, 0, page.as_mut_slice())?;
        let container = &page[..8] == Magic::VolumeBlockSuperblock.as_bytes();
        let mut capacity = physical.capacity;
        if container {
            let region = read_superblock_for(&physical.file, capacity)?.btree_region;
            io::read(&physical.file, region.offset, page.as_mut_slice())?;
            capacity = region.len;
        }
        Ok(Self {
            header: DeviceHeader::decode(&page)?,
            physical,
            capacity,
            container,
        })
    }

    /// Require of one group's members what an open requires of their headers.
    pub fn check_group(members: &[Self]) -> Result<()> {
        check_member_count(members.len())?;
        let mut headers = Headers::default();
        for member in members {
            headers.add(&member.header, member.capacity, member.container)?;
        }
        headers.finish()
    }

    /// The pool a control member belongs to; `None` for a data member.
    pub fn pool_id(&self) -> Option<[u8; 16]> {
        self.container.then_some(self.header.group)
    }
}
