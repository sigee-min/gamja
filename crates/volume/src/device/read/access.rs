use super::*;

pub(in crate::device) struct Access<'a> {
    pub(in crate::device) file: &'a IoFile,
    pub(in crate::device) header: &'a DeviceHeader,
    pub(in crate::device) capacity: u64,
    pub(in crate::device) tail: u64,
    pub(in crate::device) cache: &'a SegmentHeaderCache,
    pub(in crate::device) bank: u8,
    pub(in crate::device) free_cursor: u64,
    pub(in crate::device) data: Option<&'a Cursor>,
    pub(in crate::device) metadata: Option<&'a Cursor>,
    pub(in crate::device) epoch: u64,
    pub(in crate::device) bank_digest: [u8; 32],
    pub(in crate::device) inventory: &'a crate::space::BankCache,
}

impl<'a> Access<'a> {
    pub(in crate::device) fn device(d: &'a Device) -> Self {
        Self {
            file: &d.physical.file,
            header: &d.header,
            capacity: d.capacity,
            tail: d.tail,
            cache: &d.cache,
            bank: d.bank,
            free_cursor: d.free_cursor,
            data: d.data.as_ref(),
            metadata: d.metadata.as_ref(),
            epoch: u64::MAX,
            bank_digest: d.bank_digest,
            inventory: &d.inventory,
        }
    }

    pub(in crate::device) fn committed(d: &'a Device, m: &'a format::Member) -> Self {
        Self {
            file: &d.physical.file,
            header: &d.header,
            capacity: m.capacity,
            tail: m.tail,
            cache: &d.cache,
            bank: m.bank,
            free_cursor: m.free_cursor,
            data: m.data.as_ref(),
            metadata: m.metadata.as_ref(),
            epoch: u64::MAX,
            bank_digest: m.bank_digest,
            inventory: &d.inventory,
        }
    }

    pub(in crate::device) fn snapshot(d: &'a ReadDevice, epoch: u64) -> Self {
        Self {
            file: &d.file,
            header: &d.header,
            capacity: d.capacity,
            tail: d.tail,
            cache: &d.cache,
            bank: d.bank,
            free_cursor: d.free_cursor,
            data: d.data.as_ref(),
            metadata: d.metadata.as_ref(),
            epoch,
            bank_digest: d.bank_digest,
            inventory: &d.inventory,
        }
    }
}

pub(in crate::device) fn validate_range(
    access: &Access<'_>,
    address: Address,
    length: usize,
) -> Result<()> {
    let offset = format::physical(address)?;
    let end = offset
        .checked_add(length as u64)
        .ok_or(Error::InvalidArgument("read length overflow".into()))?;
    if address.device != access.header.id
        || address.offset as u64 + length as u64 > SEGMENT_BYTES
        || end > access.tail
        || end > access.capacity
    {
        return Err(Error::Corruption(
            "physical range is outside allocated segment data".into(),
        ));
    }
    if address.generation > access.epoch {
        return Err(Error::Corruption("address is newer than snapshot".into()));
    }
    for c in [access.data, access.metadata].into_iter().flatten() {
        if c.segment == address.segment
            && (c.generation != address.generation
                || address.offset as u64 + length as u64 > c.used as u64)
        {
            return Err(Error::Corruption(
                "read exceeds snapshot append cursor".into(),
            ));
        }
    }
    if address.segment >= access.free_cursor
        && access.inventory.is_segment_free(
            access.file,
            access.header.id,
            access.bank,
            access.bank_digest,
            address.segment,
        )?
    {
        return Err(Error::Corruption("address references free segment".into()));
    }
    Ok(())
}

pub(in crate::device) fn check_header(access: &Access<'_>, address: Address) -> Result<()> {
    if access.cache.contains(address.segment, address.generation) {
        return Ok(());
    }
    // The snapshot pin protects the segment while other readers use the cache.
    let base = address
        .segment
        .checked_mul(SEGMENT_BYTES)
        .and_then(|n| n.checked_add(format::DATA_START))
        .ok_or(Error::InvalidArgument("segment offset overflow".into()))?;
    let mut page = AlignedPage::zeroed();
    io::read(access.file, base, page.as_mut_slice())?;
    format::check_segment(&page, access.header, address.segment, address.generation)?;
    access.cache.insert(address.segment, address.generation);
    Ok(())
}
