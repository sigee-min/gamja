use super::*;

impl Group {
    pub fn append_bytes(&mut self, bytes: &[u8]) -> Result<Address> {
        self.healthy()?;
        self.flush_metadata_pair()?;
        let (index, offset) = self.allocation(bytes.len(), false)?;
        if self
            .staging
            .pending
            .as_ref()
            .is_some_and(|p| p.device != index || offset != p.offset + p.used as u64)
        {
            self.flush_pending()?;
        }
        let address = self.start_allocation(index, offset, false)?;
        let mut consumed = 0;
        while consumed < bytes.len() {
            let pending = match self.staging.pending.as_mut() {
                Some(pending) => pending,
                None => {
                    let at = offset + consumed as u64;
                    let full = (bytes.len() - consumed) / PAGE_BYTES * PAGE_BYTES;
                    if full != 0 {
                        self.write_pages(index, at, &bytes[consumed..consumed + full])?;
                        consumed += full;
                        self.finish_allocation(index, at + full as u64);
                        continue;
                    }
                    self.staging.pending.insert(Pending {
                        device: index,
                        offset: at,
                        used: 0,
                        bytes: AlignedPage::zeroed(),
                    })
                }
            };
            let count = (PAGE_BYTES - pending.used).min(bytes.len() - consumed);
            pending.bytes[pending.used..pending.used + count]
                .copy_from_slice(&bytes[consumed..consumed + count]);
            pending.used += count;
            consumed += count;
            let end = pending.offset + pending.used as u64;
            let full = pending.used == PAGE_BYTES;
            self.finish_allocation(index, end);
            if full {
                self.flush_pending()?;
            }
        }
        Ok(address)
    }
    pub fn append_page(&mut self, page: &[u8; PAGE_BYTES]) -> Result<Address> {
        self.healthy()?;
        self.flush_pending()?;
        let (index, offset) = self.allocation(PAGE_BYTES, true)?;
        self.prepare_metadata_pair(index, offset)?;
        let address = self.start_allocation(index, offset, true)?;
        if !self.mode.maintenance
            && self.health.fault.is_none()
            && let Some(pair) = self.staging.metadata_pair.as_mut()
        {
            if pair.used == 0 {
                pair.device = index;
                pair.offset = offset;
            }
            pair.bytes[pair.used..pair.used + PAGE_BYTES].copy_from_slice(page);
            pair.used += PAGE_BYTES;
            let full = pair.used == AlignedPair::BYTES;
            self.finish_allocation(index, offset + PAGE_BYTES as u64);
            if full {
                self.flush_metadata_pair()?;
            }
        } else {
            self.write_page(index, offset, page)?;
            self.finish_allocation(index, offset + PAGE_BYTES as u64);
        }
        Ok(address)
    }
    pub fn read_at(&self, address: Address, output: &mut [u8]) -> Result<()> {
        self.healthy()?;
        let index = self
            .devices
            .iter()
            .position(|d| d.header.id == address.device)
            .ok_or_else(|| Error::Corruption("address references an unknown device".into()))?;
        let access = Access::device(&self.devices[index]);
        validate_range(&access, address, output.len())?;
        check_header(&access, address)?;
        let mut position = format::physical(address)?;
        let mut consumed = 0;
        while consumed < output.len() {
            if let Some(pair) = &self.staging.metadata_pair
                && pair.used != 0
                && pair.device == index
                && position >= pair.offset
                && position < pair.offset + pair.used as u64
            {
                let from = (position - pair.offset) as usize;
                let count = (pair.used - from).min(output.len() - consumed);
                output[consumed..consumed + count].copy_from_slice(&pair.bytes[from..from + count]);
                position += count as u64;
                consumed += count;
                continue;
            }
            if let Some(pending) = &self.staging.pending
                && pending.device == index
                && position >= pending.offset
                && position < pending.offset + PAGE_BYTES as u64
            {
                let from = (position - pending.offset) as usize;
                let count = (PAGE_BYTES - from).min(output.len() - consumed);
                output[consumed..consumed + count]
                    .copy_from_slice(&pending.bytes[from..from + count]);
                position += count as u64;
                consumed += count;
                continue;
            }
            let count = if let Some(p) = &self.staging.pending
                && p.device == index
                && position < p.offset
            {
                (p.offset - position).min((output.len() - consumed) as u64) as usize
            } else {
                output.len() - consumed
            };
            let count = if let Some(pair) = &self.staging.metadata_pair
                && pair.used != 0
                && pair.device == index
                && position < pair.offset
            {
                count.min((pair.offset - position) as usize)
            } else {
                count
            };
            io::read(
                access.file,
                position,
                &mut output[consumed..consumed + count],
            )?;
            position += count as u64;
            consumed += count;
        }
        Ok(())
    }
}
