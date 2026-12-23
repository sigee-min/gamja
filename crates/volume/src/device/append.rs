use super::*;

impl Group {
    pub fn append_page(&mut self, page: &[u8; PAGE_BYTES]) -> Result<Address> {
        self.healthy()?;
        let (index, offset, address) = match self.take_hole()? {
            Some(hole) => {
                self.prepare_metadata_pair(hole.0, hole.1)?;
                hole
            }
            None => {
                let (index, offset) = self.allocation(PAGE_BYTES)?;
                self.prepare_metadata_pair(index, offset)?;
                (index, offset, self.start_allocation(index, offset)?)
            }
        };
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
            let mut count = output.len() - consumed;
            if let Some(pair) = &self.staging.metadata_pair
                && pair.used != 0
                && pair.device == index
                && position < pair.offset
            {
                count = count.min((pair.offset - position) as usize);
            }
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
