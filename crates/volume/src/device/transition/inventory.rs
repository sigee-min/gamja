//! Replacement ranges from the same committed control bytes sent to the target.
use super::super::*;
use crate::space::{self, BITS_PER_PAGE};

pub(super) struct Inventory<'a> {
    member: &'a Member,
    first_page: usize,
    pages: Vec<[u8; PAGE_BYTES]>,
}

impl<'a> Inventory<'a> {
    pub(super) fn from_control(
        control: &[u8],
        record: &crate::format::transition::Record,
        member: &'a Member,
    ) -> Result<Self> {
        if member.id != record.header.id
            || member.uuid != record.header.uuid
            || member.capacity != record.capacity
            || member.tail != record.tail
        {
            return Err(Error::Corruption(
                "replacement member bounds mismatch".into(),
            ));
        }
        let high = Self::high(member);
        let first_page = (member.free_cursor / BITS_PER_PAGE) as usize;
        let end = if member.free_cursor == high {
            first_page
        } else {
            high.div_ceil(BITS_PER_PAGE) as usize
        };
        // The already validated committed root names the entire bank. A page
        // with a valid checksum from an older bank cannot pass this comparison.
        let at = space::offset(member.bank, 0)? as usize;
        let bank = &control[at..at + format::BANK_BYTES as usize];
        if blake3::hash(bank).as_bytes() != &member.bank_digest {
            return Err(Error::Corruption(
                "allocation inventory digest mismatch".into(),
            ));
        }
        let pages = bank.as_chunks::<PAGE_BYTES>().0[first_page..end].to_vec();
        Ok(Self {
            member,
            first_page,
            pages,
        })
    }

    fn high(member: &Member) -> u64 {
        (member.tail - format::DATA_START).div_ceil(SEGMENT_BYTES)
    }

    fn free(&self, segment: u64) -> bool {
        if segment < self.member.free_cursor {
            return false;
        }
        let ordinal = (segment / BITS_PER_PAGE) as usize;
        space::bit(
            &self.pages[ordinal - self.first_page],
            segment % BITS_PER_PAGE,
        )
    }

    fn length(&self, segment: u64) -> u64 {
        let base = format::DATA_START + segment * SEGMENT_BYTES;
        let mut end = (base + SEGMENT_BYTES).min(self.member.tail);
        for cursor in [&self.member.data, &self.member.metadata]
            .into_iter()
            .flatten()
        {
            if cursor.segment == segment {
                end = end.min(base + cursor.used as u64);
            }
        }
        end - base
    }

    pub(super) fn bytes(&self) -> u64 {
        let high = Self::high(self.member);
        let Some(last) = high.checked_sub(1) else {
            return 0;
        };
        let free = self
            .pages
            .iter()
            .enumerate()
            .map(|(index, page)| {
                let base = (self.first_page + index) as u64 * BITS_PER_PAGE;
                space::count_free(
                    page,
                    self.member.free_cursor.saturating_sub(base),
                    (high - base).min(BITS_PER_PAGE),
                )
            })
            .sum::<u64>();
        let mut bytes = (high - free) * SEGMENT_BYTES;
        // All other allocated segments are full. A cursor on the last segment
        // is accounted for by its length already.
        if !self.free(last) {
            bytes -= SEGMENT_BYTES - self.length(last);
        }
        for cursor in [&self.member.data, &self.member.metadata]
            .into_iter()
            .flatten()
        {
            if cursor.segment < last && !self.free(cursor.segment) {
                bytes -= SEGMENT_BYTES - u64::from(cursor.used);
            }
        }
        bytes
    }

    pub(super) fn visit(&self, mut visit: impl FnMut(u64, u64) -> Result<()>) -> Result<()> {
        for segment in 0..Self::high(self.member) {
            if !self.free(segment) {
                let base = format::DATA_START + segment * SEGMENT_BYTES;
                visit(base, self.length(segment))?;
            }
        }
        Ok(())
    }
}

