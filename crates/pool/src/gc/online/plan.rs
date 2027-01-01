//! A bounded batch of closed segments, verified against a fresh immutable tree.
use crate::roots::PinBounds;
use model::Result;
use std::{collections::BTreeSet, num::NonZeroUsize};
use volume::{
    ClosedSegmentCursor, SegmentRef, Snapshot,
    tree::{PageCursor, PageVisit, Tree},
};

pub(super) const MAX_CLOSED_SEGMENT_BATCH: usize = 4096;

pub(super) struct Verification {
    pub view: Snapshot,
    pages: PageCursor,
    pub next: ClosedSegmentCursor,
    pub candidates: BTreeSet<SegmentRef>,
    pub inspected: u64,
}

impl Verification {
    pub fn begin(
        view: Snapshot,
        generation: u64,
        mut next: ClosedSegmentCursor,
        limit: usize,
    ) -> Result<Self> {
        let mut batch = Vec::new();
        if !view.allocated_closed_segments_batch(
            generation,
            &mut next,
            limit.min(MAX_CLOSED_SEGMENT_BATCH),
            &mut batch,
        )? {
            next = ClosedSegmentCursor::default();
        }
        let inspected = (view.active_cursor_segments().len() + batch.len()) as u64;
        if let Some(pin) = PinBounds::read(&view)?.max_generation() {
            batch.retain(|s| s.generation > pin);
        }
        Ok(Self {
            pages: Tree::new(view.root()).page_cursor(),
            view,
            next,
            candidates: batch.into_iter().collect(),
            inspected,
        })
    }

    pub fn step(&mut self) -> Result<bool> {
        if self.candidates.is_empty() {
            return Ok(true);
        }
        self.pages
            .visit_batch(&self.view, NonZeroUsize::MIN, true, |item| {
                if let Some(address) = reference(item)? {
                    self.candidates.remove(&SegmentRef::from_address(address));
                }
                Ok(())
            })
    }
}

pub(super) fn reference(item: PageVisit<'_>) -> Result<Option<volume::Address>> {
    match item {
        PageVisit::Page(a) => Ok(Some(a)),
        PageVisit::ValueHeader { key, inline } => Ok(
            crate::blob::references::payload_reference_header(key, inline)?
                .map(|(address, _)| address)
                .filter(|a| !volume::journal::is_segment_address(*a)),
        ),
    }
}
