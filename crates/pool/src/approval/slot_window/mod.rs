//! Fixed-table allocation-free bounded approval projection window with
//! upfront `MemoryLease` accounting, 128-bit occupancy bitmap, and seqlock readers.

mod window;

pub(crate) use window::{LANES, SlotEntry, SlotWindow, WINDOW, lane_of};

use crate::{approval::object_merge, block, files_approval, object_approval};
use volume::journal::approval::LaneCheckpoint;

/// Unified projected entry stored in the Pool's single bounded approval [`SlotWindow`].
pub(crate) struct ProjectedEntry {
    pub(crate) incarnation: [u8; 16],
    pub(crate) sequence: u64,
    pub(crate) reader: LaneCheckpoint,
    pub(crate) kind: ProjectedKind,
}

pub(crate) enum ProjectedKind {
    Block(Box<block::approval::Entry>),
    Files(files_approval::Installed),
    Object(Box<object_approval::Installed>),
    Merge(Box<object_merge::Installed>),
}

impl SlotEntry for ProjectedEntry {
    fn incarnation(&self) -> [u8; 16] {
        self.incarnation
    }

    fn sequence(&self) -> u64 {
        self.sequence
    }
}

impl ProjectedEntry {
    pub(crate) fn new(
        incarnation: [u8; 16],
        sequence: u64,
        reader: LaneCheckpoint,
        kind: ProjectedKind,
    ) -> Self {
        Self {
            incarnation,
            sequence,
            reader,
            kind,
        }
    }

    pub(crate) fn as_block(&self) -> Option<&block::approval::Entry> {
        match &self.kind {
            ProjectedKind::Block(entry) => Some(entry),
            _ => None,
        }
    }

    pub(crate) fn as_files(&self) -> Option<&files_approval::Installed> {
        match &self.kind {
            ProjectedKind::Files(row) => Some(row),
            _ => None,
        }
    }

    pub(crate) fn as_object(&self) -> Option<&object_approval::Installed> {
        match &self.kind {
            ProjectedKind::Object(row) => Some(row),
            _ => None,
        }
    }

    pub(crate) fn as_merge(&self) -> Option<&object_merge::Installed> {
        match &self.kind {
            ProjectedKind::Merge(row) => Some(row),
            _ => None,
        }
    }
}

pub(crate) type ProjectionWindow = SlotWindow<ProjectedEntry>;
