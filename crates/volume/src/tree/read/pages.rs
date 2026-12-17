//! Resumable preorder traversal of one immutable tree root.

use super::super::{
    Tree,
    node::{Key, Node, Value},
    path::{self, Bounds},
};
use crate::{Address, Result, page::PageRead};
use std::{collections::VecDeque, num::NonZeroUsize};

/// In-memory continuation for one root. Resume with a pinned reader of that
/// same root in the same Store. The cursor does not hold a snapshot pin.
pub struct PageCursor {
    root: Option<Address>,
    frames: Vec<VisitFrame>,
    next: Option<Work>,
    chain: VecDeque<Address>,
}

struct VisitFrame {
    address: Address,
    bounds: Bounds,
    node: Node,
    slot: usize,
}

enum Work {
    Node {
        address: Address,
        bounds: Bounds,
        level: Option<u8>,
    },
    External(External),
}

enum External {
    Key(Key),
    Value(Value),
}

/// A validated physical page address or a leaf value header. Overflow values
/// are represented by an absent inline slice.
pub enum PageVisit<'a> {
    Page(Address),
    ValueHeader {
        key: &'a [u8],
        inline: Option<&'a [u8]>,
    },
}

impl Tree {
    pub fn page_cursor(&self) -> PageCursor {
        PageCursor {
            root: self.root,
            frames: Vec::new(),
            next: self.root.map(|address| Work::Node {
                address,
                bounds: Bounds::default(),
                level: None,
            }),
            chain: VecDeque::new(),
        }
    }

    pub fn visit_pages<R: PageRead + ?Sized>(
        &self,
        reader: &R,
        mut visitor: impl FnMut(Address) -> Result<()>,
    ) -> Result<()> {
        let mut cursor = self.page_cursor();
        while !cursor.visit_batch(reader, NonZeroUsize::MAX, false, |item| match item {
            PageVisit::Page(address) => visitor(address),
            PageVisit::ValueHeader { .. } => Ok(()),
        })? {}
        Ok(())
    }
}

impl PageCursor {
    pub fn root(&self) -> Option<Address> {
        self.root
    }

    /// Report at most `limit` page addresses and return whether the pass is complete.
    /// Each unit visits at most one node (including its bounded key validation
    /// and optional leaf headers) or one overflow chain. A chain can span ticks,
    /// retaining at most one verified value's worth of addresses. Node state is
    /// bounded by tree depth. Discard this cursor on error.
    pub fn visit_batch<R: PageRead + ?Sized>(
        &mut self,
        reader: &R,
        limit: NonZeroUsize,
        include_headers: bool,
        mut visit: impl FnMut(PageVisit<'_>) -> Result<()>,
    ) -> Result<bool> {
        let mut remaining = limit.get();
        while remaining > 0 {
            if let Some(address) = self.chain.pop_front() {
                visit(PageVisit::Page(address))?;
                remaining -= 1;
                continue;
            }
            let Some(work) = self.next.take().or_else(|| self.advance()) else {
                return Ok(true);
            };
            match work {
                Work::Node {
                    address,
                    bounds,
                    level,
                } => {
                    let (frame, node) = path::load(
                        reader,
                        address,
                        bounds,
                        level,
                        self.frames.iter().map(|frame| frame.address),
                        self.frames.len(),
                    )?;
                    if include_headers {
                        visit_headers(reader, &node, &mut visit)?;
                    }
                    self.frames.push(VisitFrame {
                        address,
                        bounds: frame.bounds,
                        node,
                        slot: 0,
                    });
                    visit(PageVisit::Page(address))?;
                    remaining -= 1;
                }
                Work::External(external) => {
                    let mut emit = |address| {
                        if remaining == 0 {
                            self.chain.push_back(address);
                        } else {
                            visit(PageVisit::Page(address))?;
                            remaining -= 1;
                        }
                        Ok(())
                    };
                    match external {
                        External::Key(key) => key.visit(reader, &mut emit)?,
                        External::Value(value) => value.visit(reader, &mut emit)?,
                    }
                }
            }
        }
        // Resolve completion at the exact budget boundary without reading ahead.
        if self.next.is_none() {
            self.next = self.advance();
        }
        Ok(self.chain.is_empty() && self.next.is_none())
    }

    fn advance(&mut self) -> Option<Work> {
        while let Some(frame) = self.frames.last_mut() {
            if let Some(work) = frame.next_work() {
                return Some(work);
            }
            self.frames.pop();
        }
        None
    }
}

fn visit_headers<R: PageRead + ?Sized>(
    reader: &R,
    node: &Node,
    visit: &mut impl FnMut(PageVisit<'_>) -> Result<()>,
) -> Result<()> {
    if let Node::Leaf(entries) = node {
        for entry in entries {
            let external;
            let key = match &entry.key {
                Key::Inline(bytes) => bytes.as_slice(),
                key => {
                    external = key.read(reader)?;
                    &external
                }
            };
            let inline = match &entry.value {
                Value::Inline(bytes) => Some(bytes.as_slice()),
                _ => None,
            };
            visit(PageVisit::ValueHeader { key, inline })?;
        }
    }
    Ok(())
}

impl VisitFrame {
    fn next_work(&mut self) -> Option<Work> {
        loop {
            let slot = self.slot;
            self.slot += 1;
            match &self.node {
                Node::Leaf(entries) => {
                    let entry = entries.get(slot / 2)?;
                    if slot.is_multiple_of(2) {
                        if matches!(entry.key, Key::External { .. }) {
                            return Some(Work::External(External::Key(entry.key.clone())));
                        }
                    } else if !matches!(entry.value, Value::Inline(_)) {
                        return Some(Work::External(External::Value(entry.value.clone())));
                    }
                }
                Node::Branch { children, level } => {
                    if let Some(child) = children.get(slot) {
                        if matches!(child.min, Key::External { .. }) {
                            return Some(Work::External(External::Key(child.min.clone())));
                        }
                    } else {
                        let index = slot - children.len();
                        let child = children.get(index)?;
                        return Some(Work::Node {
                            address: child.address,
                            bounds: self.bounds.child(children, index),
                            level: Some(*level - 1),
                        });
                    }
                }
            }
        }
    }
}

