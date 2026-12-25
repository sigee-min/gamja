//! Pages that writing a set of keys can add to one tree: what a claim has to cover.
//!
//! [`Plan::read`] looks up each edit in the tree and holds no lock. [`Demand::apply`]
//! adds a plan to what is pending, in memory only.
//!
//! The bound is for one ascending pass over the whole pending set, in any number of
//! commits. `B` is the page body, `U` what a node holds, `a` what the pending set adds to it,
//! `e` its largest entry and `m = B - 2e - MARGIN`. A node that still fits adds no page.
//!
//! * `2a <= m`: one page. A commit leaves two halves, or a full page no later key reaches
//!   and a small one; either takes the rest.
//! * a leaf whose pending keys all follow its last one: `ceil((U + a) / (B - e - MARGIN))`.
//!   Commits past the last key repack its last page only, so pages fill as in one commit.
//! * any other node: `ceil((g + 2a) / m)` with `g = 2U - B - e` kept within `0..=m`. Over
//!   the pages later keys can reach, `sum(max(0, 2|p| - B - e))` starts at no more than
//!   `g + e + MARGIN`, grows by at most `2x` with `x` new bytes, never turns negative and
//!   loses at least `m` with every page a split adds.
//!
//! A separator is the first key below it, so a put below the first key of the tree and a
//! removal of the first key of a leaf can widen it; both count as bytes added above.

use super::{
    MAX_DEPTH, Tree,
    codec::{self, BODY_BYTES},
    node::{Key, Node},
    overflow,
    path::{self, Bounds},
};
use crate::{Address, Error, PAGE_BYTES, Result, budget::Lease, page::PageRead};
use std::{cmp::Ordering, collections::HashMap};

const INLINE: usize = super::node::INLINE;
/// Encoded size of an out-of-line key in its node.
const OUT_OF_LINE: usize = 3 + 32 + Address::ENCODED_BYTES;
/// The largest leaf entry, with its tag and offset.
const LARGEST_ENTRY: usize = (3 + INLINE) + (5 + INLINE) + 3;
/// The largest separator with its child address.
const LARGEST_DESCRIPTOR: usize = 3 + INLINE + Address::ENCODED_BYTES;
/// Covers the rounding of a leaf's tag table on both sides of a split.
const MARGIN: usize = 160;

pub(super) fn key_size(len: usize) -> usize {
    if len <= INLINE { 3 + len } else { OUT_OF_LINE }
}

pub(super) fn value_size(len: usize) -> usize {
    5 + match len {
        0..=INLINE => len,
        PAGE_BYTES => Address::ENCODED_BYTES + 32,
        _ => Address::ENCODED_BYTES,
    }
}

pub(super) fn overflow_pages(len: usize) -> u64 {
    if len <= INLINE {
        0
    } else {
        len.div_ceil(overflow::DATA) as u64
    }
}

pub(super) fn value_pages(len: usize) -> u64 {
    if len == PAGE_BYTES {
        1
    } else {
        overflow_pages(len)
    }
}

/// Live pages of edits whose final leaf is not yet known. External parts
/// are independent chains. Keep the split margin on leaves and separators;
/// copies of existing nodes use the shared commit scratch floor.
#[derive(Default)]
pub struct Growth {
    overflow: u64,
    leaf: usize,
    edits: usize,
}

impl Growth {
    pub fn add(&mut self, key: usize, value: Option<usize>, count: usize) {
        if let Some(value) = value {
            self.overflow += (overflow_pages(key) + value_pages(value)) * count as u64;
            self.leaf += count * (key_size(key) + value_size(value) + 3);
        }
        // A split or a removal can expose an existing, wider separator.
        self.edits += count;
    }

    /// Unknown prior rows may be inline even when their maximum is external.
    /// A packed page is special only when its length is known exactly.
    pub fn bounded(&mut self, key: usize, value: usize, count: usize) {
        self.add(key.min(INLINE), Some(value.min(INLINE)), count);
        self.overflow += (overflow_pages(key) + overflow_pages(value)) * count as u64;
    }

    pub(crate) fn pages(
        &self,
        reader: &impl PageRead,
        root: Option<Address>,
        capacity: u64,
    ) -> Result<u64> {
        if self.edits == 0 {
            return Ok(0);
        }
        // A newly packed branch holds at least seven descriptors except at
        // the root. Deletions can leave taller sparse paths, so cover those
        // too, including a root split while the decision is pending.
        let mut levels = 2 + u64::from(capacity.max(1).ilog(7));
        if let Some(root) = root {
            let header = codec::decode(&reader.read_page(root)?)?;
            levels = levels.max(u64::from(header.level) + 2);
        }
        let leaves = split_pages(0, self.leaf, self.leaf == 0, LARGEST_ENTRY);
        let branches = split_pages(
            0,
            self.edits * LARGEST_DESCRIPTOR,
            false,
            LARGEST_DESCRIPTOR,
        );
        // Only state-dependent edits lack a key to walk. Their destinations
        // can be disjoint, but at a given level there are at most as many
        // distinct nodes as the fanout above it permits. Repeated splits
        // of a single destination are covered by the encoded bytes above.
        let mut width = 1u64;
        let mut splits = 0;
        for _ in 0..levels {
            splits += width.min(self.edits as u64);
            width = width.saturating_mul((BODY_BYTES / (3 + Address::ENCODED_BYTES)) as u64);
        }
        Ok(self.overflow
            + leaves
            + branches
            + splits
            + levels_above(self.edits as u64, LARGEST_DESCRIPTOR))
    }
}

/// Pages a node of `used` bytes adds when `added` bytes reach it.
fn split_pages(used: usize, added: usize, fits: bool, largest: usize) -> u64 {
    if fits {
        return 0;
    }
    let most = BODY_BYTES - 2 * largest - MARGIN;
    let past_half = (2 * used).saturating_sub(BODY_BYTES + largest).min(most);
    ((past_half + 2 * added).div_ceil(most) as u64).max(1)
}

/// Pages of the new levels above a root that splits into `pages` more.
fn levels_above(pages: u64, descriptor: usize) -> u64 {
    let mut children = pages;
    let mut total = 0;
    while children != 0 {
        // A level above holds at least half a page of descriptors.
        let level = ((children + 1) * descriptor as u64).div_ceil(BODY_BYTES as u64 / 2);
        total += level;
        children = level - 1;
    }
    total
}

/// A node as the tree has it.
#[derive(Clone, Copy)]
struct Seed {
    address: Address,
    /// Index of the parent in the same plan.
    parent: Option<usize>,
    leaf: bool,
    /// Encoded bytes and entries.
    used: usize,
    count: usize,
    largest: usize,
    /// Longest key, as a node holds it.
    longest: usize,
}

#[derive(Clone, Copy)]
enum Step {
    Put {
        leaf: usize,
        added: usize,
        count: usize,
        entry: usize,
        descriptor: usize,
        /// At or before the last key of the leaf.
        within: bool,
        first: Option<usize>,
    },
    Remove {
        leaf: usize,
        first: usize,
    },
    Empty {
        key: usize,
        value: usize,
    },
}

type Loaded = (Address, Bounds, Node);
/// The nodes of the last walk, so that edits in one place read them once. They hold
/// for the generation they were read from: a later one may reuse their addresses.
#[derive(Default)]
pub(crate) struct Walked {
    generation: u64,
    path: Vec<Loaded>,
}

pub(crate) fn coalesce(edits: &mut Vec<(&[u8], Option<usize>)>) {
    // Stable, so the later of two edits of one key follows the earlier.
    edits.sort_by(|a, b| a.0.cmp(b.0));
    edits.dedup_by(|later, kept| {
        let same = later.0 == kept.0;
        if same {
            *kept = *later;
        }
        same
    });
}

/// What the tree says about one batch of edits.
pub(crate) struct Plan {
    root: Option<Address>,
    /// Levels of the tree that was read.
    height: u64,
    seeds: Vec<Seed>,
    steps: Vec<Step>,
    /// Overflow pages of the puts.
    pages: u64,
    walked: Walked,
    memory: Lease,
}

impl Plan {
    /// Memory a plan of `edits` can take, for the caller to lease first. The path that
    /// is read is added to the lease as it grows.
    pub(crate) fn memory(edits: usize) -> usize {
        let edit = size_of::<(&[u8], Option<usize>)>() + size_of::<Step>();
        edits.saturating_mul(edit + 2 * size_of::<Seed>() + 64)
    }

    /// Look up edits given in ascending key order as `(key, value length)`, `None` for a
    /// removal.
    pub(crate) fn read<'a, const OUTSTANDING: bool>(
        reader: &(impl PageRead + ?Sized),
        tree: Tree,
        generation: u64,
        walked: Walked,
        edits: impl IntoIterator<Item = (&'a [u8], Option<usize>)>,
        memory: Lease,
    ) -> Result<Self> {
        let mut plan = Self {
            root: tree.root,
            height: 0,
            seeds: Vec::new(),
            steps: Vec::new(),
            pages: 0,
            walked: Walked::default(),
            memory,
        };
        let Some(root) = tree.root else {
            plan.steps = edits
                .into_iter()
                .filter_map(|(key, value)| {
                    let value = value?;
                    plan.pages += overflow_pages(key.len()) + value_pages(value);
                    Some(Step::Empty {
                        key: key.len(),
                        value,
                    })
                })
                .collect();
            return Ok(plan);
        };
        let mut index = HashMap::new();
        let mut path = walked.path;
        if walked.generation != generation {
            path.clear();
        }
        let base = plan.memory.bytes();
        let mut charged = 0;
        for (key, value) in edits {
            descend(reader, root, &mut path, key)?;
            if path.len() > charged {
                charged = path.len();
                plan.memory.resize(base + charged * PAGE_BYTES)?;
            }
            plan.step(reader, &mut index, &path, key, value, OUTSTANDING)?;
        }
        if path.is_empty() {
            descend(reader, root, &mut path, &[])?;
        }
        plan.height = path
            .first()
            .map_or(0, |(_, _, node)| u64::from(node.level()) + 1);
        plan.walked = Walked { generation, path };
        Ok(plan)
    }

    fn step<R: PageRead + ?Sized>(
        &mut self,
        reader: &R,
        index: &mut HashMap<Address, usize>,
        path: &[Loaded],
        key: &[u8],
        value: Option<usize>,
        outstanding: bool,
    ) -> Result<()> {
        let Some((_, _, Node::Leaf(entries))) = path.last() else {
            return Err(Error::corruption("demand walk ended above a leaf"));
        };
        let (mut low, mut high) = (0, entries.len());
        let mut old = None;
        while low < high {
            let middle = low + (high - low) / 2;
            match entries[middle].key.compare(reader, key)? {
                Ordering::Less => low = middle + 1,
                Ordering::Greater => high = middle,
                Ordering::Equal => {
                    low = middle;
                    old = Some(&entries[middle]);
                    break;
                }
            }
        }
        let first = entries
            .first()
            .filter(|_| low == 0)
            .map(|e| Key::size(&e.key) + Address::ENCODED_BYTES);
        let Some(value_len) = value else {
            if let (Some(_), Some(first)) = (old, first) {
                let leaf = self.seed(index, path);
                self.steps.push(Step::Remove { leaf, first });
            }
            return Ok(());
        };
        // Outstanding records can run on any tree their predecessors leave, so
        // even an overwrite must cover both chains and insertion into a new leaf.
        let old = old.filter(|_| !outstanding);
        self.pages += value_pages(value_len);
        let value = value_size(value_len);
        let (added, count) = match old {
            Some(entry) => (value.saturating_sub(entry.value.size()), 0),
            None => {
                self.pages += overflow_pages(key.len());
                (key_size(key.len()) + value + 3, 1)
            }
        };
        if added == 0 {
            return Ok(());
        }
        let leaf = self.seed(index, path);
        self.steps.push(Step::Put {
            leaf,
            added,
            count,
            entry: key_size(key.len()) + value + 3,
            descriptor: key_size(key.len()) + Address::ENCODED_BYTES,
            within: low < entries.len(),
            first: first.filter(|_| old.is_none()),
        });
        Ok(())
    }

    /// The index of the leaf of `path`, recording the nodes of the path once.
    fn seed(&mut self, index: &mut HashMap<Address, usize>, path: &[Loaded]) -> usize {
        let mut parent = None;
        for (address, _, node) in path {
            let at = *index.entry(*address).or_insert_with(|| {
                let (leaf, used, count, largest, longest) = match node {
                    Node::Leaf(entries) => (
                        true,
                        entries.iter().map(|e| e.size() + 3).sum(),
                        entries.len(),
                        entries.iter().map(|e| e.size() + 3).max().unwrap_or(0),
                        entries.iter().map(|e| Key::size(&e.key)).max().unwrap_or(0),
                    ),
                    Node::Branch { children, .. } => (
                        false,
                        children.iter().map(|c| c.size()).sum(),
                        children.len(),
                        children.iter().map(|c| c.size()).max().unwrap_or(0),
                        children
                            .iter()
                            .map(|c| Key::size(&c.min))
                            .max()
                            .unwrap_or(0),
                    ),
                };
                self.seeds.push(Seed {
                    address: *address,
                    parent,
                    leaf,
                    used,
                    count,
                    largest,
                    longest,
                });
                self.seeds.len() - 1
            });
            parent = Some(at);
        }
        parent.unwrap_or(0)
    }

    pub(crate) fn root(&self) -> Option<Address> {
        self.root
    }

    /// Levels of the tree that was read.
    pub(crate) fn height(&self) -> u64 {
        self.height
    }
}

/// Pages edits can add to a tree of `height` levels that nothing else is known about: what a
/// batch is charged while an epoch changes the tree. Every removal counts, since the epoch
/// may hold its key.
///
/// A node splits into no more pages than the entries it gets, and each of those can reach
/// a full node of its own. So a level takes a page for every row, and one more for every
/// separator that a removal, or a key below the first one, widens under it.
pub(crate) fn any_tree(height: u64, edits: &[(&[u8], Option<usize>)]) -> u64 {
    let (mut rows, mut removed, mut pages) = (0u64, 0u64, 0u64);
    for &(key, value) in edits {
        match value {
            Some(value) => {
                rows += 1;
                pages += overflow_pages(key.len()) + value_pages(value);
            }
            None => removed += 1,
        }
    }
    let widened = removed + u64::from(rows != 0);
    let (mut level, mut total) = (rows, rows);
    for _ in 1..height.max(1) {
        level += widened;
        total += level;
    }
    total + levels_above(level, LARGEST_DESCRIPTOR) + pages
}

/// Extend or cut `path` so that it ends at the leaf of `key`.
fn descend<R: PageRead + ?Sized>(
    reader: &R,
    root: Address,
    path: &mut Vec<Loaded>,
    key: &[u8],
) -> Result<()> {
    while let Some((_, bounds, _)) = path.last() {
        let below = match &bounds.minimum {
            Some(min) => min.compare(reader, key)? == Ordering::Greater,
            None => false,
        };
        let past = match &bounds.upper {
            Some(upper) => upper.compare(reader, key)? != Ordering::Greater,
            None => false,
        };
        // The leftmost path also takes keys below every boundary.
        if !past && (!below || path.len() == 1) {
            break;
        }
        path.pop();
    }
    if path.is_empty() {
        let (frame, node) = path::load(reader, root, Bounds::default(), None, [], 0)?;
        path.push((root, frame.bounds, node));
    }
    loop {
        if path.len() > MAX_DEPTH {
            return Err(Error::corruption("tree depth limit"));
        }
        let Some((_, bounds, node)) = path.last() else {
            return Err(Error::corruption("demand walk lost its path"));
        };
        let Node::Branch { children, level } = node else {
            return Ok(());
        };
        let index = node.select(reader, key)?;
        let child = children[index].address;
        let below = bounds.child(children, index);
        let expected = level - 1;
        let (frame, next) = path::load(
            reader,
            child,
            below,
            Some(expected),
            path.iter().map(|(address, ..)| *address),
            path.len(),
        )?;
        path.push((child, frame.bounds, next));
    }
}

#[derive(Clone, Copy)]
struct Pending {
    seed: Seed,
    parent: Option<Address>,
    added: usize,
    added_count: usize,
    largest: usize,
    /// Encoded size of a descriptor this node gives its parent.
    descriptor: usize,
    pages: u64,
    /// A leaf whose pending keys all follow the last one it holds.
    appends: bool,
    /// Width already covered if the leaf can change its minimum.
    separator: Option<usize>,
    /// The undo log holds it already.
    saved: bool,
}

impl Pending {
    fn bound(&self) -> u64 {
        let Seed {
            leaf, used, count, ..
        } = self.seed;
        let fits = if leaf {
            let count = count + self.added_count;
            // `used` and `added` count three bytes of tag and offset for every entry.
            used + self.added + codec::leaf_tags_len(count).saturating_sub(count) <= BODY_BYTES
        } else {
            used + self.added <= BODY_BYTES
        };
        if fits {
            0
        } else if 2 * self.added <= BODY_BYTES - 2 * self.largest - MARGIN {
            1
        } else if self.appends {
            (used + self.added).div_ceil(BODY_BYTES - self.largest - MARGIN) as u64
        } else {
            split_pages(used, self.added, fits, self.largest)
        }
    }
}

/// Keep what `node` was before its first change since the last `keep`.
fn save(undo: &mut Vec<(Address, Option<Pending>)>, address: Address, node: &mut Pending) {
    if !node.saved {
        undo.push((address, Some(*node)));
        node.saved = true;
    }
}

/// Edits a count of a batch by itself reads before it forgets the nodes it has left.
const ALONE_EDITS: usize = 256;

/// The pages `edits` add to `tree` with nothing else pending, in memory that does not grow
/// with the batch: the keys ascend, so a node off the current path is never reached again.
/// Nothing is left to count a later batch on.
pub(crate) fn count_alone<R: PageRead + ?Sized>(
    reader: &R,
    tree: Tree,
    edits: &[(&[u8], Option<usize>)],
    lease: impl Fn(usize) -> Result<Lease>,
) -> Result<u64> {
    let _edits = lease(size_of_val(edits))?;
    let mut counted = Demand::new(tree.root, false, lease(0)?);
    for part in edits.chunks(ALONE_EDITS) {
        let memory = lease(Plan::memory(part.len()))?;
        let walked = counted.take_walked();
        let part = part.iter().copied();
        let mut plan = Plan::read::<false>(reader, tree, 0, walked, part, memory)?;
        counted.apply(&mut plan)?;
        counted.keep();
        let path = &counted.walked.path;
        counted
            .nodes
            .retain(|node, _| path.iter().any(|(address, ..)| address == node));
    }
    Ok(counted.total)
}

/// Bytes one node of the count takes, with its copy in the undo log.
const NODE_MEMORY: usize = 3 * (size_of::<(Address, Option<Pending>)>() + 8);

/// The pending set counted against one root.
pub(crate) struct Demand {
    root: Option<Address>,
    nodes: HashMap<Address, Pending>,
    total: u64,
    /// Bytes of a set pending on an empty tree.
    empty: usize,
    /// Puts are pending that were not counted here, so no leaf is known to only append.
    mixed: bool,
    /// Nodes as they were before the plans applied since the last `keep`.
    undo: Vec<(Address, Option<Pending>)>,
    /// `total` and `empty` at the last `keep`.
    kept: (u64, usize),
    walked: Walked,
    memory: Lease,
    /// What is pending was counted by `count_alone`, so no batch can be added to it.
    pub(crate) sealed: bool,
}

impl Demand {
    pub(crate) fn new(root: Option<Address>, mixed: bool, memory: Lease) -> Self {
        Self {
            root,
            nodes: HashMap::new(),
            total: 0,
            empty: 0,
            mixed,
            undo: Vec::new(),
            kept: (0, 0),
            walked: Walked::default(),
            memory,
            sealed: false,
        }
    }

    pub(crate) fn root(&self) -> Option<Address> {
        self.root
    }

    pub(crate) fn take_walked(&mut self) -> Walked {
        std::mem::take(&mut self.walked)
    }

    pub(crate) fn pages(&self) -> u64 {
        self.total
    }

    fn charge(&mut self, walked: usize, nodes: usize) -> Result<()> {
        self.memory
            .resize(walked * PAGE_BYTES + nodes * NODE_MEMORY)
    }

    /// The edits applied so far are pending.
    pub(crate) fn keep(&mut self) {
        for (address, _) in std::mem::take(&mut self.undo) {
            if let Some(node) = self.nodes.get_mut(&address) {
                node.saved = false;
            }
        }
        self.kept = (self.total, self.empty);
        // Giving memory back cannot fail.
        let _ = self.charge(self.walked.path.len(), self.nodes.len());
    }

    /// Forget the plans applied since the last `keep`: their edits were not accepted.
    pub(crate) fn undo(&mut self) {
        for (address, node) in self.undo.drain(..).rev() {
            match node {
                Some(node) => self.nodes.insert(address, node),
                None => self.nodes.remove(&address),
            };
        }
        (self.total, self.empty) = self.kept;
    }

    /// Add the edits of a plan of the same root. Fails, unchanged, if the count may not
    /// take the memory.
    pub(crate) fn apply(&mut self, plan: &mut Plan) -> Result<()> {
        let nodes = self.nodes.len() + plan.seeds.len();
        let walked = match plan.walked.path.len() {
            0 => self.walked.path.len(),
            read => read,
        };
        self.charge(walked, nodes)?;
        if !plan.walked.path.is_empty() {
            self.walked = std::mem::take(&mut plan.walked);
        }
        self.total += plan.pages;
        for step in &plan.steps {
            let (address, first) = match *step {
                Step::Empty { key, value } => {
                    self.add_to_empty(key, value);
                    continue;
                }
                Step::Put {
                    leaf,
                    added,
                    count,
                    entry,
                    descriptor,
                    within,
                    first,
                } => {
                    let address = self.enter(plan, leaf);
                    if within {
                        self.change(address, |node| node.appends = false);
                    }
                    self.grow(address, added, count, entry, descriptor);
                    (address, first)
                }
                Step::Remove { leaf, first } => (self.enter(plan, leaf), Some(first)),
            };
            self.widen(address, first);
        }
        Ok(())
    }

    fn change(&mut self, address: Address, change: impl FnOnce(&mut Pending)) {
        if let Some(node) = self.nodes.get_mut(&address) {
            save(&mut self.undo, address, node);
            change(node);
        }
    }

    /// Record the nodes above and including `plan.seeds[leaf]`; its address.
    fn enter(&mut self, plan: &Plan, leaf: usize) -> Address {
        let seed = plan.seeds[leaf];
        if self.nodes.contains_key(&seed.address) {
            return seed.address;
        }
        let parent = seed.parent.map(|parent| self.enter(plan, parent));
        self.undo.push((seed.address, None));
        self.nodes.insert(
            seed.address,
            Pending {
                seed,
                parent,
                added: 0,
                added_count: 0,
                largest: seed.largest,
                descriptor: seed.longest + Address::ENCODED_BYTES,
                pages: 0,
                appends: seed.leaf && !self.mixed,
                separator: None,
                saved: true,
            },
        );
        seed.address
    }

    /// A pending key can become the minimum in either edit order. If a subtree
    /// empties, a sibling minimum already known to its parent can take over.
    fn widen(&mut self, address: Address, first: Option<usize>) {
        let Some(node) = self.nodes.get(&address).copied() else {
            return;
        };
        let Some(covered) = node.separator.or(first) else {
            return;
        };
        let mut descriptor = node.descriptor;
        let mut parent = node.parent;
        while let Some(above) = parent.and_then(|p| self.nodes.get(&p)) {
            descriptor = descriptor.max(above.descriptor);
            parent = above.parent;
        }
        self.change(address, |node| node.separator = Some(descriptor));
        if descriptor <= covered {
            return;
        }
        let mut parent = node.parent;
        while let Some(address) = parent {
            self.grow(address, descriptor - covered, 0, descriptor, descriptor);
            parent = self.nodes.get(&address).and_then(|node| node.parent);
        }
    }

    fn grow(
        &mut self,
        mut address: Address,
        mut added: usize,
        mut count: usize,
        mut largest: usize,
        mut descriptor: usize,
    ) {
        loop {
            let Some(node) = self.nodes.get_mut(&address) else {
                return;
            };
            save(&mut self.undo, address, node);
            // What the node has passed up so far, and at what width.
            let before = (node.pages, node.descriptor);
            node.added += added;
            node.added_count += count;
            node.largest = node.largest.max(largest);
            node.descriptor = node.descriptor.max(descriptor);
            node.pages = node.bound().max(node.pages);
            let after = (node.pages, node.descriptor);
            self.total += after.0 - before.0;
            let Some(parent) = node.parent else {
                self.total += levels_above(after.0, after.1) - levels_above(before.0, before.1);
                return;
            };
            added = after.0 as usize * after.1 - before.0 as usize * before.1;
            if added == 0 {
                return;
            }
            count = (after.0 - before.0) as usize;
            largest = after.1;
            descriptor = after.1;
            address = parent;
        }
    }

    fn add_to_empty(&mut self, key_len: usize, value_len: usize) {
        if self.empty == 0 {
            self.total += 1;
        }
        let before = self.empty;
        self.empty += key_size(key_len) + value_size(value_len) + 3;
        let pages = |bytes: usize| {
            let leaves = split_pages(0, bytes, bytes + 32 <= BODY_BYTES, LARGEST_ENTRY);
            leaves + levels_above(leaves, LARGEST_DESCRIPTOR)
        };
        self.total += pages(self.empty) - pages(before);
    }
}
