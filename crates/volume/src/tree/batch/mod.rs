mod branch;
mod leaf;
mod memory;
mod pack;

use super::{
    MAX_DEPTH, MAX_VALUE_BYTES, Tree, WORKING_BYTES,
    node::{Child, Node},
    path::{self, Bounds},
    validate_key,
};
use crate::{Address, Error, Result, page::PageWrite};

#[derive(Clone, Copy, Debug)]
pub struct Mutation<'a> {
    pub key: &'a [u8],
    pub value: Option<&'a [u8]>,
}
pub(super) struct Forest {
    pub children: Vec<Child>,
    pub changed: bool,
    pub append_tail: bool,
}

impl Tree {
    /// Requested scratch bound excluding the caller's already bounded/leased mutation bytes.
    pub fn batch_working_bytes(count: usize) -> Result<usize> {
        count
            .checked_mul(1024)
            .and_then(|bytes| bytes.checked_add(WORKING_BYTES))
            .ok_or_else(|| Error::ResourceExhausted("tree batch scratch bound overflow".into()))
    }
    /// Page-body bytes that hold `rows` rows of adjacent keys, their out-of-line
    /// pages and the leaves that carry them after a split.
    pub(crate) fn row_cost(key_len: usize, value_len: usize, rows: usize) -> u64 {
        let out_of_line = |len: usize| {
            if len <= crate::tree::WISK_KEY_INLINE_MAX_BYTES {
                0
            } else if len == crate::PAGE_BYTES {
                1
            } else {
                len.div_ceil(super::overflow::DATA)
            }
        };
        // Entry tags, lengths and an address for each out-of-line part.
        let entry = 72
            + key_len.min(crate::tree::WISK_KEY_INLINE_MAX_BYTES)
            + value_len.min(crate::tree::WISK_KEY_INLINE_MAX_BYTES);
        let own = (out_of_line(key_len) + out_of_line(value_len)) * super::codec::BODY_BYTES;
        (rows as u64).saturating_mul((own + 2 * entry) as u64)
    }

    /// Pages that a [`Self::row_cost`] total occupies.
    pub(crate) fn pages_for(cost: u64) -> u64 {
        cost.div_ceil(super::codec::BODY_BYTES as u64)
    }

    /// Apply a sorted unique bounded batch; each touched leaf/ancestor is reconstructed once.
    /// Callers must bound/lease the input and reserve batch_working_bytes before invoking this method.
    pub fn apply_batch<W: PageWrite + ?Sized>(
        &self,
        writer: &mut W,
        mutations: &[Mutation<'_>],
    ) -> Result<Self> {
        self.apply_batch_retiring(writer, mutations, &mut Vec::new())
    }

    /// [`Self::apply_batch`] that also appends to `retired` every page of this tree
    /// that the returned tree no longer reaches.
    pub(crate) fn apply_batch_retiring<W: PageWrite + ?Sized>(
        &self,
        writer: &mut W,
        mutations: &[Mutation<'_>],
        retired: &mut Vec<Address>,
    ) -> Result<Self> {
        Self::batch_working_bytes(mutations.len())?;
        for mutation in mutations {
            validate_key(mutation.key)?;
            if mutation
                .value
                .is_some_and(|value| value.len() > MAX_VALUE_BYTES)
            {
                return Err(Error::InvalidArgument(
                    "tree batch value exceeds 65536 bytes".into(),
                ));
            }
        }
        if mutations.windows(2).any(|pair| pair[0].key >= pair[1].key) {
            return Err(Error::InvalidArgument(
                "tree batch keys must be strictly increasing".into(),
            ));
        }
        if mutations.is_empty() {
            return Ok(*self);
        }
        let forest = if let Some(root) = self.root {
            apply(
                writer,
                root,
                Bounds::default(),
                None,
                mutations,
                &mut Trail {
                    ancestors: Vec::with_capacity(MAX_DEPTH),
                    retired,
                },
            )?
        } else {
            leaf::apply(writer, None, Vec::new(), mutations, retired)?
        };
        if !forest.changed {
            return Ok(*self);
        }
        let mut roots = forest.children;
        loop {
            match roots.len() {
                0 => return Ok(Tree::empty()),
                1 => return super::mutate::collapse(writer, roots.remove(0)),
                _ => {}
            }
            let level = roots[0]
                .level
                .checked_add(1)
                .filter(|n| usize::from(*n) < MAX_DEPTH)
                .ok_or_else(|| Error::ResourceExhausted("batch tree depth limit reached".into()))?;
            let mut emitter = pack::Branches::new(level);
            for child in roots {
                emitter.push(writer, child)?;
            }
            roots = emitter.finish(writer)?;
        }
    }
}

/// The nodes above the one being applied, and the replaced pages found so far.
struct Trail<'a> {
    ancestors: Vec<Address>,
    retired: &'a mut Vec<Address>,
}

fn apply<W: PageWrite + ?Sized>(
    writer: &mut W,
    address: Address,
    bounds: Bounds,
    expected: Option<u8>,
    mutations: &[Mutation<'_>],
    trail: &mut Trail<'_>,
) -> Result<Forest> {
    let (frame, node) = path::load(
        writer,
        address,
        bounds,
        expected,
        trail.ancestors.iter().copied(),
        trail.ancestors.len(),
    )?;
    let original = Child {
        min: node.min().clone(),
        address,
        level: node.level(),
    };
    let forest = match node {
        Node::Leaf(entries) => {
            leaf::apply(writer, Some(original), entries, mutations, trail.retired)
        }
        Node::Branch { children, .. } => {
            let bounds = frame.bounds;
            let level = frame.level;
            // Owned node descriptors have already been checked; don't retain duplicate raw bytes
            // while descending. This pays for the bounded deferred branch tail buffer.
            drop(frame.page);
            trail.ancestors.push(address);
            let result =
                branch::apply(writer, &bounds, level, original, children, mutations, trail);
            trail.ancestors.pop();
            result
        }
    }?;
    // A rewritten node is replaced; an unchanged one is shared with the new tree.
    if forest.changed {
        trail.retired.push(address);
    }
    Ok(forest)
}
pub(super) fn unchanged(original: Option<Child>) -> Forest {
    Forest {
        children: original.into_iter().collect(),
        changed: false,
        append_tail: false,
    }
}
