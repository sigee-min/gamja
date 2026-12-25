//! Sparse document projection preserving map hierarchy and list order.

use super::{
    ast::{AttrPath, PathSegment},
    parser,
};
use contracts::table::{AttributeValue, Item};
use model::{Error, Result};
use std::{
    borrow::{Borrow, Cow},
    collections::BTreeMap,
};

const PROJECTION_OVERLAP: &str = "two document paths overlap in a single projection expression";

/// Compiled `ProjectionExpression` with lexicographically sorted, disjoint paths.
#[derive(Clone, Debug)]
pub struct CompiledProjection {
    paths: Vec<AttrPath>,
}

impl CompiledProjection {
    /// Resolves aliases and rejects overlapping paths before reading any item.
    pub fn compile(projection_expr: &str, names: &BTreeMap<String, String>) -> Result<Self> {
        let mut paths = parser::parse_projection(projection_expr, names)?;
        sort_disjoint_paths(&mut paths, PROJECTION_OVERLAP)?;
        Ok(Self { paths })
    }

    pub(crate) fn roots(&self) -> impl Iterator<Item = &str> {
        self.paths.iter().filter_map(AttrPath::top_attr)
    }

    /// Applies the projection to `item`, returning a sparse `Item`.
    pub fn apply(&self, item: &Item) -> Result<Item> {
        Ok(project_map(Cow::Borrowed(item), &self.paths, 0))
    }

    /// Move selected leaves out of a newly decoded row. Even when the
    /// projection keeps a large binary, only one candidate owns its bytes.
    pub(crate) fn apply_owned(&self, item: Item) -> Item {
        project_map(Cow::Owned(item), &self.paths, 0)
    }
}

/// Extracts only the projected paths from `item`, preserving map hierarchy and list order.
pub fn apply_projection(item: &Item, paths: &[AttrPath]) -> Result<Item> {
    apply_uncompiled_projection(item, paths.iter())
}

/// Extracts only the projected path references from `item` without cloning `AttrPath` values.
pub fn apply_projection_refs(item: &Item, paths: &[&AttrPath]) -> Result<Item> {
    apply_uncompiled_projection(item, paths.iter().copied())
}

fn apply_uncompiled_projection<'a>(
    item: &Item,
    paths: impl Iterator<Item = &'a AttrPath>,
) -> Result<Item> {
    let mut paths: Vec<_> = paths.filter(|path| path.top_attr().is_some()).collect();
    sort_disjoint_paths(&mut paths, PROJECTION_OVERLAP)?;
    Ok(project_map(Cow::Borrowed(item), &paths, 0))
}

pub(crate) fn sort_disjoint_paths<P: Borrow<AttrPath>>(
    paths: &mut [P],
    overlap_message: &'static str,
) -> Result<()> {
    paths.sort_unstable_by(|a, b| a.borrow().0.cmp(&b.borrow().0));
    // A path precedes its descendants, which immediately follow it as a group.
    if paths
        .windows(2)
        .any(|pair| pair[0].borrow().overlaps(pair[1].borrow()))
    {
        return Err(Error::InvalidArgument(overlap_message.into()));
    }
    Ok(())
}

fn paths_by_segment<P: Borrow<AttrPath>>(
    paths: &[P],
    depth: usize,
) -> impl Iterator<Item = (&PathSegment, &[P])> {
    paths
        .chunk_by(move |a, b| a.borrow().0[depth] == b.borrow().0[depth])
        .map(move |group| (&group[0].borrow().0[depth], group))
}

fn project_map<P: Borrow<AttrPath>>(mut map: Cow<'_, Item>, paths: &[P], depth: usize) -> Item {
    let mut out = Item::new();
    for (segment, group) in paths_by_segment(paths, depth) {
        let PathSegment::Attr(name) = segment else {
            continue;
        };
        let (key, source) = match &mut map {
            Cow::Borrowed(item) => {
                let Some(value) = item.get(name) else {
                    continue;
                };
                (None, Cow::Borrowed(value))
            }
            Cow::Owned(item) => {
                let Some((key, value)) = item.remove_entry(name) else {
                    continue;
                };
                (Some(key), Cow::Owned(value))
            }
        };
        if let Some(value) = project_value(source, group, depth + 1) {
            out.insert(key.unwrap_or_else(|| name.clone()), value);
        }
    }
    out
}

fn project_value<P: Borrow<AttrPath>>(
    value: Cow<'_, AttributeValue>,
    paths: &[P],
    depth: usize,
) -> Option<AttributeValue> {
    if paths[0].borrow().0.len() == depth {
        return Some(value.into_owned());
    }

    match value {
        Cow::Borrowed(AttributeValue::M(map)) => Some(AttributeValue::M(project_map(
            Cow::Borrowed(map),
            paths,
            depth,
        ))),
        Cow::Owned(AttributeValue::M(map)) => Some(AttributeValue::M(project_map(
            Cow::Owned(map),
            paths,
            depth,
        ))),
        Cow::Borrowed(AttributeValue::L(list)) => Some(AttributeValue::L(project_list(
            Cow::Borrowed(list),
            paths,
            depth,
        ))),
        Cow::Owned(AttributeValue::L(list)) => Some(AttributeValue::L(project_list(
            Cow::Owned(list),
            paths,
            depth,
        ))),
        _ => None,
    }
    .filter(|v| match v {
        AttributeValue::M(map) => !map.is_empty(),
        AttributeValue::L(list) => !list.is_empty(),
        _ => false,
    })
}

fn project_list<P: Borrow<AttrPath>>(
    mut list: Cow<'_, [AttributeValue]>,
    paths: &[P],
    depth: usize,
) -> Vec<AttributeValue> {
    paths_by_segment(paths, depth)
        .filter_map(|(segment, group)| {
            let PathSegment::Index(index) = segment else {
                return None;
            };
            let source = match &mut list {
                Cow::Borrowed(values) => Cow::Borrowed(values.get(*index)?),
                // Keep original indices stable as later paths visit siblings.
                Cow::Owned(values) => Cow::Owned(std::mem::replace(
                    values.get_mut(*index)?,
                    AttributeValue::Null,
                )),
            };
            project_value(source, group, depth + 1)
        })
        .collect()
}
