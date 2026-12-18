use super::super::{
    node::{Child, Key},
    path::Bounds,
};
use super::{Forest, Mutation, apply as apply_child, pack, unchanged};
use crate::{Address, Result, page::PageWrite};
use std::borrow::Cow;

pub(super) fn apply<W: PageWrite + ?Sized>(
    writer: &mut W,
    bounds: &Bounds,
    level: u8,
    original: Child,
    children: Vec<Child>,
    mutations: &[Mutation<'_>],
    ancestors: &mut Vec<Address>,
) -> Result<Forest> {
    let mut start = 0;
    let mut emitter = None::<pack::Branches>;
    let mut append_tail = false;
    for index in 0..children.len() {
        if start == mutations.len() {
            if let Some(emitter) = &mut emitter {
                for child in children[index..].iter().cloned() {
                    emitter.push(writer, child)?;
                }
            }
            break;
        }
        let child = &children[index];
        let end = if let Some(next) = children.get(index + 1) {
            let upper = match &next.min {
                Key::Inline(bytes) => Cow::Borrowed(bytes.as_slice()),
                _ => Cow::Owned(next.min.read(writer)?),
            };
            start + mutations[start..].partition_point(|mutation| mutation.key < upper.as_ref())
        } else {
            mutations.len()
        };
        if start == end {
            if let Some(emitter) = &mut emitter {
                emitter.push(writer, child.clone())?;
            }
            continue;
        }
        let result = apply_child(
            writer,
            child.address,
            bounds.child(&children, index),
            Some(child.level),
            &mutations[start..end],
            ancestors,
        )?;
        start = end;
        if result.changed {
            let out = match emitter.as_mut() {
                Some(out) => out,
                None => {
                    append_tail = index + 1 == children.len() && result.append_tail;
                    let mut output = pack::Branches::with_balance(level, !append_tail);
                    for previous in children.iter().take(index).cloned() {
                        output.push(writer, previous)?;
                    }
                    emitter.insert(output)
                }
            };
            for child in result.children {
                out.push(writer, child)?;
            }
        } else if let Some(emitter) = &mut emitter {
            emitter.push(writer, child.clone())?;
        }
    }
    match emitter {
        Some(emitter) => Ok(Forest {
            children: emitter.finish(writer)?,
            changed: true,
            append_tail,
        }),
        None => Ok(unchanged(Some(original))),
    }
}
