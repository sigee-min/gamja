use super::super::node::{Child, Entry, Key, Value};
use super::{Forest, Mutation, pack, unchanged};
use crate::{Address, Result, page::PageWrite};
use std::cmp::Ordering;

pub(super) fn apply<W: PageWrite + ?Sized>(
    writer: &mut W,
    original: Option<Child>,
    entries: Vec<Entry>,
    mutations: &[Mutation<'_>],
    retired: &mut Vec<Address>,
) -> Result<Forest> {
    let append_tail = match entries.last() {
        Some(entry) => entry.key.compare(writer, mutations[0].key)? == Ordering::Less,
        None => true,
    };
    let capacity = entries
        .len()
        .checked_add(mutations.iter().filter(|m| m.value.is_some()).count())
        .ok_or_else(|| crate::Error::corruption("batch leaf capacity overflow"))?;
    let mut out = Vec::with_capacity(capacity);
    let mut old = entries.into_iter().peekable();
    let mut changed = false;
    for mutation in mutations {
        let equal = loop {
            let Some(entry) = old.peek() else {
                break false;
            };
            match entry.key.compare(writer, mutation.key)? {
                Ordering::Less => {
                    if let Some(entry) = old.next() {
                        out.push(entry);
                    }
                }
                Ordering::Equal => break true,
                Ordering::Greater => break false,
            }
        };
        if equal {
            let Some(mut entry) = old.next() else {
                break;
            };
            let mut retire = |page| {
                retired.push(page);
                Ok(())
            };
            match mutation.value {
                // Separators are rebuilt from the surviving minima, so a deleted
                // entry's key chain goes with it.
                None => {
                    entry.key.visit(writer, &mut retire)?;
                    entry.value.visit(writer, &mut retire)?;
                    changed = true;
                }
                Some(bytes) => {
                    if !entry.value.equals(writer, bytes)? {
                        entry.value.visit(writer, &mut retire)?;
                        entry.value = Value::create(writer, bytes)?;
                        changed = true;
                    }
                    out.push(entry);
                }
            }
        } else if let Some(value) = mutation.value {
            out.push(Entry {
                key: Key::create(writer, mutation.key)?,
                value: Value::create(writer, value)?,
            });
            changed = true;
        }
    }
    out.extend(old);
    if !changed {
        return Ok(unchanged(original));
    }
    Ok(Forest {
        children: pack::leaves(writer, out, !append_tail)?,
        changed: true,
        append_tail,
    })
}
