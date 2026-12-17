//! Bounded, permission-filtered prefix pages. No data-sized folder set or cursor history.
use super::catalog::{Catalog, Entry, Page};
use auth::user::Access;
use model::{Error, Result};
use serde::Serialize;

#[derive(Serialize)]
pub(crate) struct Listing {
    pub objects: Vec<Entry>,
    pub prefixes: Vec<String>,
    pub next_cursor: Option<String>,
}
pub(crate) fn list(
    catalog: &dyn Catalog,
    access: &Access,
    bucket: &str,
    prefix: &str,
    after: Option<&str>,
    limit: usize,
    folders: bool,
) -> Result<Listing> {
    if !folders {
        let mut page = catalog.list(bucket, prefix, after, limit)?;
        validate(&page, limit)?;
        page.objects.retain(|o| access.visible(bucket, &o.key));
        return Ok(Listing {
            objects: page.objects,
            prefixes: Vec::new(),
            next_cursor: page.next_cursor,
        });
    }
    let mut result = Listing {
        objects: Vec::new(),
        prefixes: Vec::new(),
        next_cursor: None,
    };
    let mut position = after.map(str::to_owned);
    let mut scanned = 0;
    loop {
        let page = catalog.list(bucket, prefix, position.as_deref(), 64)?;
        validate(&page, 64)?;
        let mut previous = position.as_deref();
        for o in &page.objects {
            if !o.key.starts_with(prefix) || previous.is_some_and(|p| o.key.as_str() <= p) {
                return Err(Error::Corruption(
                    "catalog keys must increase within the requested prefix".into(),
                ));
            }
            previous = Some(&o.key);
        }
        let Some(last) = page.objects.last() else {
            if page.next_cursor.is_some() {
                return Err(Error::Corruption("catalog cursor without rows".into()));
            }
            return Ok(result);
        };
        let last_key = last.key.clone();
        for o in page.objects {
            scanned += 1;
            if position.as_ref().is_none_or(|p| o.key > *p) {
                position = Some(o.key.clone());
                // Filter first: a denied key must not expose its parent folder name.
                if access.visible(bucket, &o.key) {
                    if let Some(slash) = o.key[prefix.len()..].find('/') {
                        let folder = o.key[..prefix.len() + slash + 1].to_owned();
                        position = Some(prefix_upper_bound(&folder));
                        result.prefixes.push(folder);
                    } else {
                        result.objects.push(o);
                    }
                }
            }
            if result.objects.len() + result.prefixes.len() >= limit || scanned >= 256 {
                if position.as_ref().is_some_and(|p| last_key > *p) || page.next_cursor.is_some() {
                    result.next_cursor = position;
                }
                return Ok(result);
            }
        }
        if page.next_cursor.is_none() {
            return Ok(result);
        }
    }
}
fn validate(page: &Page, limit: usize) -> Result<()> {
    if page.objects.len() > limit
        || page.objects.iter().any(|o| {
            o.key.is_empty()
                || o.key.len() > 4096
                || o.version.as_ref().is_some_and(|h| h.len() > 128)
                || o.content_hash.as_ref().is_some_and(|h| h.len() > 128)
        })
        || page.next_cursor.as_ref().is_some_and(|s| s.len() > 4096)
    {
        return Err(Error::ResourceExhausted(
            "catalog response exceeds bounds".into(),
        ));
    }
    Ok(())
}
// Exact inclusive upper bound for UTF-8 keys <=4096 bytes starting with this prefix.
// Advancing past it skips even a huge folder without scanning its children or skipping its sibling.
fn prefix_upper_bound(prefix: &str) -> String {
    let mut bound = prefix.to_owned();
    while bound.len() + 4 <= 4096 {
        bound.push('\u{10ffff}');
    }
    match 4096 - bound.len() {
        3 => bound.push('\u{ffff}'),
        2 => bound.push('\u{7ff}'),
        1 => bound.push('\u{7f}'),
        _ => {}
    }
    bound
}

