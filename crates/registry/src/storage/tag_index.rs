use super::{RepoRecord, encoded, extract_val, map_table_err, tag_sk};
use crate::{
    manifest::{Record, Tag},
    server::State,
    wire::{Error, Result},
};
use contracts::table::{AttributeValue as A, Item, KeyCondition, QueryReq};
use model::ChunkId;
use std::collections::BTreeMap;

// The existing by_digest projection is maintained by the tag row transaction.
// A retag moves its membership, and a repush gets a disjoint partition.
fn partition(repo: &str, digest: &str, incarnation: &str) -> String {
    format!("{repo}/{digest}/{incarnation}")
}

pub(super) fn tag_item(repo: &RepoRecord, tag: &Tag) -> Result<Item> {
    let bytes = encoded(tag)?;
    let rev = ChunkId::from_bytes(&bytes);
    Ok(BTreeMap::from([
        ("repo".into(), A::S(repo.name.clone())),
        ("tag".into(), A::S(tag_sk(&tag.name))),
        (
            "digest".into(),
            A::S(partition(&repo.incarnation, &tag.digest, &tag.incarnation)),
        ),
        ("repo_tag".into(), A::S(tag.name.clone())),
        ("val".into(), A::B(bytes)),
        ("rev".into(), A::B(rev.0.to_vec())),
    ]))
}

pub(super) fn extract_tag(item: &Item) -> Result<(Tag, ChunkId)> {
    let (tag, rev) = extract_val::<Tag>(item)?;
    let Some(A::S(projection)) = item.get("digest") else {
        return Err(Error::unknown());
    };
    let (owner, _) = projection.split_once('/').ok_or_else(Error::unknown)?;
    if !crate::wire::valid_id(owner)
        || projection != &partition(owner, &tag.digest, &tag.incarnation)
        || item.get("repo_tag") != Some(&A::S(tag.name.clone()))
        || item.get("tag") != Some(&A::S(tag_sk(&tag.name)))
    {
        return Err(Error::new(500, "UNKNOWN", "inconsistent tag index"));
    }
    Ok((tag, rev))
}

pub(crate) fn digest_tags(
    state: &State,
    repo: &RepoRecord,
    record: &Record,
    after: Option<&str>,
    limit: usize,
) -> Result<Vec<String>> {
    let Some(table_id) = state.tables.tags_opt().map_err(map_table_err)? else {
        return Ok(vec![]);
    };
    let pk = partition(&repo.incarnation, &record.digest, &record.incarnation);
    let mut values = BTreeMap::from([(":d".into(), A::S(pk))]);
    let expression = if let Some(t) = after {
        values.insert(":t".into(), A::S(t.into()));
        "digest = :d AND repo_tag > :t"
    } else {
        "digest = :d"
    };
    let resp = state
        .tables
        .client
        .tables()
        .query(&QueryReq {
            table_id,
            index_name: Some("by_digest".into()),
            key_condition: KeyCondition {
                expression: expression.into(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: values,
            },
            filter: None,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: false,
            scan_index_forward: true,
            limit,
            exclusive_start_key: None,
        })
        .map_err(map_table_err)?;
    if resp.items.len() < limit && resp.last_evaluated_key.is_some() {
        return Err(Error::new(500, "UNKNOWN", "incomplete tag index page"));
    }
    resp.items
        .into_iter()
        .map(|item| {
            let (tag, _) = extract_tag(&item)?;
            if tag.incarnation != record.incarnation || tag.digest != record.digest {
                return Err(Error::new(500, "UNKNOWN", "inconsistent tag index"));
            }
            Ok(tag.name)
        })
        .collect()
}
