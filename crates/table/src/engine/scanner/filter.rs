#![forbid(unsafe_code)]
//! Bounded page collection, filter/projection compilation, sort-key bounds, and scan segmentation.

use crate::{
    expr::{CompiledFilter, CompiledProjection, SortKeyCondition},
    keys,
};
use contracts::table::{FilterExpr, Item, KeyScalar, QueryResp, ScanResp, TableKey};
use model::{Error, Result};
use std::{borrow::Cow, collections::BTreeMap};

pub(crate) type KeyRangeBounds<'a> = (Cow<'a, [u8]>, Option<Vec<u8>>);

/// Collects a page of items under a pre-filter evaluation budget.
pub(crate) struct PageCollector<'a> {
    limit: usize,
    filter: Option<&'a CompiledFilter<'a>>,
    proj: Option<&'a CompiledProjection>,
    items: Vec<Item>,
    scanned_count: usize,
    last_key: Option<TableKey>,
    has_more: bool,
}

impl<'a> PageCollector<'a> {
    pub(crate) fn new(
        limit: usize,
        filter: Option<&'a CompiledFilter<'a>>,
        proj: Option<&'a CompiledProjection>,
    ) -> Self {
        Self {
            limit,
            filter,
            proj,
            items: Vec::with_capacity(limit.min(128)),
            scanned_count: 0,
            last_key: None,
            has_more: false,
        }
    }

    pub(crate) fn is_full(&self) -> bool {
        self.scanned_count >= self.limit
    }

    #[inline]
    pub(crate) fn has_budget(&mut self) -> bool {
        if self.is_full() {
            self.has_more = true;
            return false;
        }
        true
    }

    // Only the final evaluated entry can become a continuation. Capture its
    // position before filtering, even when no item is returned to the caller.
    pub(crate) fn accept_secondary(
        &mut self,
        pk: KeyScalar,
        item: Item,
        position: impl FnOnce(&KeyScalar) -> Result<Vec<u8>>,
    ) -> Result<()> {
        if self.evaluate_secondary(pk, &item, position)? {
            self.push(item);
        }
        Ok(())
    }

    pub(super) fn evaluate_secondary(
        &mut self,
        pk: KeyScalar,
        item: &Item,
        position: impl FnOnce(&KeyScalar) -> Result<Vec<u8>>,
    ) -> Result<bool> {
        let sk = if self.scanned_count + 1 == self.limit {
            Some(KeyScalar::Binary(position(&pk)?))
        } else {
            None
        };
        self.evaluate(TableKey { pk, sk }, item)
    }

    pub(crate) fn accept(&mut self, key: TableKey, item: Item) -> Result<()> {
        if self.evaluate(key, &item)? {
            self.push(item);
        }
        Ok(())
    }

    fn evaluate(&mut self, key: TableKey, item: &Item) -> Result<bool> {
        self.scanned_count += 1;
        self.last_key = Some(key);
        self.filter.map_or(Ok(true), |f| f.eval(item))
    }

    pub(super) fn push(&mut self, item: Item) {
        let projected = match self.proj {
            Some(p) => p.apply_owned(item),
            None => item,
        };
        self.items.push(projected);
    }

    pub(crate) fn into_query_resp(self) -> QueryResp {
        QueryResp {
            items: self.items,
            last_evaluated_key: if self.has_more { self.last_key } else { None },
            scanned_count: self.scanned_count,
        }
    }

    pub(crate) fn into_scan_resp(self) -> ScanResp {
        // A full partition page can be followed by rows in a later partition.
        let last_evaluated_key = if self.is_full() { self.last_key } else { None };
        ScanResp {
            items: self.items,
            last_evaluated_key,
            scanned_count: self.scanned_count,
        }
    }
}

pub(super) fn compile_filter_and_projection<'a>(
    key_cond_names: Option<&BTreeMap<String, String>>,
    filter: Option<&'a FilterExpr>,
    req_names: &BTreeMap<String, String>,
    projection_expr: Option<&str>,
) -> Result<(Option<CompiledFilter<'a>>, Option<CompiledProjection>)> {
    let compiled_filter = filter.map(CompiledFilter::compile).transpose()?;
    let compiled_proj = match projection_expr {
        Some(p) => {
            let mut merged = BTreeMap::new();
            if let Some(kc) = key_cond_names {
                for (k, v) in kc {
                    merged.insert(k.clone(), v.clone());
                }
            }
            if let Some(f) = filter {
                for (k, v) in &f.expr_attr_names {
                    merged.insert(k.clone(), v.clone());
                }
            }
            for (k, v) in req_names {
                merged.insert(k.clone(), v.clone());
            }
            Some(CompiledProjection::compile(p, &merged)?)
        }
        None => None,
    };
    Ok((compiled_filter, compiled_proj))
}

fn sk_bounds_inner<'a>(
    prefix: &'a [u8],
    sk_cond: Option<&SortKeyCondition>,
    trailing_slash: bool,
    gt_overflow_msg: &'static str,
) -> Result<KeyRangeBounds<'a>> {
    let full_end = keys::prefix_end(prefix);
    let Some(cond) = sk_cond else {
        return Ok((Cow::Borrowed(prefix), full_end));
    };
    let join = |sk: &KeyScalar| -> Result<Vec<u8>> {
        let encoded = sk.encode_order_key()?;
        let mut out =
            Vec::with_capacity(prefix.len() + encoded.len() + usize::from(trailing_slash));
        out.extend_from_slice(prefix);
        out.extend_from_slice(&encoded);
        if trailing_slash {
            out.push(b'/');
        }
        Ok(out)
    };
    match cond {
        SortKeyCondition::Eq(v) => {
            let s = join(v)?;
            let e = keys::prefix_end(&s);
            Ok((Cow::Owned(s), e))
        }
        SortKeyCondition::Lt(v) => Ok((Cow::Borrowed(prefix), Some(join(v)?))),
        SortKeyCondition::Le(v) => Ok((Cow::Borrowed(prefix), keys::prefix_end(&join(v)?))),
        SortKeyCondition::Gt(v) => {
            let s = keys::prefix_end(&join(v)?)
                .ok_or(Error::InvalidArgument(gt_overflow_msg.into()))?;
            Ok((Cow::Owned(s), full_end))
        }
        SortKeyCondition::Ge(v) => Ok((Cow::Owned(join(v)?), full_end)),
        SortKeyCondition::Between { low, high } => {
            let s = join(low)?;
            let e = keys::prefix_end(&join(high)?);
            Ok((Cow::Owned(s), e))
        }
        SortKeyCondition::BeginsWith(pfx) => {
            let encoded = keys::encode_scalar_prefix(pfx)?;
            let mut s = Vec::with_capacity(prefix.len() + encoded.len());
            s.extend_from_slice(prefix);
            s.extend_from_slice(&encoded);
            let e = keys::prefix_end(&s);
            Ok((Cow::Owned(s), e))
        }
    }
}

pub(crate) fn primary_sk_bounds<'a>(
    prefix: &'a [u8],
    sk_cond: Option<&SortKeyCondition>,
) -> Result<KeyRangeBounds<'a>> {
    sk_bounds_inner(prefix, sk_cond, false, "sort key Gt bound overflow")
}

pub(crate) fn lsi_sk_bounds<'a>(
    prefix: &'a [u8],
    sk_cond: Option<&SortKeyCondition>,
) -> Result<KeyRangeBounds<'a>> {
    sk_bounds_inner(prefix, sk_cond, true, "LSI sort key Gt bound overflow")
}

pub(crate) fn gsi_sk_bounds<'a>(
    prefix: &'a [u8],
    sk_cond: Option<&SortKeyCondition>,
) -> Result<KeyRangeBounds<'a>> {
    sk_bounds_inner(prefix, sk_cond, true, "GSI sort key Gt bound overflow")
}

pub(crate) use contracts::table::expr::scan_segment as pk_segment;
