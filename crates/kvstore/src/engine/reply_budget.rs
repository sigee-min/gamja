//! Wire-byte budgeting for bounded RESP collection and scan replies.

use crate::resp::{RespValue, RespVersion, encoded_len, encoder::aggregate_header_len};
use std::slice::from_ref;

/// Remaining bytes after committed elements, excluding the variable-width outer header.
#[derive(Clone, Copy)]
pub(super) struct ReplyBudget {
    pub(super) remaining: usize,
    pub(super) version: RespVersion,
}

impl ReplyBudget {
    pub(super) fn new(limit: usize, version: RespVersion) -> Self {
        Self {
            remaining: limit,
            version,
        }
    }

    pub(super) fn page_limit(&self, max: usize) -> usize {
        // TablePort limits rows, not bytes. One row is the smallest probe.
        (self.remaining / contracts::table::MAX_ITEM_BYTES).clamp(1, max)
    }

    pub(super) fn next_batch<'a, T>(&self, rest: &mut &'a [T]) -> Option<&'a [T]> {
        let max = self.page_limit(contracts::table::MAX_BATCH_GET_ITEMS);
        (!rest.is_empty()).then(|| rest.split_off(..rest.len().min(max)))?
    }

    fn try_charge(
        &mut self,
        fixed: usize,
        hdr: usize,
        vals: &[RespValue],
    ) -> Result<(), RespValue> {
        self.remaining = vals
            .iter()
            .fold(self.remaining.checked_sub(fixed), |left, v| {
                left?.checked_sub(encoded_len(v, self.version))
            })
            .filter(|left| *left >= hdr)
            .ok_or_else(|| RespValue::error("ERR collection exceeds response frame limit"))?;
        Ok(())
    }

    pub(super) fn charge(&mut self, header: usize, values: &[RespValue]) -> Result<(), RespValue> {
        self.try_charge(0, header, values)
    }

    pub(super) fn reserve_scan_frame(&mut self, cursor: &RespValue) -> Result<(), RespValue> {
        let (outer, empty) = (aggregate_header_len(2), aggregate_header_len(0));
        self.try_charge(outer, empty, from_ref(cursor))
    }

    pub(super) fn replace_scan_cursor(
        &mut self,
        reserved: &RespValue,
        cursor: &RespValue,
        count: usize,
    ) -> Result<(), RespValue> {
        self.remaining += encoded_len(reserved, self.version);
        self.charge(aggregate_header_len(count), from_ref(cursor))
    }

    fn append<const N: usize>(
        &mut self,
        out: &mut Vec<RespValue>,
        vals: [RespValue; N],
        nested: bool,
    ) -> Result<(), RespValue> {
        let fixed = if nested { aggregate_header_len(N) } else { 0 };
        let header = aggregate_header_len(out.len() + if nested { 1 } else { N });
        self.try_charge(fixed, header, &vals)?;
        if nested {
            out.push(RespValue::Array(Vec::from(vals)));
        } else {
            out.extend(vals);
        }
        Ok(())
    }

    pub(super) fn push_scored(
        &mut self,
        out: &mut Vec<RespValue>,
        pair: [RespValue; 2],
    ) -> Result<(), RespValue> {
        self.append(out, pair, self.version == RespVersion::Resp3)
    }

    pub(super) fn push(
        &mut self,
        out: &mut Vec<RespValue>,
        value: RespValue,
    ) -> Result<(), RespValue> {
        self.append(out, [value], false)
    }

    pub(super) fn empty(mut self, value: RespValue) -> RespValue {
        self.charge(0, from_ref(&value))
            .map_or_else(|e| e, |()| value)
    }
}
