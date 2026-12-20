//! Adaptive ASCII-insensitive first-match column slot lookup and indexing.

use crate::catalog::ColumnDef;
use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;

const DUP_BIT: usize = 1 << (usize::BITS - 1);

#[inline]
fn column_matches(qualifier: Option<&str>, name: &str, table: Option<&str>, col: &str) -> bool {
    name.eq_ignore_ascii_case(col)
        && table.is_none_or(|t| qualifier.is_some_and(|q| q.eq_ignore_ascii_case(t)))
}

#[inline]
fn hash_folded(seed: u64, table: Option<&str>, col: &str) -> u64 {
    const PRIME: u64 = 0x517c_c1b7_2722_0a95;
    let mut h = seed;
    for s in table.into_iter().chain(std::iter::once(col)) {
        for &b in s.as_bytes() {
            h = (h ^ u64::from(b.to_ascii_lowercase())).wrapping_mul(PRIME);
        }
        h = (h ^ 0xff).wrapping_mul(PRIME);
    }
    h ^ (h >> 32)
}

pub(crate) fn resolve_column_index(
    columns: &[(Option<String>, String)],
    table: Option<&str>,
    col: &str,
) -> Option<usize> {
    columns
        .iter()
        .position(|(q, n)| column_matches(q.as_deref(), n, table, col))
}

#[derive(Clone, Copy)]
enum Columns<'a> {
    Eval(&'a [(Option<String>, String)]),
    Table(&'a [ColumnDef]),
}

impl<'a> Columns<'a> {
    #[inline]
    fn len(self) -> usize {
        match self {
            Self::Eval(cols) => cols.len(),
            Self::Table(cols) => cols.len(),
        }
    }

    #[inline]
    fn get(self, idx: usize) -> (Option<&'a str>, &'a str) {
        match self {
            Self::Eval(cols) => (cols[idx].0.as_deref(), cols[idx].1.as_str()),
            Self::Table(cols) => (None, cols[idx].name.as_str()),
        }
    }

    #[inline]
    fn position(self, table: Option<&str>, col: &str) -> Option<usize> {
        match self {
            Self::Eval(cols) => resolve_column_index(cols, table, col),
            Self::Table(cols) => cols
                .iter()
                .position(|c| column_matches(None, &c.name, table, col)),
        }
    }

    #[inline]
    fn match_unique(self, table: Option<&str>, col: &str) -> Result<Option<usize>, ()> {
        if table.is_some() {
            return Ok(self.position(table, col));
        }
        let mut found = None;
        for idx in 0..self.len() {
            if self.get(idx).1.eq_ignore_ascii_case(col) {
                if found.is_some() {
                    return Err(());
                }
                found = Some(idx);
            }
        }
        Ok(found)
    }
}

struct SlotTable {
    seed: u64,
    slots: Vec<usize>,
}

impl SlotTable {
    fn probe(
        &self,
        columns: Columns<'_>,
        table: Option<&str>,
        col: &str,
    ) -> (usize, Option<usize>) {
        let mask = self.slots.len() - 1;
        let mut pos = (hash_folded(self.seed, table, col) as usize) & mask;
        loop {
            let entry = self.slots[pos];
            if entry == 0 {
                return (pos, None);
            }
            let idx = (entry & !DUP_BIT) - 1;
            let (q, n) = columns.get(idx);
            if column_matches(q, n, table, col) {
                return (pos, Some(idx));
            }
            pos = (pos + 1) & mask;
        }
    }

    fn build(columns: Columns<'_>, qualified: bool) -> Self {
        let cap = columns.len().saturating_mul(2).next_power_of_two();
        let mut this = Self {
            seed: RandomState::new().hash_one(0u64),
            slots: vec![0usize; cap],
        };
        for idx in 0..columns.len() {
            let (q, name) = columns.get(idx);
            let table = match (qualified, q) {
                (true, Some(q)) => Some(q),
                (true, None) => continue,
                (false, _) => None,
            };
            match this.probe(columns, table, name) {
                (pos, None) => this.slots[pos] = idx + 1,
                (pos, Some(_)) => this.slots[pos] |= DUP_BIT,
            }
        }
        this
    }
}

/// Per-binding column resolver using ASCII-insensitive first-match semantics.
/// Stays allocation-free for tiny or narrow bindings and lazily indexes wide repeated lookups.
pub(crate) struct ColumnIndex<'a> {
    columns: Columns<'a>,
    unqual_budget: usize,
    qual_budget: usize,
    by_name: Option<SlotTable>,
    by_qualified: Option<SlotTable>,
}

impl<'a> ColumnIndex<'a> {
    const MIN_INDEX_COLS: usize = 16;
    const LINEAR_LOOKUPS: usize = 2;

    pub(crate) fn new(columns: &'a [(Option<String>, String)]) -> Self {
        Self::with_columns(Columns::Eval(columns))
    }

    pub(crate) fn for_table(columns: &'a [ColumnDef]) -> Self {
        Self::with_columns(Columns::Table(columns))
    }

    fn with_columns(columns: Columns<'a>) -> Self {
        let budget = if columns.len() >= Self::MIN_INDEX_COLS {
            Self::LINEAR_LOOKUPS
        } else {
            usize::MAX
        };
        Self {
            columns,
            unqual_budget: budget,
            qual_budget: budget,
            by_name: None,
            by_qualified: None,
        }
    }

    #[inline]
    fn lookup(
        &mut self,
        table: Option<&str>,
        col: &str,
        unique: bool,
    ) -> Result<Option<usize>, ()> {
        let (budget, slot_table, qualified) = match table {
            Some(_) => (&mut self.qual_budget, &mut self.by_qualified, true),
            None => (&mut self.unqual_budget, &mut self.by_name, false),
        };
        if *budget > 0 {
            *budget -= 1;
            return if unique {
                self.columns.match_unique(table, col)
            } else {
                Ok(self.columns.position(table, col))
            };
        }
        let tbl = slot_table.get_or_insert_with(|| SlotTable::build(self.columns, qualified));
        match tbl.probe(self.columns, table, col) {
            (_, None) => Ok(None),
            (pos, Some(_)) if unique && table.is_none() && tbl.slots[pos] & DUP_BIT != 0 => Err(()),
            (_, Some(idx)) => Ok(Some(idx)),
        }
    }

    pub(crate) fn resolve(&mut self, table: Option<&str>, col: &str) -> Option<usize> {
        self.lookup(table, col, false).ok().flatten()
    }

    /// Resolves a column reference for join binding: `Ok(Some(idx))` for a unique unqualified
    /// match or qualified first match, `Ok(None)` when absent, and `Err(())` when an
    /// unqualified name matches multiple columns.
    pub(crate) fn resolve_unique(
        &mut self,
        table: Option<&str>,
        col: &str,
    ) -> Result<Option<usize>, ()> {
        self.lookup(table, col, true)
    }
}
