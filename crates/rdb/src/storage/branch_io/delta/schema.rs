use crate::catalog::{DatabaseMeta, RdbCatalog, TableMeta};
use contracts::branch::{BranchDiffEntry, BranchDiffKind::*, DiffKey, MemberService};
use model::{Error, Result};
use std::collections::BTreeMap;

pub(super) fn compare(
    cat: &RdbCatalog,
    main: &DatabaseMeta,
    child: &DatabaseMeta,
) -> Result<(BTreeMap<u32, TableMeta>, Vec<BranchDiffEntry>, bool)> {
    let tables = cat.list_tables(main.db_id).map_err(Error::backend)?;
    let tables: BTreeMap<_, _> = tables.into_iter().map(|t| (t.table_oid, t)).collect();
    let mut other = BTreeMap::new();
    for mut t in cat.list_tables(child.db_id).map_err(Error::backend)? {
        t.db_id = main.db_id;
        other.insert(t.table_oid, t);
    }
    let mut drift = Vec::new();
    let mut push = |schema: &str, table: &str, change| {
        drift.push(BranchDiffEntry {
            service: MemberService::Rdb,
            key: DiffKey::RdbSchema {
                database: main.name.clone(),
                schema: schema.into(),
                table: table.into(),
            },
            change,
            base_etag: None,
            branch_etag: None,
            main_etag: None,
        });
    };
    for (oid, t) in &tables {
        match other.remove(oid) {
            None => push(&t.schema_name, &t.name, Deleted),
            Some(c) if &c != t => push(&t.schema_name, &t.name, Modified),
            _ => {}
        }
    }
    for t in other.values() {
        push(&t.schema_name, &t.name, Added);
    }
    let mut schemas = cat.list_schemas(child.db_id).map_err(Error::backend)?;
    schemas.iter_mut().for_each(|s| s.db_id = main.db_id);
    let mut child_idx = cat.list_indexes(child.db_id).map_err(Error::backend)?;
    child_idx.iter_mut().for_each(|i| i.db_id = main.db_id);
    let main_idx = cat.list_indexes(main.db_id).map_err(Error::backend)?;
    if schemas != cat.list_schemas(main.db_id).map_err(Error::backend)?
        || child_idx != main_idx
        || main.extensions != child.extensions
    {
        push("", "", Modified);
    }
    Ok((tables, drift, main_idx.iter().any(|i| i.unique)))
}
