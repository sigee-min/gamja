//! Database deletion planning and child partition enumeration.
//! Parent `publication::plan` dispatches here once; this leaf never re-enters
//! `plan` or executes writes.
use super::*;

impl RdbCatalog {
    // Read the uncached primary rows on every retry. Each removed page is
    // itself the durable child cursor; the parent remains closed throughout.
    pub(crate) fn drop_children(&self, id: u32) -> Result<Vec<Write>> {
        let tables = self.ensure_tables().map_err(Error::backend)?;
        let pk = id.to_string();
        let mut deletes = Vec::new();
        for (table_id, sort) in [
            (tables.indexes, "index_key"),
            (tables.tables, "table_key"),
            (tables.schemas, "schema_name"),
            (tables.snapshots, "snapshot_id"),
        ] {
            let page = self.client.tables().query_settled(&Self::partition(
                table_id,
                "db_id",
                &pk,
                16 - deletes.len(),
            ))?;
            if page.items.is_empty() && page.last_evaluated_key.is_some() {
                return Err(Error::conflict("incomplete database child scan"));
            }
            for row in page.items {
                let Some(AttributeValue::S(sk)) = row.get(sort) else {
                    return Err(Error::Unauthorized);
                };
                let cond = condition(Some(&row), "db_id")?;
                deletes.push(delete_write(table_id, key(&pk, Some(sk)), cond));
            }
            if deletes.len() == 16 || page.last_evaluated_key.is_some() {
                break;
            }
        }
        Ok(deletes)
    }
}

pub(super) fn plan(
    c: &MutationContext,
    table_id: TableId,
    mut a: Authority,
    row: Option<Item>,
    previous: Option<CatalogRecord>,
    incarnation: String,
    has_role_verifier: bool,
) -> Result<Outcome> {
    let Some(CatalogRecord::Database(db)) = previous else {
        return Err(Error::Unauthorized);
    };
    if !is_main_db(&db, &a.cluster.cluster_id, &c.name)
        || db.parent_db_id.is_some()
        || db.base_snapshot_seq != 0
        || has_role_verifier
        || c.target.target != "main"
        || incarnation.is_empty()
    {
        return Err(Error::Unauthorized);
    }
    let mut row = row.ok_or(Error::Unauthorized)?;
    let marker = AttributeValue::B(stack_rpc::encode(&(
        &c.operation_id,
        c.intent_digest()?,
        db.db_id,
        &incarnation,
    ))?);
    let cluster_key = key(&a.cluster.cluster_id, None);
    let target_key = key(&a.cluster.cluster_id, Some(&c.name));
    let close = match row.get(DROP) {
        Some(value) if value == &marker => None,
        Some(_) => return Err(Error::conflict("different database deletion")),
        None => {
            let check = condition(Some(&row), "cluster_id")?;
            row.insert(DROP.into(), marker);
            Some(vec![
                a.admin_check.clone(),
                a.advance_epoch()?.0,
                put_write(table_id, row.clone(), check),
            ])
        }
    };
    let (final_epoch, epoch) = a.advance_epoch()?;
    let check = condition(Some(&row), "cluster_id")?;
    let guards = vec![
        a.admin_check.clone(),
        check_write(a.cluster_id, cluster_key, epoch),
        check_write(table_id, target_key.clone(), check.clone()),
    ];
    let finish = vec![
        a.admin_check,
        final_epoch,
        delete_write(table_id, target_key, check),
    ];
    Ok(Outcome::DropDatabase(Box::new(DatabaseDrop {
        incarnation,
        db,
        close,
        guards,
        finish,
    })))
}
