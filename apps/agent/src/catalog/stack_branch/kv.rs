//! Resolve a named KV stack member before every operation. The shared backing
//! table is never selected by the gateway and its other partitions are private.
use super::{StackBranchService, cut::ResourceId, saga::member_scope};
use crate::table_runtime::TableRuntime;
use contracts::{
    branch::{BranchOwner, BranchRef, BranchStatus, DiffKey},
    branch_stack::{
        MemberService, StackAuthContext, StackMember, stack_member_branch_id, validate_stack_name,
    },
    table::{
        kv_branch::{Binding, KvBranchPort, Read, Selector},
        platform_specs::KVSTORE_DATA_TABLE,
        *,
    },
};
use kvstore::engine::schema::*;
use model::{Error, Result};
use std::sync::Arc;

struct Target {
    runtime: Arc<TableRuntime>,
    id: TableId,
    branch: BranchRef,
    stack: String,
}

impl StackBranchService {
    fn kv_target(&self, s: &Selector, pin: Option<&str>) -> Result<Target> {
        validate_stack_name(&s.stack)?;
        let ctx = StackAuthContext::new(&s.owner, BranchOwner::parse(&s.owner)?, &s.region);
        ctx.validate()?;
        if ctx.account != s.namespace {
            return Err(Error::Unauthorized);
        }
        let row = self
            .registry
            .get(&ctx, &s.stack)?
            .ok_or(Error::Unauthorized)?;
        Self::ready(&row)?;
        let stack = &row.stack;
        if pin.is_some_and(|p| p != stack.stack_id) || row.operation.is_some() {
            return Err(Error::Unauthorized);
        }
        let mut matches = stack
            .members
            .iter()
            .enumerate()
            .filter(|(_, m)| m.service == MemberService::Kv && m.resource == s.cluster);
        let (i, m) = matches.next().ok_or(Error::Unauthorized)?;
        if matches.next().is_some()
            || stack_member_branch_id(&stack.stack_id, m.service, i)? != m.branch_id
        {
            return Err(Error::Unauthorized);
        }
        self.verify_member_identity(&ctx.account, m)
            .map_err(|_| Error::Unauthorized)?;
        let ResourceId::Table(id) = row.index.identities[i] else {
            return Err(Error::Unauthorized);
        };
        let runtime = self.registry.directory.engine_for_table(id)?;
        let schema = self.registry.directory.get_table_schema(id)?;
        if schema.platform_service() != Some(PlatformService::Kvstore)
            || schema.name != KVSTORE_DATA_TABLE
        {
            return Err(Error::Unauthorized);
        }
        let branch = runtime.branch_store().get_branch(&m.branch_id)?;
        if branch.status != BranchStatus::Active
            || branch.scope != member_scope(m.service, &m.resource)
            || branch.owner != stack.owner
            || branch.base_generation != m.base_generation
            || branch.base_timestamp_ms != m.base_timestamp_ms
        {
            return Err(Error::Unauthorized);
        }
        let target = Target {
            runtime,
            id,
            branch,
            stack: stack.stack_id.clone(),
        };
        Ok(target)
    }

    pub(super) fn kv_diff_key(
        &self,
        account: &str,
        m: &StackMember,
        key: &DiffKey,
        root_only: bool,
    ) -> Result<Option<DiffKey>> {
        let DiffKey::Table { table, pk } = key else {
            return Err(Error::Unauthorized);
        };
        if table != KVSTORE_DATA_TABLE {
            return Err(Error::Unauthorized);
        }
        let (Some(AttributeValue::S(part)), Some(AttributeValue::S(sort))) =
            (pk.get(ATTR_PK), pk.get(ATTR_SK))
        else {
            return Err(Error::Unauthorized);
        };
        if root_only && sort != META_SK {
            return Ok(None);
        }
        let (ks, raw) = decode_partition(account, &m.resource, part, Some(sort))?;
        let raw = raw.ok_or(Error::Unauthorized)?;
        let (id, _) = self
            .branch_router
            .table_placement(&TableName::parse(table)?)?
            .ok_or(Error::NotFound)?;
        let runtime = self.registry.directory.engine_for_table(id)?;
        let req = GetItemReq {
            table_id: id,
            key: table_key(
                data_pk(&ks, &raw).map_err(|_| Error::Unauthorized)?,
                META_SK,
            ),
            consistent_read: true,
            projection_expr: Some(ATTR_TYPE.into()),
            expr_attr_names: Default::default(),
        };
        let ctx = TableBranchContext {
            branch_name: Some(m.branch_id.to_string()),
            as_of_ms: None,
        };
        let item = runtime
            .timed_read(|e| e.get_item_branch(&req, Some(&ctx)))?
            .item;
        let kind = match item.as_ref().and_then(|i| i.get(ATTR_TYPE)) {
            Some(AttributeValue::S(t)) => KeyType::from_tag(t).ok_or(Error::Unauthorized)?,
            None => KeyType::Deleted,
            _ => return Err(Error::Unauthorized),
        };
        Ok(Some(DiffKey::Kv {
            cluster: m.resource.clone(),
            db: ks.db,
            key: raw,
            r#type: kind.type_name().into(),
        }))
    }
}

// Round-trip through the RESP encoder so an alternative spelling cannot select another range.
fn decode_partition(
    account: &str,
    cluster: &str,
    pk: &str,
    sk: Option<&str>,
) -> Result<(Keyspace, Option<Vec<u8>>)> {
    let mut fields = pk.split(':');
    let (Some(kind), Some(ns), Some(name), Some(db), Some(suffix), None) = (
        fields.next(),
        fields.next(),
        fields.next(),
        fields.next(),
        fields.next(),
        fields.next(),
    ) else {
        return Err(Error::Unauthorized);
    };
    if account != ns || cluster != name {
        return Err(Error::Unauthorized);
    }
    let ks = Keyspace {
        namespace: ns.into(),
        cluster: name.into(),
        db: db.parse().map_err(|_| Error::Unauthorized)?,
    };
    let decode = |s: &str| decode_key_bytes(s).map_err(|_| Error::Unauthorized);
    let raw = match kind {
        "d" => {
            let key = decode(suffix)?;
            if data_pk(&ks, &key).as_deref() != Ok(pk)
                || sk.is_some_and(|s| {
                    !matches!(s, META_SK | WATERMARK_SK) && parse_subrow_version(s).is_none()
                })
            {
                return Err(Error::Unauthorized);
            }
            Some(key)
        }
        "K" => {
            let stripe = suffix.parse().map_err(|_| Error::Unauthorized)?;
            if stripe_pk(&ks, stripe).as_deref() != Ok(pk) {
                return Err(Error::Unauthorized);
            }
            if let Some(sk) = sk {
                let key = decode(sk)?;
                if key_index_key(&ks, &key) != Ok(table_key(pk, sk)) {
                    return Err(Error::Unauthorized);
                }
                Some(key)
            } else {
                None
            }
        }
        _ => return Err(Error::Unauthorized),
    };
    Ok((ks, raw))
}

fn validate_key(s: &Selector, key: &TableKey) -> Result<(u8, Vec<u8>)> {
    let (KeyScalar::String(pk), Some(KeyScalar::String(sk))) = (&key.pk, &key.sk) else {
        return Err(Error::Unauthorized);
    };
    let (ks, raw) = decode_partition(&s.namespace, &s.cluster, pk, Some(sk))?;
    Ok((ks.db, raw.ok_or(Error::Unauthorized)?))
}

impl KvBranchPort for StackBranchService {
    fn bind(&self, s: &Selector) -> Result<String> {
        Ok(self.kv_target(s, None)?.stack)
    }
    fn read(&self, b: &Binding, read: Read) -> Result<TableRpcResponse> {
        let s = &b.selector;
        let t = self.kv_target(s, Some(&b.incarnation))?;
        let ctx = TableBranchContext {
            branch_name: Some(t.branch.branch_id.to_string()),
            as_of_ms: None,
        };
        let get = |r: &GetItemReq| {
            if r.table_id != t.id {
                return Err(Error::Unauthorized);
            }
            validate_key(s, &r.key)?;
            t.runtime.timed_read(|e| e.get_item_branch(r, Some(&ctx)))
        };
        Ok(match read {
            Read::Check => TableRpcResponse::Ack,
            Read::Get(r) => TableRpcResponse::GetItem(get(&r)?),
            Read::Batch(r) => {
                r.validate()?;
                let [entry] = r.tables.as_slice() else {
                    return Err(Error::Unauthorized);
                };
                if entry.table_id != t.id {
                    return Err(Error::Unauthorized);
                }
                let mut items = Vec::new();
                for key in &entry.keys {
                    if let Some(item) = get(&GetItemReq {
                        table_id: t.id,
                        key: key.clone(),
                        consistent_read: true,
                        projection_expr: entry.projection_expr.clone(),
                        expr_attr_names: entry.expr_attr_names.clone(),
                    })?
                    .item
                    {
                        items.push(item)
                    }
                }
                TableRpcResponse::BatchGet(BatchGetResp {
                    tables: vec![BatchGetTableItems {
                        table_id: t.id,
                        items,
                        unprocessed_keys: vec![],
                    }],
                })
            }
            Read::Query(r) => {
                r.validate()?;
                if r.table_id != t.id || r.index_name.is_some() {
                    return Err(Error::Unauthorized);
                }
                let c = &r.key_condition;
                let token = extract_key_condition_pk_value_token(&c.expression, ATTR_PK, |a| {
                    c.expr_attr_names.get(a).map(String::as_str)
                })
                .ok_or(Error::Unauthorized)?;
                let Some(AttributeValue::S(pk)) = c.expr_attr_values.get(token) else {
                    return Err(Error::Unauthorized);
                };
                decode_partition(&s.namespace, &s.cluster, pk, None)?;
                if let Some(start) = &r.exclusive_start_key {
                    validate_key(s, start)?;
                    if start.pk != KeyScalar::String(pk.clone()) {
                        return Err(Error::Unauthorized);
                    }
                }
                TableRpcResponse::Query(t.runtime.timed_read(|e| e.query_branch(&r, Some(&ctx)))?)
            }
        })
    }
    fn transact(&self, b: &Binding, r: &TransactWriteReq) -> Result<()> {
        r.validate()?;
        let t = self.kv_target(&b.selector, Some(&b.incarnation))?;
        let schema = self.registry.directory.get_table_schema(t.id)?;
        // Each derived row must accompany a conditional root mutation for that
        // same binary key and logical database. M is permanent, even on DEL.
        let mut roots = std::collections::BTreeSet::new();
        let mut derived = std::collections::BTreeSet::new();
        for action in &r.items {
            if action.table_id() != t.id {
                return Err(Error::Unauthorized);
            }
            let put_key;
            let (key, condition, put) = match action.as_ref() {
                TransactWriteAction::Put {
                    item, condition, ..
                } => {
                    put_key = TableKey::from_item(item, &schema.key_schema)?;
                    (&put_key, condition.as_ref(), Some(item))
                }
                TransactWriteAction::Delete { key, condition, .. } => {
                    (key, condition.as_ref(), None)
                }
                TransactWriteAction::ConditionCheck { key, .. } => {
                    validate_key(&b.selector, key)?;
                    if key.sk != Some(KeyScalar::String(META_SK.into())) {
                        return Err(Error::Unauthorized);
                    }
                    continue;
                }
                _ => return Err(Error::Unauthorized),
            };
            let logical = validate_key(&b.selector, key)?;
            let (KeyScalar::String(pk), Some(KeyScalar::String(sk))) = (&key.pk, &key.sk) else {
                return Err(Error::Unauthorized);
            };
            if sk == META_SK {
                if condition.is_none() {
                    return Err(Error::Unauthorized);
                }
                roots.insert(logical);
            } else {
                if sk == WATERMARK_SK
                    && (condition.is_none() || !put.is_some_and(is_generation_watermark))
                {
                    return Err(Error::Unauthorized);
                }
                if pk.starts_with("K:")
                    && let Some(item) = put
                    && !matches!(item.get(ATTR_RAW_KEY),Some(AttributeValue::B(raw)) if *raw==logical.1)
                {
                    return Err(Error::Unauthorized);
                }
                derived.insert(logical);
            }
        }
        if !derived.is_subset(&roots) {
            return Err(Error::Unauthorized);
        }
        #[cfg(test)]
        self.crash_at(super::SagaFaultPoint::KvWriteResolved)?;
        t.runtime
            .engine()
            .transact_kv_branch(t.id, &t.stack, &t.branch, r, || {
                if t.runtime
                    .branch_store()
                    .get_snapshot_anchor(&t.stack)?
                    .is_some()
                {
                    return Err(Error::Unauthorized);
                }
                Ok(())
            })
    }
}
