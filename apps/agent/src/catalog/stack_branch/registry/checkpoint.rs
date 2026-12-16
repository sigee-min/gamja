//! Encoding and reconstruction of the mutable stack checkpoint.
use super::*;

pub(in crate::catalog::stack_branch) fn encode_checkpoint(row: &StackRow, row_etag: u64) -> Item {
    let stack = &row.stack;
    let mut item = Item::new();
    if let Some(owner) = &stack.owner {
        item.insert(QUALIFIED_OWNER.into(), AttributeValue::S(owner.encode()));
    }
    item.insert(
        attrs::PK.to_owned(),
        AttributeValue::S(branch_stack_pk(&stack.account, &stack.name)),
    );
    item.insert(
        attrs::ACCOUNT.to_owned(),
        AttributeValue::S(stack.account.clone()),
    );
    item.insert(
        attrs::STACK_NAME.to_owned(),
        AttributeValue::S(stack.name.clone()),
    );
    item.insert(
        attrs::STACK_ID.to_owned(),
        AttributeValue::S(stack.stack_id.clone()),
    );
    item.insert(
        attrs::REGION.to_owned(),
        AttributeValue::S(stack.region.clone()),
    );
    item.insert(
        attrs::AS_OF_MS.to_owned(),
        AttributeValue::N(stack.as_of_ms.to_string()),
    );
    item.insert(
        attrs::STATE.to_owned(),
        AttributeValue::S(stack.state.as_str().to_owned()),
    );
    item.insert(
        attrs::STEP.to_owned(),
        AttributeValue::N(stack.step.to_string()),
    );
    item.insert(
        attrs::CREATED_AT_MS.to_owned(),
        AttributeValue::N(stack.created_at_ms.to_string()),
    );
    item.insert(
        attrs::UPDATED_AT_MS.to_owned(),
        AttributeValue::N(stack.updated_at_ms.to_string()),
    );
    item.insert(
        attrs::ROW_ETAG.to_owned(),
        AttributeValue::N(row_etag.to_string()),
    );
    item.insert(
        attrs::LEASE_EPOCH.to_owned(),
        AttributeValue::N(row.lease_epoch.to_string()),
    );
    item.insert(
        attrs::OWNER_PRINCIPAL.to_owned(),
        AttributeValue::S(stack.owner_principal.clone()),
    );
    item.insert(
        attrs::ANCHORED_COUNT.into(),
        AttributeValue::N(row.anchored_count.to_string()),
    );
    item.insert(
        attrs::CUTS_PUBLISHED.into(),
        AttributeValue::Bool(row.cuts_published),
    );
    if let Some(token) = &row.creation_token {
        item.insert(
            attrs::CREATION_TOKEN.to_owned(),
            AttributeValue::S(token.clone()),
        );
    }
    if let Some(reader) = &row.reader {
        item.insert("point_reader".into(), AttributeValue::S(reader.clone()));
    }
    if let Some((name, id)) = &row.source {
        item.insert("point_stack".into(), AttributeValue::S(name.clone()));
        item.insert("point_id".into(), AttributeValue::S(id.clone()));
    }
    if let Some(op) = &row.operation {
        item.insert("operation".into(), AttributeValue::S(op.clone()));
    }
    for (i, m) in stack
        .members
        .iter()
        .enumerate()
        .filter(|(_, m)| m.service == contracts::branch_stack::MemberService::Rdb)
    {
        item.insert(
            format!("sql_seq_{i}"),
            AttributeValue::N(m.base_generation.to_string()),
        );
    }
    if let Some(err) = &stack.error {
        item.insert(attrs::ERROR.to_owned(), AttributeValue::S(err.clone()));
    }
    #[cfg(test)]
    super::super::tests::measure_write(&item);
    item
}

pub(in crate::catalog::stack_branch) fn decode_row(
    item: &Item,
    members: Vec<StackMember>,
    mut shard_cuts: Vec<StackShardCut>,
) -> StackBranchResult<StackRow> {
    let index = PlanIndex::build(&members, &shard_cuts)?;
    let (stack, anchored_count) =
        decode_ref(item, members, &shard_cuts, |i, _| Ok(index.member_cuts[i]))?;
    for cut in shard_cuts.iter_mut().take(anchored_count) {
        cut.anchored = true;
    }
    let binding = |key: &str| {
        item.contains_key(key)
            .then(|| req_str(item, key))
            .transpose()
    };
    Ok(StackRow {
        creation_token: binding(attrs::CREATION_TOKEN)?,
        reader: binding("point_reader")?,
        source: match (binding("point_stack")?, binding("point_id")?) {
            (None, None) => None,
            (Some(name), Some(id)) => Some((name, id)),
            _ => {
                return Err(StackBranchError::Internal(
                    "incomplete restore point binding".into(),
                ));
            }
        },
        operation: opt_str(item, "operation"),
        index,
        anchored_count,
        cuts_published: plan::published(item)?,
        stack,
        row_etag: req_u64(item, attrs::ROW_ETAG)?,
        lease_epoch: req_u64(item, attrs::LEASE_EPOCH)?,
        shard_cuts,
    })
}

// Listings need the completed generations, but no recovery index or pin targets.
pub(in crate::catalog::stack_branch) fn decode_listing(
    item: &Item,
    members: Vec<StackMember>,
    cuts: Vec<StackShardCut>,
) -> StackBranchResult<StackRef> {
    req_u64(item, attrs::ROW_ETAG)?;
    req_u64(item, attrs::LEASE_EPOCH)?;
    if !cuts
        .windows(2)
        .all(|pair| pair[0].shard_id < pair[1].shard_id)
    {
        return Err(StackBranchError::Internal("unordered stack cuts".into()));
    }
    decode_ref(item, members, &cuts, |_, shard| {
        cuts.binary_search_by_key(&shard, |c| c.shard_id)
            .map_err(|_| StackBranchError::Internal(format!("missing cut for shard {shard}")))
    })
    .map(|(stack, _)| stack)
}

fn decode_ref(
    item: &Item,
    mut members: Vec<StackMember>,
    shard_cuts: &[StackShardCut],
    position: impl Fn(usize, u32) -> StackBranchResult<usize>,
) -> StackBranchResult<(StackRef, usize)> {
    let account = req_str(item, attrs::ACCOUNT)?;
    let name = req_str(item, attrs::STACK_NAME)?;
    let region = req_str(item, attrs::REGION)?;
    let anchored_count = req_u64(item, attrs::ANCHORED_COUNT)? as usize;
    let cuts_published = plan::published(item)?;
    let step = req_u64(item, attrs::STEP)?;
    let as_of_ms = req_u64(item, attrs::AS_OF_MS)?;
    if anchored_count > shard_cuts.len()
        || step > members.len() as u64
        || (!cuts_published && anchored_count != 0)
        || (step != 0 && anchored_count != shard_cuts.len())
    {
        return Err(StackBranchError::Internal(
            "invalid stack checkpoint".into(),
        ));
    }
    for (i, member) in members.iter_mut().enumerate() {
        let pos = position(i, member.shard_id)?;
        member.base_timestamp_ms = as_of_ms;
        if member.service == contracts::branch_stack::MemberService::Rdb {
            member.base_generation = req_u64(item, &format!("sql_seq_{i}"))?;
        } else if i < step as usize || item.contains_key("operation") {
            member.base_generation = shard_cuts[pos].base_generation;
        }
    }
    let arn = stack_arn(&region, &account, &name);
    let stack = StackRef {
        stack_id: req_str(item, attrs::STACK_ID)?,
        name,
        account,
        region,
        arn,
        as_of_ms,
        state: StackState::parse(&req_str(item, attrs::STATE)?)?,
        step: step as u32,
        members,
        created_at_ms: req_u64(item, attrs::CREATED_AT_MS)?,
        updated_at_ms: req_u64(item, attrs::UPDATED_AT_MS)?,
        owner_principal: req_str(item, attrs::OWNER_PRINCIPAL)?,
        owner: stored_owner(item),
        error: opt_str(item, attrs::ERROR),
    };
    Ok((stack, anchored_count))
}

pub(super) fn req_str(item: &Item, key: &str) -> StackBranchResult<String> {
    match item.get(key) {
        Some(AttributeValue::S(v)) => Ok(v.clone()),
        _ => Err(StackBranchError::Internal(format!(
            "corrupt stack row: missing string attribute '{key}'"
        ))),
    }
}

fn opt_str(item: &Item, key: &str) -> Option<String> {
    match item.get(key) {
        Some(AttributeValue::S(v)) => Some(v.clone()),
        _ => None,
    }
}

fn req_u64(item: &Item, key: &str) -> StackBranchResult<u64> {
    match item.get(key) {
        Some(AttributeValue::N(v)) => v.parse::<u64>().map_err(|_| {
            StackBranchError::Internal(format!("corrupt stack row: invalid u64 '{key}'"))
        }),
        _ => Err(StackBranchError::Internal(format!(
            "corrupt stack row: missing numeric attribute '{key}'"
        ))),
    }
}
