//! Event trigger driver: Event Source Mappings (SQS, TableStream, Schedule) and
//! S3 bucket notification rules with CAS/version preconditions.
mod s3_xml;

use super::*;
use contracts::{
    authz::parse_arn, notification::FunctionNotificationRule, sqs::canonical_queue_arn,
};

const ESM_PATH: &str = "/2015-03-31/event-source-mappings";
const DEFAULT_DLQ: &str = "default-dlq";
const DEFAULT_SQS_BATCH_SIZE: u64 = 10;
const DEFAULT_STREAM_BATCH_SIZE: u64 = 100;

fn desired_source_kind(node: &ResourceNode) -> Option<&'static str> {
    let src = &node.desired["source"];
    ["s3", "sqs", "tableStream", "schedule"]
        .into_iter()
        .find(|k| src.get(*k).is_some())
}

fn is_s3_node(node: &ResourceNode, id: Option<&PhysicalId>) -> bool {
    if let Some(existing) = id {
        return existing.0.contains("/stack:");
    }
    if node.desired["source"].is_object() {
        return node.desired["source"].get("s3").is_some();
    }
    node.desired["publication"]["kind"] == "s3"
}

fn owned_rule_id(stack: &str, logical: &str) -> String {
    format!("stack:{stack}:{logical}")
}

fn s3_physical_id(bucket_id: &str, stack: &str, logical: &str) -> String {
    format!("{bucket_id}/{}", owned_rule_id(stack, logical))
}

fn split_s3_id(id: &str) -> Option<(&str, &str)> {
    let idx = id.find("/stack:")?;
    Some((&id[..idx], &id[idx + 1..]))
}

fn verify_s3_id<'a>(
    id: &'a PhysicalId,
    node: &ResourceNode,
    fence: &dyn MutationFence,
) -> Result<(&'a str, String)> {
    let (bucket_id, rule_id) = split_s3_id(&id.0).ok_or_else(invalid)?;
    let owned_id = owned_rule_id(&fence.target().stack, &node.addr.logical);
    if rule_id != owned_id {
        return Err(DriverError::Conflict);
    }
    Ok((bucket_id, owned_id))
}

fn s3_bucket_name(node: &ResourceNode, inv_bucket: Option<&str>, has_id: bool) -> Result<String> {
    let src = node
        .desired
        .pointer("/source/s3/bucket")
        .and_then(Value::as_str);
    let pub_b = node
        .desired
        .pointer("/publication/bucket")
        .and_then(Value::as_str);
    let name = if has_id {
        inv_bucket.or(pub_b).or(src)
    } else {
        src.or(pub_b)
    };
    name.filter(|s| !s.is_empty())
        .map(str::to_owned)
        .ok_or_else(invalid)
}

fn owner_generation(head: &Observation) -> Result<u64> {
    head.fields["ownerGeneration"]
        .as_u64()
        .filter(|v| *v > 0)
        .ok_or_else(invalid)
}

fn queue_binding_id(bindings: &[DependencyBinding], queue_name: &str) -> Option<String> {
    let needle = format!(":{queue_name}/");
    bindings
        .iter()
        .find(|b| b.addr.kind == ResourceKind::Queue && b.id.0.contains(&needle))
        .map(|b| b.id.0.clone())
}

fn req_binding(bindings: &[DependencyBinding], kind: ResourceKind) -> Result<&DependencyBinding> {
    bindings
        .iter()
        .find(|b| b.addr.kind == kind)
        .ok_or_else(invalid)
}

fn esm_pub_meta(function: Value, source_arn: Option<&str>) -> Value {
    let mut meta = json!({"kind": "esm", "function": function});
    if let Some(src) = source_arn {
        meta["sourceArn"] = json!(src);
    }
    meta
}

fn probe_node(kind: ResourceKind, physical: &str) -> Result<ResourceNode> {
    ResourceNode::new(
        ResourceAddr::new(kind, physical),
        physical,
        Value::Null,
        vec![],
        DeletionPolicy::Retain,
        false,
    )
    .map_err(failed)
}

async fn observe_function_binding(
    data: &Data,
    fn_name: &str,
    review: &Review<'_>,
    fence: &dyn MutationFence,
) -> Result<Option<DependencyBinding>> {
    let Some(fn_addr) = review.record.and_then(|record| {
        record
            .inventory()
            .iter()
            .find(|(addr, item)| addr.kind == ResourceKind::Function && item.physical.0 == fn_name)
            .map(|(addr, _)| addr.clone())
    }) else {
        return Ok(None);
    };
    let probe = ResourceNode::new(
        fn_addr.clone(),
        fn_name,
        Value::Null,
        vec![],
        DeletionPolicy::Delete,
        false,
    )
    .map_err(failed)?;
    Ok(function::observe(data, &probe, None, fence)
        .await?
        .map(|row| DependencyBinding {
            addr: fn_addr,
            id: row.instance_id.into(),
        }))
}

fn canonical_stream_arn(raw: &str) -> Result<String> {
    let parsed = parse_arn(raw).map_err(|_| invalid())?;
    if parsed.canonical_service() != "table" || !parsed.resource.contains("/stream/") {
        return Err(invalid());
    }
    Ok(parsed.to_gamja_arn())
}

fn parse_esm_source(raw: &str) -> Result<(&'static str, String)> {
    let parsed = parse_arn(raw).map_err(|_| invalid())?;
    match parsed.canonical_service() {
        "sqs" => Ok(("sqs", canonical_queue_arn(raw).map_err(|_| invalid())?)),
        "table" => Ok(("tableStream", canonical_stream_arn(raw)?)),
        "scheduler" => Ok(("schedule", parsed.to_gamja_arn())),
        _ => Err(invalid()),
    }
}

fn table_name_from_stream_arn(stream_arn: &str) -> Result<String> {
    let parsed = parse_arn(stream_arn).map_err(|_| invalid())?;
    parsed
        .resource
        .strip_prefix("table/")
        .and_then(|t| t.split('/').next())
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .ok_or_else(invalid)
}

fn queue_name_from_arn(queue_arn: &str) -> Result<String> {
    contracts::sqs::parse_queue_arn(queue_arn)
        .map(|(_, _, name)| name)
        .map_err(|_| invalid())
}

fn fn_name_from_arn(fn_arn: &str) -> Result<String> {
    let parsed = parse_arn(fn_arn).map_err(|_| invalid())?;
    if parsed.canonical_service() != "function" {
        return Err(invalid());
    }
    parsed
        .resource
        .strip_prefix("function:")
        .filter(|n| !n.is_empty() && !n.contains(':'))
        .map(str::to_owned)
        .ok_or_else(invalid)
}

async fn describe_table_stream(
    data: &Data,
    table_name: &str,
    account: &str,
) -> Result<Option<(PhysicalId, Option<String>)>> {
    let req = json_request(
        ServiceId::DynamoDb,
        "DescribeTable",
        json!({"TableName": table_name}),
    )?;
    let arn = data
        .arn(account, ResourceKind::Table, table_name)
        .to_gamja_arn();
    let Some(reply) = data
        .read(
            ServiceId::DynamoDb,
            req,
            iam_actions::dynamodb::DESCRIBE_TABLE,
            arn,
        )
        .await?
    else {
        return Ok(None);
    };
    let value: Value = reply.json().map_err(failed)?;
    let obs = table::observation(data, table_name, &value, Some(account))?;
    let stream_arn = value["Table"]["LatestStreamArn"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(canonical_stream_arn)
        .transpose()?;
    Ok(Some((obs.id, stream_arn)))
}

async fn get_esm(data: &Data, uuid: &str, account: &str) -> Result<Option<Value>> {
    let req = Request::get(format!("{ESM_PATH}/{uuid}"))
        .body(Bytes::new())
        .map_err(failed)?;
    let arn = data
        .arn(account, ResourceKind::Trigger, uuid)
        .to_gamja_arn();
    let Some(resp) = data
        .read(
            ServiceId::Lambda,
            req,
            iam_actions::lambda::GET_EVENT_SOURCE_MAPPING,
            arn,
        )
        .await?
    else {
        return Ok(None);
    };
    resp.json::<Value>().map(Some).map_err(failed)
}

async fn list_esm_by_pair(
    data: &Data,
    fn_name: &str,
    source_arn: &str,
    account: &str,
) -> Result<Option<Value>> {
    let encoded_src = model::encoding::uri_encode(source_arn.as_bytes());
    let encoded_fn = model::encoding::uri_encode(fn_name.as_bytes());
    let arn = data.arn(account, ResourceKind::Trigger, "*").to_gamja_arn();
    let mut marker: Option<String> = None;
    loop {
        let mut path = format!("{ESM_PATH}?EventSourceArn={encoded_src}&FunctionName={encoded_fn}");
        if let Some(m) = &marker {
            path.push_str("&Marker=");
            path.push_str(&model::encoding::uri_encode(m.as_bytes()));
        }
        let req = Request::get(path).body(Bytes::new()).map_err(failed)?;
        let resp = data
            .client
            .call(ServiceId::Lambda, req)
            .await
            .map_err(|e| {
                api(
                    e,
                    iam_actions::lambda::LIST_EVENT_SOURCE_MAPPINGS,
                    arn.clone(),
                )
            })?;
        let page: Value = resp.json().map_err(failed)?;
        let items = page["EventSourceMappings"].as_array().ok_or_else(invalid)?;
        for item in items {
            let (_, item_src) = parse_esm_source(text(&item["EventSourceArn"])?)?;
            let item_fn = fn_name_from_arn(text(&item["FunctionArn"])?)?;
            if item_src == source_arn && item_fn == fn_name {
                return Ok(Some(item.clone()));
            }
        }
        match page.get("NextMarker").and_then(Value::as_str) {
            Some(next) if !next.is_empty() => marker = Some(next.to_owned()),
            _ => return Ok(None),
        }
    }
}

fn wire_starting_position(raw: &str) -> Result<&'static str> {
    match raw {
        "latest" => Ok("LATEST"),
        "trimHorizon" => Ok("TRIM_HORIZON"),
        _ => Err(invalid()),
    }
}

fn spec_starting_position(raw: &str) -> Result<&'static str> {
    match raw {
        "LATEST" => Ok("latest"),
        "TRIM_HORIZON" => Ok("trimHorizon"),
        _ => Err(invalid()),
    }
}

fn esm_observed(cfg: &Value) -> Result<(String, String, String, Value)> {
    let uuid = text(&cfg["UUID"])?.to_owned();
    let (kind, source_arn) = parse_esm_source(text(&cfg["EventSourceArn"])?)?;
    let fn_name = fn_name_from_arn(text(&cfg["FunctionArn"])?)?;
    let state = text(&cfg["State"])?;
    let enabled = state != "Disabled";
    let on_failure = match cfg
        .pointer("/DestinationConfig/OnFailure/Destination")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        Some(dest) => canonical_queue_arn(dest).map_err(|_| invalid())?,
        None => DEFAULT_DLQ.to_owned(),
    };
    let mut fields = json!({
        "kind": kind,
        "function": fn_name,
        "sourceArn": source_arn,
        "enabled": enabled,
        "onFailure": on_failure,
    });
    match kind {
        "sqs" => {
            fields["batchSize"] = json!(cfg["BatchSize"].as_u64().ok_or_else(invalid)?);
        }
        "tableStream" => {
            fields["batchSize"] = json!(cfg["BatchSize"].as_u64().ok_or_else(invalid)?);
            fields["table"] = json!(table_name_from_stream_arn(&source_arn)?);
            fields["startingPosition"] =
                json!(spec_starting_position(text(&cfg["StartingPosition"])?)?);
        }
        "schedule" => {
            fields["expression"] = json!(text(&cfg["ScheduleExpression"])?);
        }
        _ => return Err(invalid()),
    }
    Ok((uuid, source_arn, fn_name, fields))
}

async fn describe_queue_binding(data: &Data, queue_arn: &str) -> Result<Option<DependencyBinding>> {
    let qname = queue_name_from_arn(queue_arn)?;
    Ok(
        queue::describe(data, &probe_node(ResourceKind::Queue, &qname)?)
            .await?
            .map(|q| DependencyBinding {
                addr: ResourceAddr::new(ResourceKind::Queue, qname),
                id: q.id,
            }),
    )
}

async fn esm_live_bindings(
    data: &Data,
    source_arn: &str,
    fn_name: &str,
    on_failure: &str,
    review: &Review<'_>,
    fence: &dyn MutationFence,
) -> Result<Vec<DependencyBinding>> {
    let mut bindings = Vec::new();
    if let Some(binding) = observe_function_binding(data, fn_name, review, fence).await? {
        bindings.push(binding);
    }
    match parse_esm_source(source_arn)?.0 {
        "sqs" => {
            if let Some(b) = describe_queue_binding(data, source_arn).await? {
                bindings.push(b);
            }
        }
        "tableStream" => {
            let tname = table_name_from_stream_arn(source_arn)?;
            if let Some(t) = table::describe(
                data,
                &probe_node(ResourceKind::Table, &tname)?,
                Some(&fence.target().account),
            )
            .await?
            {
                bindings.push(DependencyBinding {
                    addr: ResourceAddr::new(ResourceKind::Table, tname),
                    id: t.id,
                });
            }
        }
        "schedule" => {}
        _ => return Err(invalid()),
    }
    if on_failure != DEFAULT_DLQ
        && let Some(b) = describe_queue_binding(data, on_failure).await?
    {
        bindings.push(b);
    }
    Ok(bindings)
}

async fn read_bucket_notifications(
    data: &Data,
    bucket: &str,
) -> Result<(u64, contracts::notification::BucketNotificationConfig)> {
    let req = Request::get(format!("/{bucket}?notification"))
        .body(Bytes::new())
        .map_err(failed)?;
    let resp = data.client.call(ServiceId::S3, req).await.map_err(|e| {
        api(
            e,
            iam_actions::s3::GET_BUCKET_NOTIFICATION,
            data.arn("root", ResourceKind::Bucket, bucket)
                .to_gamja_arn(),
        )
    })?;
    let revision = resp
        .headers
        .get(headers::RESOURCE_REVISION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or_else(invalid)?;
    let cfg = s3_xml::parse_notification_xml(&resp.body)?;
    Ok((revision, cfg))
}

async fn review_s3(
    data: &Data,
    node: &ResourceNode,
    id: Option<&PhysicalId>,
    review: &mut Review<'_>,
    fence: &dyn MutationFence,
) -> Result<Live> {
    let inv_item = review.record.and_then(|r| r.inventory().get(&node.addr));
    let inv_bucket = inv_item
        .and_then(|item| item.context.get("bucket"))
        .and_then(Value::as_str);
    let bucket_name = s3_bucket_name(node, inv_bucket, id.is_some())?;
    let mut prepared = node.clone();
    let Some(head) =
        bucket::describe(data, &probe_node(ResourceKind::Bucket, &bucket_name)?).await?
    else {
        prepared.desired["publication"] = json!({"kind": "s3", "bucket": bucket_name});
        review.prepared = Some(prepared);
        return Ok(Live::Absent);
    };
    let generation = owner_generation(&head)?;
    let (stack, logical) = (&fence.target().stack, &node.addr.logical);
    let owned_id = owned_rule_id(stack, logical);
    let expected_id = s3_physical_id(&head.id.0, stack, logical);
    let mut pub_meta = json!({
        "kind": "s3",
        "bucket": bucket_name,
        "bucketId": head.id.0,
        "bucketGeneration": generation,
    });
    if let Some(existing_id) = id {
        if existing_id.0 != expected_id {
            prepared.desired["publication"] = pub_meta;
            review.prepared = Some(prepared);
            return Ok(Live::Absent);
        }
        let old = inv_item.map_or(&node.desired["publication"], |item| &item.context);
        if !old.is_null()
            && old
                .get("bucketGeneration")
                .is_some_and(|v| v != &json!(generation))
        {
            return Err(DriverError::Conflict);
        }
    }
    let (revision, cfg) = read_bucket_notifications(data, &bucket_name).await?;
    pub_meta["revision"] = json!(revision);
    prepared.desired["publication"] = pub_meta;
    review.prepared = Some(prepared);
    let Some(rule) = s3_xml::find_owned(&cfg, &owned_id)? else {
        return Ok(Live::Absent);
    };
    let mut bindings = vec![DependencyBinding {
        addr: ResourceAddr::new(ResourceKind::Bucket, &bucket_name),
        id: head.id,
    }];
    let fn_name = fn_name_from_arn(&rule.function_arn)?;
    if let Some(fn_binding) = observe_function_binding(data, &fn_name, review, fence).await? {
        bindings.push(fn_binding);
    }
    Ok(Live::Present {
        id: expected_id.into(),
        observed: json!({
            "kind": "s3",
            "bucket": bucket_name,
            "functionArn": rule.function_arn,
            "events": rule.events,
            "prefix": rule.prefix,
            "suffix": rule.suffix,
            "enabled": true,
        }),
        bindings,
        owned_marker: Some(owned_id),
    })
}

async fn review_esm(
    data: &Data,
    node: &ResourceNode,
    id: Option<&PhysicalId>,
    review: &mut Review<'_>,
    fence: &dyn MutationFence,
) -> Result<Live> {
    let account = &fence.target().account;
    let mut prepared = node.clone();
    let has_desired_source = node.desired["source"].is_object();
    let desired_source_arn = if let Some(arn) = node
        .desired
        .pointer("/source/sqs/arn")
        .or_else(|| node.desired.pointer("/source/schedule/arn"))
        .and_then(Value::as_str)
    {
        Some(arn.to_owned())
    } else if let Some(tname) = node
        .desired
        .pointer("/source/tableStream/table")
        .and_then(Value::as_str)
    {
        describe_table_stream(data, tname, account)
            .await?
            .and_then(|(_, arn)| arn)
            .inspect(|arn| prepared.desired["source"]["tableStream"]["arn"] = json!(arn))
    } else {
        None
    };

    let live_cfg = if let Some(uuid) = id {
        get_esm(data, &uuid.0, account).await?
    } else if has_desired_source {
        let fn_name = text(&node.desired["function"])?;
        match &desired_source_arn {
            Some(src) => list_esm_by_pair(data, fn_name, src, account).await?,
            None => None,
        }
    } else {
        None
    };

    let Some(cfg) = live_cfg else {
        if has_desired_source {
            prepared.desired["publication"] = esm_pub_meta(
                node.desired["function"].clone(),
                desired_source_arn.as_deref(),
            );
            review.prepared = Some(prepared);
        }
        return Ok(Live::Absent);
    };

    let (uuid, live_source_arn, live_fn_name, observed) = esm_observed(&cfg)?;
    let on_failure = text(&observed["onFailure"])?;
    let bindings = esm_live_bindings(
        data,
        &live_source_arn,
        &live_fn_name,
        on_failure,
        review,
        fence,
    )
    .await?;
    prepared.desired["publication"] = if has_desired_source {
        esm_pub_meta(
            node.desired["function"].clone(),
            desired_source_arn.as_deref(),
        )
    } else {
        esm_pub_meta(json!(live_fn_name), Some(&live_source_arn))
    };
    review.prepared = Some(prepared);
    Ok(Live::Present {
        id: uuid.into(),
        observed,
        bindings,
        owned_marker: None,
    })
}

pub(super) async fn review(
    data: &Data,
    node: &ResourceNode,
    id: Option<&PhysicalId>,
    review: &mut Review<'_>,
) -> Result<Live> {
    let fence = review.fence.ok_or_else(invalid)?;
    if is_s3_node(node, id) {
        review_s3(data, node, id, review, fence).await
    } else {
        review_esm(data, node, id, review, fence).await
    }
}

pub(super) fn diff(node: &ResourceNode, live: &Value) -> Vec<FieldChange> {
    let base = format!("/triggers/{}", node.addr.logical);
    let mut changes = Vec::new();
    let mut push = |p: &str, old: &Value, new: &Value, rep: bool| {
        changes.extend(change(format!("{base}/{p}"), old, new, rep));
    };
    let Some(desired_kind) = desired_source_kind(node) else {
        return changes;
    };
    let live_kind = live["kind"].as_str().unwrap_or("");
    if live_kind != desired_kind {
        push("source", &json!(live_kind), &json!(desired_kind), true);
        return changes;
    }
    let (d, src) = (&node.desired, &node.desired["source"]);
    if desired_kind == "s3" {
        let s3 = &src["s3"];
        push("source/s3/bucket", &live["bucket"], &s3["bucket"], true);
        push("function", &live["functionArn"], &d["functionArn"], false);
        push("source/s3/events", &live["events"], &s3["events"], false);
        let null = Value::Null;
        push(
            "source/s3/prefix",
            &live["prefix"],
            s3.get("prefix").unwrap_or(&null),
            false,
        );
        push(
            "source/s3/suffix",
            &live["suffix"],
            s3.get("suffix").unwrap_or(&null),
            false,
        );
        push("enabled", &live["enabled"], &d["enabled"], false);
        return changes;
    }

    // ESM kinds (sqs, tableStream, schedule)
    push("function", &live["function"], &d["function"], true);
    let batch_or = |def| json!(d.get("batchSize").and_then(Value::as_u64).unwrap_or(def));
    match desired_kind {
        "sqs" => {
            push(
                "source/sqs/arn",
                &live["sourceArn"],
                &src["sqs"]["arn"],
                true,
            );
            push(
                "batchSize",
                &live["batchSize"],
                &batch_or(DEFAULT_SQS_BATCH_SIZE),
                false,
            );
        }
        "tableStream" => {
            let st = &src["tableStream"];
            push(
                "source/tableStream/table",
                &live["table"],
                &st["table"],
                true,
            );
            if let Some(arn) = st.get("arn") {
                push("source/tableStream/arn", &live["sourceArn"], arn, true);
            }
            push(
                "source/tableStream/startingPosition",
                &live["startingPosition"],
                &st["startingPosition"],
                true,
            );
            push(
                "batchSize",
                &live["batchSize"],
                &batch_or(DEFAULT_STREAM_BATCH_SIZE),
                false,
            );
        }
        "schedule" => {
            let sc = &src["schedule"];
            push("source/schedule/arn", &live["sourceArn"], &sc["arn"], true);
            push(
                "source/schedule/expression",
                &live["expression"],
                &sc["expression"],
                false,
            );
        }
        _ => {}
    }
    push("enabled", &live["enabled"], &d["enabled"], false);
    push("onFailure", &live["onFailure"], &d["onFailure"], false);
    changes
}

fn desired_s3_rule(node: &ResourceNode, owned_id: String) -> Result<FunctionNotificationRule> {
    if node.desired["enabled"] == false {
        return Err(DriverError::failed(
            "S3 triggers cannot be disabled in-place; remove the trigger instead",
        ));
    }
    let s3 = &node.desired["source"]["s3"];
    let events: Vec<String> = serde_json::from_value(s3["events"].clone()).map_err(failed)?;
    if events.is_empty() {
        return Err(invalid());
    }
    Ok(FunctionNotificationRule {
        id: Some(owned_id),
        function_arn: text(&node.desired["functionArn"])?.to_owned(),
        events,
        prefix: s3.get("prefix").and_then(Value::as_str).map(str::to_owned),
        suffix: s3.get("suffix").and_then(Value::as_str).map(str::to_owned),
        bucket_generation: None,
    })
}

async fn publish_s3(
    data: &Data,
    node: &ResourceNode,
    expected_bucket_id: Option<&str>,
    desired_rule: Option<FunctionNotificationRule>,
    operation: &Digest,
    is_create: bool,
    fence: &dyn MutationFence,
) -> Result<String> {
    let bucket_name = s3_bucket_name(node, None, false)?;
    let head = bucket::describe(data, &probe_node(ResourceKind::Bucket, &bucket_name)?)
        .await?
        .ok_or(DriverError::Conflict)?;
    let generation = owner_generation(&head)?;
    if expected_bucket_id.is_some_and(|e| head.id.0 != e)
        || node
            .desired
            .pointer("/publication/bucketGeneration")
            .and_then(Value::as_u64)
            .is_some_and(|prev| prev != generation)
    {
        return Err(DriverError::Conflict);
    }
    let (revision, mut cfg) = read_bucket_notifications(data, &bucket_name).await?;
    let owned_id = owned_rule_id(&fence.target().stack, &node.addr.logical);
    let function_arn = desired_rule.as_ref().map(|r| r.function_arn.clone());
    let changed = s3_xml::merge_owned(&mut cfg, &owned_id, desired_rule)?;
    if !changed && function_arn.is_none() {
        return Ok(head.id.0);
    }
    let body = serde_json::to_vec(&cfg).map_err(failed)?;
    let _guard = fence.publication_guard().await;
    let action = if is_create {
        Action::Create
    } else {
        Action::Update(head.id.0.clone())
    };
    let context = MutationContext {
        target: fence.target().clone(),
        lease: fence.lease(),
        kind: Kind::Trigger,
        logical: node.addr.logical.clone(),
        name: bucket_name.clone(),
        action,
        expected_revision: Some(revision),
        operation_id: operation.0.clone(),
        dependencies: Dependencies::from([
            ("bucket".into(), head.id.0.clone()),
            ("bucketGeneration".into(), generation.to_string()),
        ]),
        payload: model::ChunkId::from_bytes(&body).0,
    };
    let req = Request::put(format!("/{bucket_name}?notification"))
        .body(Bytes::from(body))
        .map_err(failed)?;
    let bucket_arn = data
        .arn("root", ResourceKind::Bucket, &bucket_name)
        .to_gamja_arn();
    let response = data
        .client
        .stack_resource(&context, req)
        .await
        .map_err(|e| match &e {
            PublicApiError::Response {
                status: http::StatusCode::BAD_REQUEST,
                ..
            } => DriverError::failed(format!(
                "S3 notification destination validation failed for bucket '{bucket_name}' -> '{}'; \
                 ensure the function owner has granted s3.amazonaws.com lambda:InvokeFunction for source bucket ARN \
                 '{bucket_arn}' and source account '{}' via AddPermission, then retry apply",
                function_arn.as_deref().unwrap_or("<function>"),
                fence.target().account
            )),
            _ => api(e, iam_actions::s3::PUT_BUCKET_NOTIFICATION, bucket_arn),
        })?;
    match stack_rpc::decode::<ServiceReply>(&response.body).map_err(failed)? {
        ServiceReply::Published(actual) if actual == head.id.0 => Ok(actual),
        _ => Err(invalid()),
    }
}

async fn resolve_esm_inputs(
    data: &Data,
    node: &ResourceNode,
    bindings: &[DependencyBinding],
    account: &str,
) -> Result<(String, String, Dependencies)> {
    let fn_name = text(&node.desired["function"])?.to_owned();
    let fn_binding = req_binding(bindings, ResourceKind::Function)?;
    let mut deps = Dependencies::from([("functionId".into(), fn_binding.id.0.clone())]);
    let source_arn = if let Some(arn) = node
        .desired
        .pointer("/source/sqs/arn")
        .and_then(Value::as_str)
    {
        let qname = text(&node.desired["source"]["sqs"]["queue"])?;
        if let Some(id) = queue_binding_id(bindings, qname) {
            deps.insert("sourceId".into(), id);
        }
        arn.to_owned()
    } else if let Some(arn) = node
        .desired
        .pointer("/source/schedule/arn")
        .and_then(Value::as_str)
    {
        arn.to_owned()
    } else if let Some(tname) = node
        .desired
        .pointer("/source/tableStream/table")
        .and_then(Value::as_str)
    {
        let table_binding = req_binding(bindings, ResourceKind::Table)?;
        let (live_id, stream_arn) = describe_table_stream(data, tname, account)
            .await?
            .ok_or(DriverError::Conflict)?;
        if live_id != table_binding.id {
            return Err(DriverError::Conflict);
        }
        let stream_arn = stream_arn.ok_or_else(|| {
            DriverError::failed(format!(
                "table '{tname}' does not have an active stream enabled"
            ))
        })?;
        deps.insert("sourceId".into(), table_binding.id.0.clone());
        stream_arn
    } else {
        return Err(invalid());
    };
    if let Some(dlq) = node
        .desired
        .get("onFailure")
        .and_then(Value::as_str)
        .filter(|s| *s != DEFAULT_DLQ)
        && let Some(id) = queue_binding_id(bindings, &queue_name_from_arn(dlq)?)
    {
        deps.insert("onFailureId".into(), id);
    }
    deps.insert("sourceArn".into(), source_arn.clone());
    Ok((fn_name, source_arn, deps))
}

fn esm_body(node: &ResourceNode, create: Option<(&str, &str)>) -> Result<Vec<u8>> {
    let mut body = json!({"Enabled": node.desired["enabled"]});
    if let Some((fn_name, source_arn)) = create {
        body["EventSourceArn"] = json!(source_arn);
        body["FunctionName"] = json!(fn_name);
    }
    let batch = node.desired.get("batchSize").and_then(Value::as_u64);
    let src = &node.desired["source"];
    if src.get("sqs").is_some() {
        if let Some(b) = batch.or_else(|| create.is_none().then_some(DEFAULT_SQS_BATCH_SIZE)) {
            body["BatchSize"] = json!(b);
        }
    } else if let Some(stream) = src.get("tableStream") {
        if create.is_some() {
            body["StartingPosition"] =
                json!(wire_starting_position(text(&stream["startingPosition"])?)?);
        }
        if let Some(b) = batch.or_else(|| create.is_none().then_some(DEFAULT_STREAM_BATCH_SIZE)) {
            body["BatchSize"] = json!(b);
        }
    } else if let Some(sched) = src.get("schedule") {
        body["ScheduleExpression"] = json!(text(&sched["expression"])?);
    } else {
        return Err(invalid());
    }
    let dlq = node
        .desired
        .get("onFailure")
        .and_then(Value::as_str)
        .filter(|s| *s != DEFAULT_DLQ);
    if let Some(dest) = dlq {
        body["DestinationConfig"] = json!({"OnFailure": {"Destination": dest}});
    } else if create.is_none() {
        body["DestinationConfig"] = json!({});
    }
    canonical_json_bytes(&body).map_err(failed)
}

#[allow(clippy::too_many_arguments)]
async fn esm_rpc(
    data: &Data,
    node: &ResourceNode,
    fn_name: String,
    action: Action,
    recover_uuid: Option<&str>,
    operation: &Digest,
    dependencies: Dependencies,
    payload: Vec<u8>,
    fence: &dyn MutationFence,
) -> Result<ServiceReply> {
    let payload_digest = model::ChunkId::from_bytes(&payload).0;
    let (method, path, has_body, iam_action, arn_kind, arn_name) = match &action {
        Action::Create => (
            http::Method::POST,
            ESM_PATH.to_owned(),
            true,
            iam_actions::lambda::CREATE_EVENT_SOURCE_MAPPING,
            ResourceKind::Function,
            fn_name.as_str(),
        ),
        Action::Recover => {
            let uuid = recover_uuid.ok_or_else(invalid)?;
            (
                http::Method::GET,
                format!("{ESM_PATH}/{uuid}"),
                false,
                iam_actions::lambda::GET_EVENT_SOURCE_MAPPING,
                ResourceKind::Trigger,
                uuid,
            )
        }
        Action::Update(id) => (
            http::Method::PUT,
            format!("{ESM_PATH}/{id}"),
            true,
            iam_actions::lambda::UPDATE_EVENT_SOURCE_MAPPING,
            ResourceKind::Trigger,
            id.as_str(),
        ),
        Action::Delete(id) => (
            http::Method::DELETE,
            format!("{ESM_PATH}/{id}"),
            false,
            iam_actions::lambda::DELETE_EVENT_SOURCE_MAPPING,
            ResourceKind::Trigger,
            id.as_str(),
        ),
    };
    let mut req = Request::builder().method(method).uri(path);
    if has_body {
        req = req.header(http::header::CONTENT_TYPE, "application/json");
    }
    let req = req
        .body(if has_body {
            Bytes::from(payload)
        } else {
            Bytes::new()
        })
        .map_err(failed)?;
    let arn = data
        .arn(&fence.target().account, arn_kind, arn_name)
        .to_gamja_arn();
    let _guard = fence.publication_guard().await;
    let context = MutationContext {
        target: fence.target().clone(),
        lease: fence.lease(),
        kind: Kind::EventSourceMapping,
        logical: node.addr.logical.clone(),
        name: fn_name,
        action,
        expected_revision: None,
        operation_id: operation.0.clone(),
        dependencies,
        payload: payload_digest,
    };
    let resp = data
        .client
        .stack_resource(&context, req)
        .await
        .map_err(|e| api(e, iam_action, arn))?;
    stack_rpc::decode::<ServiceReply>(&resp.body).map_err(failed)
}

pub(super) async fn create(
    data: &Data,
    node: &ResourceNode,
    bindings: &[DependencyBinding],
    operation: &Digest,
    fence: &dyn MutationFence,
) -> Result<PhysicalId> {
    if is_s3_node(node, None) {
        let bucket_binding = req_binding(bindings, ResourceKind::Bucket)?;
        let owned_id = owned_rule_id(&fence.target().stack, &node.addr.logical);
        let rule = desired_s3_rule(node, owned_id)?;
        let bucket_id = publish_s3(
            data,
            node,
            Some(&bucket_binding.id.0),
            Some(rule),
            operation,
            true,
            fence,
        )
        .await?;
        return Ok(s3_physical_id(&bucket_id, &fence.target().stack, &node.addr.logical).into());
    }

    let (fn_name, source_arn, deps) =
        resolve_esm_inputs(data, node, bindings, &fence.target().account).await?;
    let body = esm_body(node, Some((&fn_name, &source_arn)))?;
    match esm_rpc(
        data,
        node,
        fn_name,
        Action::Create,
        None,
        operation,
        deps,
        body,
        fence,
    )
    .await?
    {
        ServiceReply::Published(uuid) if !uuid.is_empty() => Ok(uuid.into()),
        _ => Err(invalid()),
    }
}

pub(super) async fn recover_create(
    data: &Data,
    node: &ResourceNode,
    operation: &Digest,
    bindings: &[DependencyBinding],
    fence: &dyn MutationFence,
) -> Result<Live> {
    if is_s3_node(node, None) {
        let bucket_name = text(&node.desired["source"]["s3"]["bucket"])?;
        let bucket_binding = req_binding(bindings, ResourceKind::Bucket)?;
        let Some(head) =
            bucket::describe(data, &probe_node(ResourceKind::Bucket, bucket_name)?).await?
        else {
            return Ok(Live::Absent);
        };
        if head.id != bucket_binding.id {
            return Err(DriverError::Conflict);
        }
        let (_, cfg) = read_bucket_notifications(data, bucket_name).await?;
        let owned_id = owned_rule_id(&fence.target().stack, &node.addr.logical);
        let expected_rule = desired_s3_rule(node, owned_id.clone())?;
        return match s3_xml::find_owned(&cfg, &owned_id)? {
            Some(live_rule) if *live_rule == expected_rule => Ok(Live::Present {
                id: s3_physical_id(&head.id.0, &fence.target().stack, &node.addr.logical).into(),
                observed: Value::Null,
                bindings: bindings.to_vec(),
                owned_marker: Some(owned_id),
            }),
            Some(_) => Err(DriverError::Conflict),
            None => Ok(Live::Absent),
        };
    }

    let (fn_name, source_arn, deps) =
        resolve_esm_inputs(data, node, bindings, &fence.target().account).await?;
    let Some(found) =
        list_esm_by_pair(data, &fn_name, &source_arn, &fence.target().account).await?
    else {
        return Ok(Live::Absent);
    };
    let uuid = text(&found["UUID"])?.to_owned();
    let create_body = esm_body(node, Some((&fn_name, &source_arn)))?;
    let expected_fn_arn = data
        .arn(&fence.target().account, ResourceKind::Function, &fn_name)
        .to_gamja_arn();
    match esm_rpc(
        data,
        node,
        fn_name,
        Action::Recover,
        Some(&uuid),
        operation,
        deps,
        create_body,
        fence,
    )
    .await?
    {
        ServiceReply::Missing => Ok(Live::Absent),
        ServiceReply::Recovered {
            incarnation,
            binding:
                LiveBinding::EventSourceMapping {
                    source_arn: rec_source,
                    function_arn: rec_fn,
                },
            ..
        } if incarnation == uuid && rec_source == source_arn && rec_fn == expected_fn_arn => {
            Ok(recovered(uuid, bindings))
        }
        _ => Err(invalid()),
    }
}

pub(super) async fn update(
    data: &Data,
    node: &ResourceNode,
    id: &PhysicalId,
    operation: &Digest,
    bindings: &[DependencyBinding],
    fence: &dyn MutationFence,
) -> Result<()> {
    if is_s3_node(node, Some(id)) {
        let (expected_bucket_id, owned_id) = verify_s3_id(id, node, fence)?;
        let rule = desired_s3_rule(node, owned_id)?;
        publish_s3(
            data,
            node,
            Some(expected_bucket_id),
            Some(rule),
            operation,
            false,
            fence,
        )
        .await?;
        return Ok(());
    }

    let (fn_name, _source_arn, deps) =
        resolve_esm_inputs(data, node, bindings, &fence.target().account).await?;
    let body = esm_body(node, None)?;
    match esm_rpc(
        data,
        node,
        fn_name,
        Action::Update(id.0.clone()),
        None,
        operation,
        deps,
        body,
        fence,
    )
    .await?
    {
        ServiceReply::Published(actual) if actual == id.0 => Ok(()),
        _ => Err(invalid()),
    }
}

pub(super) async fn delete(
    data: &Data,
    node: &ResourceNode,
    id: &PhysicalId,
    operation: Option<&Digest>,
    fence: &dyn MutationFence,
) -> Result<()> {
    let op = canonical_json_digest(&(
        fence.target(),
        fence.lease().acquisition_id(),
        &node.addr,
        "delete",
        id,
    ))
    .map_err(failed)?;
    let op = operation.unwrap_or(&op);
    if is_s3_node(node, Some(id)) {
        let (expected_bucket_id, _) = verify_s3_id(id, node, fence)?;
        publish_s3(data, node, Some(expected_bucket_id), None, op, false, fence).await?;
        return Ok(());
    }

    let Some(cfg) = get_esm(data, &id.0, &fence.target().account).await? else {
        return Ok(());
    };
    let (live_uuid, live_source_arn, live_fn_name, _) = esm_observed(&cfg)?;
    if live_uuid != id.0
        || node
            .desired
            .pointer("/publication/function")
            .and_then(Value::as_str)
            .is_some_and(|f| f != live_fn_name)
        || node
            .desired
            .pointer("/publication/sourceArn")
            .and_then(Value::as_str)
            .is_some_and(|s| s != live_source_arn)
    {
        return Err(DriverError::Conflict);
    }
    match esm_rpc(
        data,
        node,
        live_fn_name,
        Action::Delete(id.0.clone()),
        None,
        op,
        Dependencies::from([("sourceArn".into(), live_source_arn)]),
        Vec::new(),
        fence,
    )
    .await?
    {
        ServiceReply::Published(actual) if actual == id.0 => Ok(()),
        _ => Err(invalid()),
    }
}
