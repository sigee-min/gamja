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

fn is_s3_node(node: &ResourceNode, id: Option<&PhysicalId>) -> bool {
    if let Some(existing) = id {
        return existing.0.contains("/stack:");
    }
    if node.desired["source"].get("s3").is_some() {
        return true;
    }
    if node.desired["source"].is_object() {
        return false;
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

fn canonical_esm_source_arn(raw: &str) -> Result<String> {
    let parsed = parse_arn(raw).map_err(|_| invalid())?;
    match parsed.canonical_service() {
        "sqs" => canonical_queue_arn(raw).map_err(|_| invalid()),
        "table" => canonical_stream_arn(raw),
        "scheduler" => Ok(parsed.to_gamja_arn()),
        _ => Err(invalid()),
    }
}

fn table_name_from_stream_arn(stream_arn: &str) -> Result<String> {
    let parsed = parse_arn(stream_arn).map_err(|_| invalid())?;
    let tail = parsed.resource.strip_prefix("table/").ok_or_else(invalid)?;
    let name = tail
        .split('/')
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(invalid)?;
    Ok(name.to_owned())
}

fn queue_name_from_arn(queue_arn: &str) -> Result<String> {
    let (_, _, name) = contracts::sqs::parse_queue_arn(queue_arn).map_err(|_| invalid())?;
    Ok(name)
}

fn fn_name_from_arn(fn_arn: &str) -> Result<String> {
    let parsed = parse_arn(fn_arn).map_err(|_| invalid())?;
    if parsed.canonical_service() != "function" {
        return Err(invalid());
    }
    let name = parsed
        .resource
        .strip_prefix("function:")
        .ok_or_else(invalid)?;
    if name.contains(':') || name.is_empty() {
        return Err(invalid());
    }
    Ok(name.to_owned())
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
            let item_src = canonical_esm_source_arn(text(&item["EventSourceArn"])?)?;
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

fn esm_source_kind(source_arn: &str) -> Result<&'static str> {
    let parsed = parse_arn(source_arn).map_err(|_| invalid())?;
    match parsed.canonical_service() {
        "sqs" => Ok("sqs"),
        "table" => Ok("tableStream"),
        "scheduler" => Ok("schedule"),
        _ => Err(invalid()),
    }
}

fn esm_observed(cfg: &Value) -> Result<(String, String, String, Value)> {
    let uuid = text(&cfg["UUID"])?.to_owned();
    let source_arn = canonical_esm_source_arn(text(&cfg["EventSourceArn"])?)?;
    let fn_name = fn_name_from_arn(text(&cfg["FunctionArn"])?)?;
    let kind = esm_source_kind(&source_arn)?;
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
    match esm_source_kind(source_arn)? {
        "sqs" => {
            let qname = queue_name_from_arn(source_arn)?;
            if let Some(q) =
                queue::describe(data, &probe_node(ResourceKind::Queue, &qname)?).await?
            {
                bindings.push(DependencyBinding {
                    addr: ResourceAddr::new(ResourceKind::Queue, qname),
                    id: q.id,
                });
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
    if on_failure != DEFAULT_DLQ {
        let dlq_name = queue_name_from_arn(on_failure)?;
        if let Some(q) = queue::describe(data, &probe_node(ResourceKind::Queue, &dlq_name)?).await?
        {
            bindings.push(DependencyBinding {
                addr: ResourceAddr::new(ResourceKind::Queue, dlq_name),
                id: q.id,
            });
        }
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
    let inv_bucket = review
        .record
        .and_then(|r| r.inventory().get(&node.addr))
        .and_then(|item| item.context.get("bucket"))
        .and_then(Value::as_str);
    let bucket_name = if id.is_some() {
        inv_bucket
            .or_else(|| {
                node.desired
                    .pointer("/publication/bucket")
                    .and_then(Value::as_str)
            })
            .or_else(|| {
                node.desired
                    .pointer("/source/s3/bucket")
                    .and_then(Value::as_str)
            })
    } else {
        node.desired
            .pointer("/source/s3/bucket")
            .or_else(|| node.desired.pointer("/publication/bucket"))
            .and_then(Value::as_str)
    }
    .filter(|s| !s.is_empty())
    .ok_or_else(invalid)?
    .to_owned();
    let mut prepared = node.clone();
    let Some(head) =
        bucket::describe(data, &probe_node(ResourceKind::Bucket, &bucket_name)?).await?
    else {
        prepared.desired["publication"] = json!({"kind": "s3", "bucket": bucket_name});
        review.prepared = Some(prepared);
        return Ok(Live::Absent);
    };
    let generation = head.fields["ownerGeneration"]
        .as_u64()
        .filter(|v| *v > 0)
        .ok_or_else(invalid)?;
    let stack = &fence.target().stack;
    let logical = &node.addr.logical;
    let owned_id = owned_rule_id(stack, logical);
    let expected_id = s3_physical_id(&head.id.0, stack, logical);
    if let Some(existing_id) = id {
        if existing_id.0 != expected_id {
            prepared.desired["publication"] = json!({
                "kind": "s3",
                "bucket": bucket_name,
                "bucketId": head.id.0,
                "bucketGeneration": generation,
            });
            review.prepared = Some(prepared);
            return Ok(Live::Absent);
        }
        let old = review
            .record
            .and_then(|r| r.inventory().get(&node.addr))
            .map_or(&node.desired["publication"], |item| &item.context);
        if !old.is_null()
            && old
                .get("bucketGeneration")
                .is_some_and(|v| v != &json!(generation))
        {
            return Err(DriverError::Conflict);
        }
    }
    let (revision, cfg) = read_bucket_notifications(data, &bucket_name).await?;
    prepared.desired["publication"] = json!({
        "kind": "s3",
        "bucket": bucket_name,
        "bucketId": head.id.0,
        "bucketGeneration": generation,
        "revision": revision,
    });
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
        .and_then(Value::as_str)
    {
        Some(arn.to_owned())
    } else if let Some(arn) = node
        .desired
        .pointer("/source/schedule/arn")
        .and_then(Value::as_str)
    {
        Some(arn.to_owned())
    } else if let Some(tname) = node
        .desired
        .pointer("/source/tableStream/table")
        .and_then(Value::as_str)
    {
        if let Some((_, Some(stream_arn))) = describe_table_stream(data, tname, account).await? {
            prepared.desired["source"]["tableStream"]["arn"] = json!(stream_arn);
            Some(stream_arn)
        } else {
            None
        }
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
            let mut pub_meta = json!({
                "kind": "esm",
                "function": node.desired["function"],
            });
            if let Some(src) = &desired_source_arn {
                pub_meta["sourceArn"] = json!(src);
            }
            prepared.desired["publication"] = pub_meta;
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
        let mut pub_meta = json!({
            "kind": "esm",
            "function": node.desired["function"],
        });
        if let Some(src) = &desired_source_arn {
            pub_meta["sourceArn"] = json!(src);
        }
        pub_meta
    } else {
        json!({
            "kind": "esm",
            "function": live_fn_name,
            "sourceArn": live_source_arn,
        })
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
    let desired_kind = if node.desired["source"].get("s3").is_some() {
        "s3"
    } else if node.desired["source"].get("sqs").is_some() {
        "sqs"
    } else if node.desired["source"].get("tableStream").is_some() {
        "tableStream"
    } else if node.desired["source"].get("schedule").is_some() {
        "schedule"
    } else {
        return changes;
    };
    let live_kind = live["kind"].as_str().unwrap_or("");
    if live_kind != desired_kind {
        changes.extend(change(
            format!("{base}/source"),
            &json!(live_kind),
            &json!(desired_kind),
            true,
        ));
        return changes;
    }
    if desired_kind == "s3" {
        let s3 = &node.desired["source"]["s3"];
        changes.extend(change(
            format!("{base}/source/s3/bucket"),
            &live["bucket"],
            &s3["bucket"],
            true,
        ));
        changes.extend(change(
            format!("{base}/function"),
            &live["functionArn"],
            &node.desired["functionArn"],
            false,
        ));
        changes.extend(change(
            format!("{base}/source/s3/events"),
            &live["events"],
            &s3["events"],
            false,
        ));
        let desired_prefix = s3.get("prefix").cloned().unwrap_or(Value::Null);
        let desired_suffix = s3.get("suffix").cloned().unwrap_or(Value::Null);
        changes.extend(change(
            format!("{base}/source/s3/prefix"),
            &live["prefix"],
            &desired_prefix,
            false,
        ));
        changes.extend(change(
            format!("{base}/source/s3/suffix"),
            &live["suffix"],
            &desired_suffix,
            false,
        ));
        changes.extend(change(
            format!("{base}/enabled"),
            &live["enabled"],
            &node.desired["enabled"],
            false,
        ));
        return changes;
    }

    // ESM kinds (sqs, tableStream, schedule)
    changes.extend(change(
        format!("{base}/function"),
        &live["function"],
        &node.desired["function"],
        true,
    ));
    match desired_kind {
        "sqs" => {
            changes.extend(change(
                format!("{base}/source/sqs/arn"),
                &live["sourceArn"],
                &node.desired["source"]["sqs"]["arn"],
                true,
            ));
            let batch = node
                .desired
                .get("batchSize")
                .and_then(Value::as_u64)
                .unwrap_or(DEFAULT_SQS_BATCH_SIZE);
            changes.extend(change(
                format!("{base}/batchSize"),
                &live["batchSize"],
                &json!(batch),
                false,
            ));
        }
        "tableStream" => {
            let stream = &node.desired["source"]["tableStream"];
            changes.extend(change(
                format!("{base}/source/tableStream/table"),
                &live["table"],
                &stream["table"],
                true,
            ));
            if let Some(arn) = stream.get("arn") {
                changes.extend(change(
                    format!("{base}/source/tableStream/arn"),
                    &live["sourceArn"],
                    arn,
                    true,
                ));
            }
            changes.extend(change(
                format!("{base}/source/tableStream/startingPosition"),
                &live["startingPosition"],
                &stream["startingPosition"],
                true,
            ));
            let batch = node
                .desired
                .get("batchSize")
                .and_then(Value::as_u64)
                .unwrap_or(DEFAULT_STREAM_BATCH_SIZE);
            changes.extend(change(
                format!("{base}/batchSize"),
                &live["batchSize"],
                &json!(batch),
                false,
            ));
        }
        "schedule" => {
            let sched = &node.desired["source"]["schedule"];
            changes.extend(change(
                format!("{base}/source/schedule/arn"),
                &live["sourceArn"],
                &sched["arn"],
                true,
            ));
            changes.extend(change(
                format!("{base}/source/schedule/expression"),
                &live["expression"],
                &sched["expression"],
                false,
            ));
        }
        _ => {}
    }
    changes.extend(change(
        format!("{base}/enabled"),
        &live["enabled"],
        &node.desired["enabled"],
        false,
    ));
    changes.extend(change(
        format!("{base}/onFailure"),
        &live["onFailure"],
        &node.desired["onFailure"],
        false,
    ));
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
    let bucket_name = node
        .desired
        .pointer("/source/s3/bucket")
        .or_else(|| node.desired.pointer("/publication/bucket"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(invalid)?
        .to_owned();
    let head = bucket::describe(data, &probe_node(ResourceKind::Bucket, &bucket_name)?)
        .await?
        .ok_or(DriverError::Conflict)?;
    if let Some(expected) = expected_bucket_id
        && head.id.0 != expected
    {
        return Err(DriverError::Conflict);
    }
    let generation = head.fields["ownerGeneration"]
        .as_u64()
        .filter(|v| *v > 0)
        .ok_or_else(invalid)?;
    if let Some(prev_gen) = node
        .desired
        .pointer("/publication/bucketGeneration")
        .and_then(Value::as_u64)
        && prev_gen != generation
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
    let response = data
        .client
        .stack_resource(&context, req)
        .await
        .map_err(|e| match &e {
            PublicApiError::Response {
                status: http::StatusCode::BAD_REQUEST,
                ..
            } => {
                let target_fn = function_arn.as_deref().unwrap_or("<function>");
                let bucket_arn = data
                    .arn("root", ResourceKind::Bucket, &bucket_name)
                    .to_gamja_arn();
                DriverError::failed(format!(
                    "S3 notification destination validation failed for bucket '{bucket_name}' -> '{target_fn}'; \
                     ensure the function owner has granted s3.amazonaws.com lambda:InvokeFunction for source bucket ARN \
                     '{bucket_arn}' and source account '{}' via AddPermission, then retry apply",
                    fence.target().account
                ))
            }
            _ => api(
                e,
                iam_actions::s3::PUT_BUCKET_NOTIFICATION,
                data.arn("root", ResourceKind::Bucket, &bucket_name)
                    .to_gamja_arn(),
            ),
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
    let fn_binding = bindings
        .iter()
        .find(|b| b.addr.kind == ResourceKind::Function)
        .ok_or_else(invalid)?;
    let mut deps = Dependencies::from([("functionId".into(), fn_binding.id.0.clone())]);
    let source_arn = if let Some(arn) = node
        .desired
        .pointer("/source/sqs/arn")
        .and_then(Value::as_str)
    {
        let qname = text(&node.desired["source"]["sqs"]["queue"])?;
        if let Some(qb) = bindings
            .iter()
            .find(|b| b.addr.kind == ResourceKind::Queue && b.id.0.contains(&format!(":{qname}/")))
        {
            deps.insert("sourceId".into(), qb.id.0.clone());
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
        let table_binding = bindings
            .iter()
            .find(|b| b.addr.kind == ResourceKind::Table)
            .ok_or_else(invalid)?;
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
    {
        let dlq_name = queue_name_from_arn(dlq)?;
        if let Some(qb) = bindings.iter().find(|b| {
            b.addr.kind == ResourceKind::Queue && b.id.0.contains(&format!(":{dlq_name}/"))
        }) {
            deps.insert("onFailureId".into(), qb.id.0.clone());
        }
    }
    deps.insert("sourceArn".into(), source_arn.clone());
    Ok((fn_name, source_arn, deps))
}

fn esm_create_body(node: &ResourceNode, fn_name: &str, source_arn: &str) -> Result<Vec<u8>> {
    let mut body = json!({
        "EventSourceArn": source_arn,
        "FunctionName": fn_name,
        "Enabled": node.desired["enabled"],
    });
    if node.desired["source"].get("sqs").is_some() {
        if let Some(batch) = node.desired.get("batchSize").and_then(Value::as_u64) {
            body["BatchSize"] = json!(batch);
        }
    } else if let Some(stream) = node.desired["source"].get("tableStream") {
        body["StartingPosition"] =
            json!(wire_starting_position(text(&stream["startingPosition"])?)?);
        if let Some(batch) = node.desired.get("batchSize").and_then(Value::as_u64) {
            body["BatchSize"] = json!(batch);
        }
    } else if let Some(sched) = node.desired["source"].get("schedule") {
        body["ScheduleExpression"] = json!(text(&sched["expression"])?);
    } else {
        return Err(invalid());
    }
    if let Some(dlq) = node
        .desired
        .get("onFailure")
        .and_then(Value::as_str)
        .filter(|s| *s != DEFAULT_DLQ)
    {
        body["DestinationConfig"] = json!({"OnFailure": {"Destination": dlq}});
    }
    canonical_json_bytes(&body).map_err(failed)
}

fn esm_update_body(node: &ResourceNode) -> Result<Vec<u8>> {
    let mut body = json!({
        "Enabled": node.desired["enabled"],
    });
    if node.desired["source"].get("sqs").is_some() {
        let batch = node
            .desired
            .get("batchSize")
            .and_then(Value::as_u64)
            .unwrap_or(DEFAULT_SQS_BATCH_SIZE);
        body["BatchSize"] = json!(batch);
    } else if node.desired["source"].get("tableStream").is_some() {
        let batch = node
            .desired
            .get("batchSize")
            .and_then(Value::as_u64)
            .unwrap_or(DEFAULT_STREAM_BATCH_SIZE);
        body["BatchSize"] = json!(batch);
    } else if let Some(sched) = node.desired["source"].get("schedule") {
        body["ScheduleExpression"] = json!(text(&sched["expression"])?);
    } else {
        return Err(invalid());
    }
    let on_failure = node
        .desired
        .get("onFailure")
        .and_then(Value::as_str)
        .unwrap_or(DEFAULT_DLQ);
    body["DestinationConfig"] = if on_failure == DEFAULT_DLQ {
        json!({})
    } else {
        json!({"OnFailure": {"Destination": on_failure}})
    };
    canonical_json_bytes(&body).map_err(failed)
}

pub(super) async fn create(
    data: &Data,
    node: &ResourceNode,
    bindings: &[DependencyBinding],
    operation: &Digest,
    fence: &dyn MutationFence,
) -> Result<PhysicalId> {
    if is_s3_node(node, None) {
        let bucket_binding = bindings
            .iter()
            .find(|b| b.addr.kind == ResourceKind::Bucket)
            .ok_or_else(invalid)?;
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
    let body = esm_create_body(node, &fn_name, &source_arn)?;
    let _guard = fence.publication_guard().await;
    let context = MutationContext {
        target: fence.target().clone(),
        lease: fence.lease(),
        kind: Kind::EventSourceMapping,
        logical: node.addr.logical.clone(),
        name: fn_name.clone(),
        action: Action::Create,
        expected_revision: None,
        operation_id: operation.0.clone(),
        dependencies: deps,
        payload: model::ChunkId::from_bytes(&body).0,
    };
    let req = Request::post(ESM_PATH)
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(Bytes::from(body))
        .map_err(failed)?;
    let resp = data
        .client
        .stack_resource(&context, req)
        .await
        .map_err(|e| {
            api(
                e,
                iam_actions::lambda::CREATE_EVENT_SOURCE_MAPPING,
                data.arn(&fence.target().account, ResourceKind::Function, &fn_name)
                    .to_gamja_arn(),
            )
        })?;
    match stack_rpc::decode::<ServiceReply>(&resp.body).map_err(failed)? {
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
        let bucket_binding = bindings
            .iter()
            .find(|b| b.addr.kind == ResourceKind::Bucket)
            .ok_or_else(invalid)?;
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
    let create_body = esm_create_body(node, &fn_name, &source_arn)?;
    let _guard = fence.publication_guard().await;
    let context = MutationContext {
        target: fence.target().clone(),
        lease: fence.lease(),
        kind: Kind::EventSourceMapping,
        logical: node.addr.logical.clone(),
        name: fn_name.clone(),
        action: Action::Recover,
        expected_revision: None,
        operation_id: operation.0.clone(),
        dependencies: deps,
        payload: model::ChunkId::from_bytes(&create_body).0,
    };
    let req = Request::get(format!("{ESM_PATH}/{uuid}"))
        .body(Bytes::new())
        .map_err(failed)?;
    let resp = data
        .client
        .stack_resource(&context, req)
        .await
        .map_err(|e| {
            api(
                e,
                iam_actions::lambda::GET_EVENT_SOURCE_MAPPING,
                data.arn(&fence.target().account, ResourceKind::Trigger, &uuid)
                    .to_gamja_arn(),
            )
        })?;
    let expected_fn_arn = data
        .arn(&fence.target().account, ResourceKind::Function, &fn_name)
        .to_gamja_arn();
    match stack_rpc::decode::<ServiceReply>(&resp.body).map_err(failed)? {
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
        let (expected_bucket_id, expected_rule_id) = split_s3_id(&id.0).ok_or_else(invalid)?;
        let owned_id = owned_rule_id(&fence.target().stack, &node.addr.logical);
        if expected_rule_id != owned_id {
            return Err(DriverError::Conflict);
        }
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
    let body = esm_update_body(node)?;
    let _guard = fence.publication_guard().await;
    let context = MutationContext {
        target: fence.target().clone(),
        lease: fence.lease(),
        kind: Kind::EventSourceMapping,
        logical: node.addr.logical.clone(),
        name: fn_name,
        action: Action::Update(id.0.clone()),
        expected_revision: None,
        operation_id: operation.0.clone(),
        dependencies: deps,
        payload: model::ChunkId::from_bytes(&body).0,
    };
    let req = Request::put(format!("{ESM_PATH}/{}", id.0))
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(Bytes::from(body))
        .map_err(failed)?;
    let resp = data
        .client
        .stack_resource(&context, req)
        .await
        .map_err(|e| {
            api(
                e,
                iam_actions::lambda::UPDATE_EVENT_SOURCE_MAPPING,
                data.arn(&fence.target().account, ResourceKind::Trigger, &id.0)
                    .to_gamja_arn(),
            )
        })?;
    match stack_rpc::decode::<ServiceReply>(&resp.body).map_err(failed)? {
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
        let (expected_bucket_id, expected_rule_id) = split_s3_id(&id.0).ok_or_else(invalid)?;
        let owned_id = owned_rule_id(&fence.target().stack, &node.addr.logical);
        if expected_rule_id != owned_id {
            return Err(DriverError::Conflict);
        }
        publish_s3(data, node, Some(expected_bucket_id), None, op, false, fence).await?;
        return Ok(());
    }

    let Some(cfg) = get_esm(data, &id.0, &fence.target().account).await? else {
        return Ok(());
    };
    let (live_uuid, live_source_arn, live_fn_name, _) = esm_observed(&cfg)?;
    if live_uuid != id.0 {
        return Err(DriverError::Conflict);
    }
    if let Some(expected_fn) = node
        .desired
        .pointer("/publication/function")
        .and_then(Value::as_str)
        && expected_fn != live_fn_name
    {
        return Err(DriverError::Conflict);
    }
    if let Some(expected_src) = node
        .desired
        .pointer("/publication/sourceArn")
        .and_then(Value::as_str)
        && expected_src != live_source_arn
    {
        return Err(DriverError::Conflict);
    }
    let _guard = fence.publication_guard().await;
    let context = MutationContext {
        target: fence.target().clone(),
        lease: fence.lease(),
        kind: Kind::EventSourceMapping,
        logical: node.addr.logical.clone(),
        name: live_fn_name,
        action: Action::Delete(id.0.clone()),
        expected_revision: None,
        operation_id: op.0.clone(),
        dependencies: Dependencies::from([("sourceArn".into(), live_source_arn)]),
        payload: model::ChunkId::from_bytes(b"").0,
    };
    let req = Request::delete(format!("{ESM_PATH}/{}", id.0))
        .body(Bytes::new())
        .map_err(failed)?;
    let resp = data
        .client
        .stack_resource(&context, req)
        .await
        .map_err(|e| {
            api(
                e,
                iam_actions::lambda::DELETE_EVENT_SOURCE_MAPPING,
                data.arn(&fence.target().account, ResourceKind::Trigger, &id.0)
                    .to_gamja_arn(),
            )
        })?;
    match stack_rpc::decode::<ServiceReply>(&resp.body).map_err(failed)? {
        ServiceReply::Published(actual) if actual == id.0 => Ok(()),
        _ => Err(invalid()),
    }
}
