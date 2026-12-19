//! S3 bucket notification trigger observation, rule construction, and CAS publication.

use super::super::{Data, Dependencies, Observation, Result, api, bucket, failed, invalid, text};
use super::{s3_xml, spec};
use contracts::{
    headers, iam_actions,
    notification::{BucketNotificationConfig, FunctionNotificationRule},
    stack_rpc::{
        self,
        mutation::{Action, Kind, MutationContext, ServiceReply},
    },
};
use http::Request;
use serde_json::{Value, json};
use stack::engine::{
    DependencyBinding, Digest, DriverError, Live, MutationFence, PhysicalId, ResourceAddr,
    ResourceKind, ResourceNode, Review,
};
use transport::{
    http_client::Bytes,
    public_client::{PublicApiError, ServiceId},
};

async fn describe_bucket(data: &Data, name: &str) -> Result<Option<Observation>> {
    bucket::describe(data, &spec::probe_node(ResourceKind::Bucket, name)?).await
}

fn owner_generation(head: &Observation) -> Result<u64> {
    head.fields["ownerGeneration"]
        .as_u64()
        .filter(|v| *v > 0)
        .ok_or_else(invalid)
}

async fn read_notifications(data: &Data, bucket: &str) -> Result<(u64, BucketNotificationConfig)> {
    let req = Request::get(format!("/{bucket}?notification"))
        .body(Bytes::new())
        .map_err(failed)?;
    let arn = data
        .arn("root", ResourceKind::Bucket, bucket)
        .to_gamja_arn();
    let resp = data
        .client
        .call(ServiceId::S3, req)
        .await
        .map_err(|e| api(e, iam_actions::s3::GET_BUCKET_NOTIFICATION, arn))?;
    let rev = resp
        .headers
        .get(headers::RESOURCE_REVISION)
        .and_then(|v| v.to_str().ok());
    let revision = rev
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or_else(invalid)?;
    Ok((revision, s3_xml::parse_notification_xml(&resp.body)?))
}

fn desired_rule(node: &ResourceNode, owned_id: String) -> Result<FunctionNotificationRule> {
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

pub(super) async fn write(
    data: &Data,
    node: &ResourceNode,
    existing_id: Option<&PhysicalId>,
    bindings: &[DependencyBinding],
    remove: bool,
    operation: &Digest,
    fence: &dyn MutationFence,
) -> Result<PhysicalId> {
    let (expected_bucket_id, owned_id) = match existing_id {
        Some(id) => {
            let (bid, oid) = spec::verify_s3_id(id, node, fence)?;
            (bid.to_owned(), oid)
        }
        None => {
            let bid = spec::req_binding(bindings, ResourceKind::Bucket)?
                .id
                .0
                .clone();
            (
                bid,
                spec::owned_rule_id(&fence.target().stack, &node.addr.logical),
            )
        }
    };
    let rule = (!remove)
        .then(|| desired_rule(node, owned_id.clone()))
        .transpose()?;
    let bucket_name = spec::s3_bucket_name(node, None, false)?;
    let head = describe_bucket(data, &bucket_name)
        .await?
        .ok_or(DriverError::Conflict)?;
    let generation = owner_generation(&head)?;
    let pub_gen = node
        .desired
        .pointer("/publication/bucketGeneration")
        .and_then(Value::as_u64);
    if head.id.0 != expected_bucket_id || pub_gen.is_some_and(|p| p != generation) {
        return Err(DriverError::Conflict);
    }
    let (revision, mut cfg) = read_notifications(data, &bucket_name).await?;
    let function_arn = rule.as_ref().map(|r| r.function_arn.clone());
    if !s3_xml::merge_owned(&mut cfg, &owned_id, rule)? && function_arn.is_none() {
        return Ok(format!("{}/{owned_id}", head.id.0).into());
    }
    let body = serde_json::to_vec(&cfg).map_err(failed)?;
    let _guard = fence.publication_guard().await;
    let context = MutationContext {
        target: fence.target().clone(),
        lease: fence.lease(),
        kind: Kind::Trigger,
        logical: node.addr.logical.clone(),
        name: bucket_name.clone(),
        action: if existing_id.is_none() {
            Action::Create
        } else {
            Action::Update(head.id.0.clone())
        },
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
    let permission = context.permission().map_err(failed)?;
    let response = data.client.stack_resource(&context, req).await.map_err(|e| match &e {
        PublicApiError::Response { status: http::StatusCode::BAD_REQUEST, .. } => DriverError::failed(format!(
            "S3 notification destination validation failed for bucket '{bucket_name}' -> '{}'; \
             ensure the function owner has granted s3.amazonaws.com lambda:InvokeFunction for source bucket ARN \
             '{bucket_arn}' and source account '{}' via AddPermission, then retry apply",
            function_arn.as_deref().unwrap_or("<function>"),
            fence.target().account
        )),
        _ => api(e, permission, bucket_arn),
    })?;
    match stack_rpc::decode::<ServiceReply>(&response.body).map_err(failed)? {
        ServiceReply::Published(actual) if actual == head.id.0 => {
            Ok(format!("{actual}/{owned_id}").into())
        }
        _ => Err(invalid()),
    }
}

pub(super) async fn review(
    data: &Data,
    node: &ResourceNode,
    id: Option<&PhysicalId>,
    review: &mut Review<'_>,
    fence: &dyn MutationFence,
) -> Result<(Live, Option<String>)> {
    let inv_item = review.record.and_then(|r| r.inventory().get(&node.addr));
    let inv = inv_item
        .and_then(|i| i.context.get("bucket"))
        .and_then(Value::as_str);
    let bucket_name = spec::s3_bucket_name(node, inv, id.is_some())?;
    let mut prepared = node.clone();
    let Some(head) = describe_bucket(data, &bucket_name).await? else {
        prepared.desired["publication"] = json!({"kind": "s3", "bucket": bucket_name});
        review.prepared = Some(prepared);
        return Ok((Live::Absent, None));
    };
    let generation = owner_generation(&head)?;
    let owned_id = spec::owned_rule_id(&fence.target().stack, &node.addr.logical);
    let expected_id = format!("{}/{owned_id}", head.id.0);
    let mut pub_meta = json!({"kind": "s3", "bucket": bucket_name, "bucketId": head.id.0, "bucketGeneration": generation});
    if let Some(existing_id) = id {
        if existing_id.0 != expected_id {
            prepared.desired["publication"] = pub_meta;
            review.prepared = Some(prepared);
            return Ok((Live::Absent, None));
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
    let (revision, cfg) = read_notifications(data, &bucket_name).await?;
    pub_meta["revision"] = json!(revision);
    prepared.desired["publication"] = pub_meta;
    review.prepared = Some(prepared);
    let Some(rule) = s3_xml::find_owned(&cfg, &owned_id)? else {
        return Ok((Live::Absent, None));
    };
    Ok((
        Live::Present {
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
            bindings: vec![DependencyBinding {
                addr: ResourceAddr::new(ResourceKind::Bucket, &bucket_name),
                id: head.id,
            }],
            owned_marker: Some(owned_id),
        },
        Some(spec::fn_name_from_arn(&rule.function_arn)?),
    ))
}

pub(super) async fn recover_create(
    data: &Data,
    node: &ResourceNode,
    bindings: &[DependencyBinding],
    fence: &dyn MutationFence,
) -> Result<Live> {
    let bucket_name = text(&node.desired["source"]["s3"]["bucket"])?;
    let Some(head) = describe_bucket(data, bucket_name).await? else {
        return Ok(Live::Absent);
    };
    if head.id != spec::req_binding(bindings, ResourceKind::Bucket)?.id {
        return Err(DriverError::Conflict);
    }
    let (_, cfg) = read_notifications(data, bucket_name).await?;
    let owned_id = spec::owned_rule_id(&fence.target().stack, &node.addr.logical);
    let expected_rule = desired_rule(node, owned_id.clone())?;
    match s3_xml::find_owned(&cfg, &owned_id)? {
        Some(live_rule) if *live_rule == expected_rule => Ok(Live::Present {
            id: format!("{}/{owned_id}", head.id.0).into(),
            observed: Value::Null,
            bindings: bindings.to_vec(),
            owned_marker: Some(owned_id),
        }),
        Some(_) => Err(DriverError::Conflict),
        None => Ok(Live::Absent),
    }
}
