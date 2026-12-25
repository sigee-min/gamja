//! Event source mapping (SQS, TableStream, Schedule) observation, inputs, and RPCs.

use super::super::{
    Data, Dependencies, Result, api, failed, invalid, json_request, queue, recovered, table, text,
};
use super::spec::{self, DEFAULT_DLQ, SourceKind};
use contracts::{
    iam_actions::{dynamodb as ddb_iam, lambda as lam_iam},
    sqs::canonical_queue_arn,
    stack_rpc::{
        self,
        mutation::{Action, Kind, LiveBinding, MutationContext, ServiceReply},
    },
};
use http::Request;
use serde_json::{Value, json};
use stack::engine::{
    DependencyBinding, Digest, DriverError, Live, MutationFence, PhysicalId, ResourceAddr,
    ResourceKind, ResourceNode, Review, canonical_json_bytes,
};
use transport::{http_client::Bytes, public_client::ServiceId};

const ESM_PATH: &str = "/2015-03-31/event-source-mappings";

fn non_empty_str<'a>(val: Option<&'a Value>, ignore: &str) -> Option<&'a str> {
    val.and_then(Value::as_str).filter(|s| *s != ignore)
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
        .read(ServiceId::DynamoDb, req, ddb_iam::DESCRIBE_TABLE, arn)
        .await?
    else {
        return Ok(None);
    };
    let value: Value = reply.json().map_err(failed)?;
    let obs = table::observation(data, table_name, &value, Some(account))?;
    let raw = value["Table"]["LatestStreamArn"]
        .as_str()
        .filter(|s| !s.is_empty());
    Ok(Some((
        obs.id,
        raw.map(spec::canonical_stream_arn).transpose()?,
    )))
}

async fn get(data: &Data, uuid: &str, account: &str) -> Result<Option<Value>> {
    let req = Request::get(format!("{ESM_PATH}/{uuid}"))
        .body(Bytes::new())
        .map_err(failed)?;
    let arn = data
        .arn(account, ResourceKind::Trigger, uuid)
        .to_gamja_arn();
    data.read(
        ServiceId::Lambda,
        req,
        lam_iam::GET_EVENT_SOURCE_MAPPING,
        arn,
    )
    .await?
    .map(|r| r.json::<Value>().map_err(failed))
    .transpose()
}

async fn list_by_pair(
    data: &Data,
    fn_name: &str,
    source_arn: &str,
    account: &str,
) -> Result<Option<Value>> {
    let enc = |s: &str| model::encoding::uri_encode(s.as_bytes());
    let (enc_src, enc_fn) = (enc(source_arn), enc(fn_name));
    let arn = data.arn(account, ResourceKind::Trigger, "*").to_gamja_arn();
    let mut marker: Option<String> = None;
    loop {
        let mut path = format!("{ESM_PATH}?EventSourceArn={enc_src}&FunctionName={enc_fn}");
        if let Some(m) = &marker {
            path.push_str("&Marker=");
            path.push_str(&enc(m));
        }
        let req = Request::get(path).body(Bytes::new()).map_err(failed)?;
        let resp = data
            .client
            .call(ServiceId::Lambda, req)
            .await
            .map_err(|e| api(e, lam_iam::LIST_EVENT_SOURCE_MAPPINGS, arn.clone()))?;
        let page: Value = resp.json().map_err(failed)?;
        for item in page["EventSourceMappings"].as_array().ok_or_else(invalid)? {
            if spec::parse_esm_source(text(&item["EventSourceArn"])?)?.1 == source_arn
                && spec::fn_name_from_arn(text(&item["FunctionArn"])?)? == fn_name
            {
                return Ok(Some(item.clone()));
            }
        }
        let Some(next) = non_empty_str(page.get("NextMarker"), "") else {
            return Ok(None);
        };
        marker = Some(next.to_owned());
    }
}

fn observed(cfg: &Value) -> Result<(String, SourceKind, String, String, Value)> {
    let uuid = text(&cfg["UUID"])?.to_owned();
    let (kind, source_arn) = spec::parse_esm_source(text(&cfg["EventSourceArn"])?)?;
    let fn_name = spec::fn_name_from_arn(text(&cfg["FunctionArn"])?)?;
    let on_failure = non_empty_str(cfg.pointer("/DestinationConfig/OnFailure/Destination"), "")
        .map(|dest| canonical_queue_arn(dest).map_err(|_| invalid()))
        .transpose()?
        .unwrap_or_else(|| DEFAULT_DLQ.to_owned());
    let mut fields = json!({
        "kind": kind.as_str(),
        "function": fn_name,
        "sourceArn": source_arn,
        "enabled": text(&cfg["State"])? != "Disabled",
        "onFailure": on_failure,
    });
    if kind.default_batch_size().is_some() {
        fields["batchSize"] = json!(cfg["BatchSize"].as_u64().ok_or_else(invalid)?);
    }
    let pos_from_wire = |v| spec::starting_position(v, false);
    match kind {
        SourceKind::Sqs => {}
        SourceKind::TableStream => {
            fields["table"] = json!(spec::table_name_from_stream_arn(&source_arn)?);
            fields["startingPosition"] = json!(pos_from_wire(text(&cfg["StartingPosition"])?)?);
        }
        SourceKind::Schedule => fields["expression"] = json!(text(&cfg["ScheduleExpression"])?),
        SourceKind::S3 => return Err(invalid()),
    }
    Ok((uuid, kind, source_arn, fn_name, fields))
}

async fn resolve_inputs(
    data: &Data,
    node: &ResourceNode,
    bindings: &[DependencyBinding],
    account: &str,
) -> Result<(String, String, Dependencies)> {
    let fn_name = text(&node.desired["function"])?.to_owned();
    let fn_id = spec::req_binding(bindings, ResourceKind::Function)?;
    let mut deps = Dependencies::from([("functionId".into(), fn_id.id.0.clone())]);
    let mut deps_push = |k: &str, v: String| deps.insert(k.into(), v);
    let src = &node.desired["source"];
    let source_arn = match SourceKind::from_source(src).ok_or_else(invalid)? {
        k @ (SourceKind::Sqs | SourceKind::Schedule) => {
            if k == SourceKind::Sqs
                && let Some(id) = spec::queue_binding_id(bindings, text(&src["sqs"]["queue"])?)
            {
                deps_push("sourceId", id);
            }
            text(&src[k.as_str()]["arn"])?.to_owned()
        }
        SourceKind::TableStream => {
            let tname = text(&src["tableStream"]["table"])?;
            let tb = spec::req_binding(bindings, ResourceKind::Table)?;
            let (live_id, stream_arn) = describe_table_stream(data, tname, account)
                .await?
                .ok_or(DriverError::Conflict)?;
            if live_id != tb.id {
                return Err(DriverError::Conflict);
            }
            deps_push("sourceId", tb.id.0.clone());
            let msg = format!("table '{tname}' does not have an active stream enabled");
            stream_arn.ok_or_else(|| DriverError::failed(msg))?
        }
        SourceKind::S3 => return Err(invalid()),
    };
    if let Some(dlq) = non_empty_str(node.desired.get("onFailure"), DEFAULT_DLQ)
        && let Some(id) = spec::queue_binding_id(bindings, &spec::queue_name_from_arn(dlq)?)
    {
        deps_push("onFailureId", id);
    }
    deps_push("sourceArn", source_arn.clone());
    Ok((fn_name, source_arn, deps))
}

fn body(node: &ResourceNode, create: Option<(&str, &str)>) -> Result<Vec<u8>> {
    let mut payload = json!({"Enabled": node.desired["enabled"]});
    if let Some((fn_name, source_arn)) = create {
        payload["EventSourceArn"] = json!(source_arn);
        payload["FunctionName"] = json!(fn_name);
    }
    let src = &node.desired["source"];
    let kind = SourceKind::from_source(src).ok_or_else(invalid)?;
    let def_batch = create
        .is_none()
        .then(|| kind.default_batch_size())
        .flatten();
    if let Some(b) = node
        .desired
        .get("batchSize")
        .and_then(Value::as_u64)
        .or(def_batch)
    {
        payload["BatchSize"] = json!(b);
    }
    match kind {
        SourceKind::TableStream if create.is_some() => {
            let pos = text(&src["tableStream"]["startingPosition"])?;
            payload["StartingPosition"] = json!(spec::starting_position(pos, true)?);
        }
        SourceKind::Schedule => {
            payload["ScheduleExpression"] = json!(text(&src["schedule"]["expression"])?);
        }
        SourceKind::S3 => return Err(invalid()),
        SourceKind::Sqs | SourceKind::TableStream => {}
    }
    if let Some(dest) = non_empty_str(node.desired.get("onFailure"), DEFAULT_DLQ) {
        payload["DestinationConfig"] = json!({"OnFailure": {"Destination": dest}});
    } else if create.is_none() {
        payload["DestinationConfig"] = json!({});
    }
    canonical_json_bytes(&payload).map_err(failed)
}

struct EsmRpc<'a> {
    fn_name: String,
    action: Action,
    recover_uuid: Option<&'a str>,
    operation: &'a Digest,
    dependencies: Dependencies,
    payload: Vec<u8>,
}

async fn rpc(
    data: &Data,
    node: &ResourceNode,
    call: EsmRpc<'_>,
    fence: &dyn MutationFence,
) -> Result<ServiceReply> {
    let payload_digest = model::ChunkId::from_bytes(&call.payload).0;
    let (req, arn_kind, arn_name) = match &call.action {
        Action::Create => (
            Request::post(ESM_PATH),
            ResourceKind::Function,
            call.fn_name.as_str(),
        ),
        Action::DisableRetain(_) => return Err(invalid()),
        Action::Recover => {
            let uuid = call.recover_uuid.ok_or_else(invalid)?;
            (
                Request::get(format!("{ESM_PATH}/{uuid}")),
                ResourceKind::Trigger,
                uuid,
            )
        }
        Action::Update(id) => (
            Request::put(format!("{ESM_PATH}/{id}")),
            ResourceKind::Trigger,
            id.as_str(),
        ),
        Action::Delete(id) => (
            Request::delete(format!("{ESM_PATH}/{id}")),
            ResourceKind::Trigger,
            id.as_str(),
        ),
    };
    let (req, body) = if matches!(call.action, Action::Create | Action::Update(_)) {
        (
            req.header(http::header::CONTENT_TYPE, "application/json"),
            Bytes::from(call.payload),
        )
    } else {
        (req, Bytes::new())
    };
    let req = req.body(body).map_err(failed)?;
    let arn = data
        .arn(&fence.target().account, arn_kind, arn_name)
        .to_gamja_arn();
    let _guard = fence.publication_guard().await;
    let context = MutationContext {
        target: fence.target().clone(),
        lease: fence.lease(),
        kind: Kind::EventSourceMapping,
        logical: node.addr.logical.clone(),
        name: call.fn_name,
        action: call.action,
        expected_revision: None,
        operation_id: call.operation.0.clone(),
        dependencies: call.dependencies,
        payload: payload_digest,
    };
    let permission = context.permission().map_err(failed)?;
    let resp = data
        .client
        .stack_resource(&context, req)
        .await
        .map_err(|e| api(e, permission, arn))?;
    stack_rpc::decode::<ServiceReply>(&resp.body).map_err(failed)
}

pub(super) async fn review(
    data: &Data,
    node: &ResourceNode,
    id: Option<&PhysicalId>,
    review: &mut Review<'_>,
    fence: &dyn MutationFence,
) -> Result<(Live, Option<String>)> {
    let account = &fence.target().account;
    let mut prepared = node.clone();
    let src = &node.desired["source"];
    let has_desired_source = src.is_object();
    let desired_source_arn = match SourceKind::from_source(src) {
        Some(k @ (SourceKind::Sqs | SourceKind::Schedule)) => {
            src[k.as_str()]["arn"].as_str().map(str::to_owned)
        }
        Some(SourceKind::TableStream) => match src["tableStream"]["table"].as_str() {
            Some(tname) => describe_table_stream(data, tname, account)
                .await?
                .and_then(|(_, arn)| arn)
                .inspect(|arn| prepared.desired["source"]["tableStream"]["arn"] = json!(arn)),
            None => None,
        },
        Some(SourceKind::S3) | None => None,
    };
    let live_cfg = match (id, has_desired_source, &desired_source_arn) {
        (Some(uuid), _, _) => get(data, &uuid.0, account).await?,
        (None, true, Some(src_arn)) => {
            list_by_pair(data, text(&node.desired["function"])?, src_arn, account).await?
        }
        _ => None,
    };
    if has_desired_source {
        let mut meta = json!({"kind": "esm", "function": node.desired["function"]});
        if let Some(s) = desired_source_arn.as_deref() {
            meta["sourceArn"] = json!(s);
        }
        prepared.desired["publication"] = meta;
    }
    let Some(cfg) = live_cfg else {
        if has_desired_source {
            review.prepared = Some(prepared);
        }
        return Ok((Live::Absent, None));
    };
    let (uuid, live_kind, live_source_arn, live_fn_name, fields) = observed(&cfg)?;
    let on_failure = text(&fields["onFailure"])?;
    let mut bindings = Vec::new();
    let mut push = |kind, name: String, id| {
        bindings.push(DependencyBinding {
            addr: ResourceAddr::new(kind, name),
            id,
        });
    };
    for q_arn in [
        (live_kind == SourceKind::Sqs).then_some(live_source_arn.as_str()),
        (on_failure != DEFAULT_DLQ).then_some(on_failure),
    ]
    .into_iter()
    .flatten()
    {
        let qname = spec::queue_name_from_arn(q_arn)?;
        let probe = spec::probe_node(ResourceKind::Queue, &qname)?;
        if let Some(q) = queue::describe(data, &probe).await? {
            push(ResourceKind::Queue, qname, q.id);
        }
    }
    if live_kind == SourceKind::TableStream {
        let tname = spec::table_name_from_stream_arn(&live_source_arn)?;
        let probe = spec::probe_node(ResourceKind::Table, &tname)?;
        if let Some(t) = table::describe(data, &probe, Some(account)).await? {
            push(ResourceKind::Table, tname, t.id);
        }
    }
    if !has_desired_source {
        prepared.desired["publication"] = json!({
            "kind": "esm",
            "function": live_fn_name,
            "sourceArn": live_source_arn,
        });
    }
    review.prepared = Some(prepared);
    Ok((
        Live::Present {
            id: uuid.into(),
            observed: fields,
            bindings,
            owned_marker: None,
        },
        Some(live_fn_name),
    ))
}

pub(super) async fn mutate(
    data: &Data,
    node: &ResourceNode,
    existing_id: Option<&PhysicalId>,
    bindings: &[DependencyBinding],
    operation: &Digest,
    fence: &dyn MutationFence,
) -> Result<PhysicalId> {
    let (fn_name, source_arn, deps) =
        resolve_inputs(data, node, bindings, &fence.target().account).await?;
    let create = existing_id
        .is_none()
        .then_some((fn_name.as_str(), source_arn.as_str()));
    let payload = body(node, create)?;
    let action = existing_id.map_or(Action::Create, |id| Action::Update(id.0.clone()));
    match rpc(
        data,
        node,
        EsmRpc {
            fn_name,
            action,
            recover_uuid: None,
            operation,
            dependencies: deps,
            payload,
        },
        fence,
    )
    .await?
    {
        ServiceReply::Published(id) if existing_id.map_or(!id.is_empty(), |e| id == e.0) => {
            Ok(id.into())
        }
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
    let (fn_name, source_arn, deps) =
        resolve_inputs(data, node, bindings, &fence.target().account).await?;
    let Some(found) = list_by_pair(data, &fn_name, &source_arn, &fence.target().account).await?
    else {
        return Ok(Live::Absent);
    };
    let uuid = text(&found["UUID"])?.to_owned();
    let create_body = body(node, Some((&fn_name, &source_arn)))?;
    let expected_fn_arn = data
        .arn(&fence.target().account, ResourceKind::Function, &fn_name)
        .to_gamja_arn();
    match rpc(
        data,
        node,
        EsmRpc {
            fn_name,
            action: Action::Recover,
            recover_uuid: Some(&uuid),
            operation,
            dependencies: deps,
            payload: create_body,
        },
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

pub(super) async fn delete(
    data: &Data,
    node: &ResourceNode,
    id: &PhysicalId,
    operation: &Digest,
    fence: &dyn MutationFence,
) -> Result<()> {
    let Some(cfg) = get(data, &id.0, &fence.target().account).await? else {
        return Ok(());
    };
    let (live_uuid, _, live_source_arn, live_fn_name, _) = observed(&cfg)?;
    let mismatch = |ptr, actual: &str| {
        node.desired
            .pointer(ptr)
            .and_then(Value::as_str)
            .is_some_and(|v| v != actual)
    };
    if live_uuid != id.0
        || mismatch("/publication/function", &live_fn_name)
        || mismatch("/publication/sourceArn", &live_source_arn)
    {
        return Err(DriverError::Conflict);
    }
    match rpc(
        data,
        node,
        EsmRpc {
            fn_name: live_fn_name,
            action: Action::Delete(id.0.clone()),
            recover_uuid: None,
            operation,
            dependencies: Dependencies::from([("sourceArn".into(), live_source_arn)]),
            payload: Vec::new(),
        },
        fence,
    )
    .await?
    {
        ServiceReply::Published(actual) if actual == id.0 => Ok(()),
        _ => Err(invalid()),
    }
}
