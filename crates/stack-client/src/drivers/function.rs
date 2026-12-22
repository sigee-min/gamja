use super::*;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use stack_rpc::function::{CODE_SHA256, INSPECT, Observation as Function, Observe};

const PATH: &str = "/2015-03-31/functions";
const CFG: [(&str, &str); 5] = [
    ("Runtime", "runtime"),
    ("Handler", "handler"),
    ("MemorySize", "memoryMb"),
    ("Timeout", "timeoutS"),
    ("Role", "role"),
];
fn configuration(d: &Value) -> Value {
    let mut m: serde_json::Map<String, Value> =
        CFG.iter().map(|&(l, k)| (l.into(), d[k].clone())).collect();
    m.insert("Environment".into(), json!({"Variables": d["env"]}));
    Value::Object(m)
}
pub(super) fn request(kind: Kind, node: &ResourceNode, action: &Action) -> Result<Wire> {
    let item = format!("{PATH}/{}", node.physical.as_str());
    let d = &node.desired;
    let (builder, body) = match action {
        Action::Recover => return Request::get(item).body(Bytes::new()).map_err(failed),
        Action::Delete(_) => return Request::delete(item).body(Bytes::new()).map_err(failed),
        Action::Create => {
            let mut body = configuration(d);
            body["FunctionName"] = json!(node.physical);
            body["Code"] = d["artifact"].clone();
            (Request::post(PATH), body)
        }
        Action::Update(_) => {
            let (suffix, mut body) = if kind == Kind::FunctionCode {
                ("code", d["artifact"].clone())
            } else {
                ("configuration", configuration(d))
            };
            body["RevisionId"] = json!(text(&d["revision"])?);
            (Request::put(format!("{item}/{suffix}")), body)
        }
    };
    builder
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(canonical_json_bytes(&body).map_err(failed)?.into())
        .map_err(failed)
}
pub(super) fn bind(
    kind: Kind,
    node: &ResourceNode,
    action: &Action,
    deps: &mut Dependencies,
) -> Result<()> {
    let d = &node.desired;
    if matches!(action, Action::Update(_) | Action::Delete(_)) {
        deps.insert("RevisionId".into(), text(&d["revision"])?.into());
    }
    if kind == Kind::FunctionCode || matches!(action, Action::Create | Action::Recover) {
        let pin = text(&d["pin"])?;
        if pin != INSPECT && !deps.contains_key(text(&d["role"])?) {
            return Err(DriverError::failed(
                "Function publication requires a managed execution role",
            ));
        }
        deps.insert(CODE_SHA256.into(), pin.into());
    }
    Ok(())
}
pub(super) async fn observe(
    data: &Data,
    node: &ResourceNode,
    id: Option<&PhysicalId>,
    fence: &dyn MutationFence,
) -> Result<Option<Function<Value>>> {
    let _guard = fence.publication_guard().await;
    let read = Observe {
        target: fence.target().clone(),
        lease: fence.lease(),
        logical: node.addr.logical.clone(),
        name: node.physical.0.clone(),
    };
    let req = observation_request(
        format!("{PATH}/{}", read.name),
        read.encode().map_err(failed)?,
    )?;
    let expected = data.node_arn(node, fence);
    let response = data
        .client
        .call(ServiceId::Lambda, req)
        .await
        .map_err(|e| {
            api(
                e,
                iam_actions::lambda::GET_FUNCTION,
                expected.to_gamja_arn(),
            )
        })?;
    let mut row: Option<Function<Value>> = stack_rpc::decode(&response.body).map_err(failed)?;
    if let Some(r) = &mut row {
        if r.target != read.target
            || r.logical != read.logical
            || r.instance_id.is_empty()
            || id.is_some_and(|v| v.as_str() != r.instance_id)
            || r.configuration["FunctionName"] != read.name
            || r.configuration["FunctionArn"] != expected.to_aws_arn()
        {
            return Err(DriverError::Conflict);
        }
        text(&r.configuration["RevisionId"])?;
        text(&r.configuration["CodeSha256"])?;
        if r.configuration["Environment"].is_null() {
            r.configuration["Environment"] = json!({"Variables":{}});
        }
        let (ns, name) = contracts::authz::canonical_role_key(text(&r.configuration["Role"])?)
            .map_err(failed)?;
        if ns != read.target.account {
            return Err(invalid());
        }
        r.configuration["Role"] = json!(data.arn(&ns, ResourceKind::IamRole, &name).to_gamja_arn());
    }
    Ok(row)
}
fn code_driver(data: &Data) -> Data {
    Data {
        kind: Kind::FunctionCode,
        client: data.client.clone(),
        spec: data.spec,
    }
}
fn artifact(node: &mut ResourceNode, stack: &str) -> Result<()> {
    use stack::spec::CodeSource;
    let d = &mut node.desired;
    let (bucket, key, pin) = match serde_json::from_value(d["code"].clone()).map_err(failed)? {
        CodeSource::Path { .. } => {
            return Err(DriverError::failed(
                "package and upload Function paths before applying",
            ));
        }
        CodeSource::S3 { bucket, key } => (bucket, key, INSPECT.to_owned()),
        CodeSource::Zip { sha256 } => {
            let digest = model::hex::decode_array_lower::<32>(&sha256, "invalid ZIP digest")
                .map_err(failed)?;
            (
                text(&d["codeBucket"])?.to_owned(),
                format!("stack-code/{stack}/{}/{sha256}.zip", node.addr.logical),
                STANDARD.encode(digest),
            )
        }
    };
    d["artifact"] = json!({"S3Bucket":bucket,"S3Key":key});
    d["pin"] = json!(pin);
    Ok(())
}
pub(super) async fn review(
    data: &Data,
    node: &ResourceNode,
    id: Option<&PhysicalId>,
    review: &mut Review<'_>,
) -> Result<Live> {
    let fence = review.fence.ok_or_else(invalid)?;
    let row = observe(data, node, id, fence).await?;
    let mut prepared = node.clone();
    if node.desired.get("code").is_some() {
        if !node
            .deps
            .iter()
            .any(|dep| dep.kind == ResourceKind::IamRole)
        {
            return Err(DriverError::failed(
                "Function publication requires a managed execution role",
            ));
        }
        artifact(&mut prepared, &fence.target().stack)?;
        if prepared.desired["pin"] == INSPECT {
            let code = code_driver(data);
            let (driver, action) = match &row {
                Some(r) => {
                    prepared.desired["revision"] = r.configuration["RevisionId"].clone();
                    (&code, Action::Update(r.instance_id.clone()))
                }
                None => (data, Action::Create),
            };
            let op = canonical_json_digest(&(&node.addr, &prepared.desired)).map_err(failed)?;
            let ServiceReply::FunctionCodeDigest(pin) = driver
                .publish(&prepared, &[], &op, action, None, fence)
                .await?
            else {
                return Err(invalid());
            };
            if !STANDARD.decode(&pin).is_ok_and(|v| v.len() == 32) {
                return Err(invalid());
            }
            prepared.desired["pin"] = json!(pin);
        }
        review.prepared = Some(prepared.clone());
    }
    let Some(row) = row else {
        return Ok(Live::Absent);
    };
    let mut fields = row.configuration;
    let (_, name) = contracts::authz::canonical_role_key(text(&fields["Role"])?).map_err(failed)?;
    let binding = iam::binding(data, Kind::IamRole, &name, fence).await?;
    fields["pin"] = prepared.desired["pin"].clone();
    Ok(Live::Present {
        id: row.instance_id.into(),
        observed: fields,
        bindings: vec![binding],
        owned_marker: None,
    })
}
fn env_eq(live: &Value, desired: &Value) -> bool {
    live.as_object()
        .is_some_and(|o| o.len() == 1 && o.get("Variables") == Some(desired))
}
pub(super) fn diff(diff: &mut Diff<'_>) {
    let d = &diff.1.desired;
    for (lk, dk) in CFG {
        diff.cmp(lk, &diff.2[lk], &d[dk], false);
    }
    if !env_eq(&diff.2["Environment"], &d["env"]) {
        diff.push(
            "Environment",
            &diff.2["Environment"],
            json!({"Variables": d["env"]}),
            false,
        );
    }
    diff.cmp("CodeSha256", &diff.2["CodeSha256"], &diff.2["pin"], false);
}
pub(super) async fn update(
    data: &Data,
    node: &ResourceNode,
    id: &PhysicalId,
    operation: &Digest,
    bindings: &[DependencyBinding],
    fence: &dyn MutationFence,
) -> Result<()> {
    let mut row = observe(data, node, Some(id), fence)
        .await?
        .ok_or(DriverError::Conflict)?;
    let mut prepared = node.clone();
    let action = Action::Update(id.0.clone());
    let c = &row.configuration;
    if CFG.iter().any(|(lk, dk)| c[*lk] != node.desired[*dk])
        || !env_eq(&c["Environment"], &node.desired["env"])
    {
        prepared.desired["revision"] = c["RevisionId"].clone();
        let op = canonical_json_digest(&(operation, "configuration")).map_err(failed)?;
        match data
            .publish(&prepared, bindings, &op, action.clone(), None, fence)
            .await?
        {
            ServiceReply::Published(actual) if actual == id.0 => {}
            _ => return Err(invalid()),
        }
        row = observe(data, node, Some(id), fence)
            .await?
            .ok_or(DriverError::Conflict)?;
    }
    if row.configuration["CodeSha256"] != node.desired["pin"] {
        prepared.desired["revision"] = row.configuration["RevisionId"].clone();
        match code_driver(data)
            .publish(&prepared, bindings, operation, action, None, fence)
            .await?
        {
            ServiceReply::PublishedFunction {
                incarnation,
                code_sha256,
            } if incarnation == id.0 && code_sha256 == node.desired["pin"] => {}
            _ => return Err(invalid()),
        }
    }
    Ok(())
}
pub(super) async fn delete(
    data: &Data,
    node: &ResourceNode,
    id: &PhysicalId,
    operation: Option<&Digest>,
    fence: &dyn MutationFence,
) -> Result<()> {
    let Some(row) = observe(data, node, Some(id), fence).await? else {
        return Ok(());
    };
    let mut prepared = node.clone();
    prepared.desired["revision"] = row.configuration["RevisionId"].clone();
    let op = canonical_json_digest(&(
        fence.target(),
        &node.addr,
        id,
        &prepared.desired["revision"],
    ))
    .map_err(failed)?;
    match data
        .publish(
            &prepared,
            &[],
            operation.unwrap_or(&op),
            Action::Delete(id.0.clone()),
            None,
            fence,
        )
        .await?
    {
        ServiceReply::Published(actual) if actual == id.0 => Ok(()),
        _ => Err(invalid()),
    }
}
