//! Native cluster reads and receipt-backed mutations.
use super::*;
const PATH: &str = "/v1/kvstore/clusters";

pub(super) fn request(node: &ResourceNode, action: &Action) -> Result<Wire> {
    let d = &node.desired;
    let path = format!("{PATH}/{}", node.physical);
    let (builder, body) = match action {
        Action::Create => (
            Request::post(PATH),
            json!({"cluster_id":node.physical.0,"engine":d["engine"],"tls_enabled":d["tls"],"tags":d["tags"]}),
        ),
        Action::Update(_) => (
            Request::patch(path),
            json!({"tls_enabled":d["tls"],"tags":d["tags"]}),
        ),
        Action::Delete(_) => return Request::delete(path).body(Bytes::new()).map_err(failed),
        Action::Recover => return Request::get(path).body(Bytes::new()).map_err(failed),
    };
    builder
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(canonical_json_bytes(&body).map_err(failed)?.into())
        .map_err(failed)
}

pub(super) async fn describe(data: &Data, node: &ResourceNode) -> Result<Option<Observation>> {
    let req = request(node, &Action::Recover)?;
    let Some(response) = data
        .read(
            ServiceId::Kvstore,
            req,
            iam_actions::kvstore::DESCRIBE_CLUSTERS,
            node.physical.0.clone(),
        )
        .await?
    else {
        return Ok(None);
    };
    let v: Value = serde_json::from_slice(&response.body).map_err(|_| invalid())?;
    snapshot(node, data.client.region(), &v).map(Some)
}

pub(super) fn snapshot(node: &ResourceNode, region: &str, v: &Value) -> Result<Observation> {
    let namespace = v["namespace"].as_str().ok_or_else(invalid)?;
    let arn = resolve_arn(
        region,
        namespace,
        ResourceKind::KvCluster,
        node.physical.as_str(),
    )
    .to_gamja_arn();
    if v["cluster_id"] != node.physical.0
        || v["arn"] != arn
        || v["engine"] != "kvstore"
        || !v["tls_enabled"].is_boolean()
        || !v["tags"]
            .as_object()
            .is_some_and(|o| o.values().all(Value::is_string))
        || !v["endpoint_port"]
            .as_u64()
            .is_some_and(|p| (1..=65535).contains(&p))
    {
        return Err(invalid());
    }
    let id = v["incarnation"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(invalid)?;
    let revision = v["revision"]
        .as_u64()
        .filter(|r| *r > 0)
        .ok_or_else(invalid)?;
    Ok(Observation {
        id: id.into(),
        revision,
        bindings: vec![],
        fields: json!({"engine":v["engine"],"port":v["endpoint_port"],"tls":v["tls_enabled"],"tags":v["tags"],"revision":revision}),
    })
}

pub(super) async fn review(
    data: &Data,
    node: &ResourceNode,
    id: Option<&PhysicalId>,
    review: &mut Review<'_>,
) -> Result<Live> {
    let mut prepared = node.clone();
    let d = &mut prepared.desired;
    let prune = d.get("engine").is_none();
    if !prune {
        d["publication"] = json!({"engine":d["engine"],"port":d["port"]});
    }
    let Some(mut live) = describe(data, node).await? else {
        if prune {
            return Ok(Live::Absent);
        }
        if !matches!(d["engine"].as_str(), Some("kvstore" | "redis" | "valkey"))
            || (!d["port"].is_null() && d["port"] != 6379)
        {
            return Err(DriverError::failed(
                "unsupported cluster engine or gateway port",
            ));
        }
        review.prepared = Some(prepared);
        return Ok(Live::Absent);
    };
    if id.is_some_and(|id| *id != live.id) {
        return Err(DriverError::Conflict);
    }
    if let Some(old) = review.record.and_then(|r| r.inventory().get(&node.addr)) {
        // The service canonicalizes engine aliases on write.
        live.fields["engine"] = old.context["engine"].clone();
        if old.context["port"].is_null() && d["port"].is_null() {
            live.fields["port"] = Value::Null;
        }
    }
    d["publication"]["revision"] = json!(live.revision);
    review.prepared = Some(prepared);
    Ok(live.live())
}

pub(super) fn diff(node: &ResourceNode, live: &Value) -> Vec<FieldChange> {
    ["engine", "port", "tls", "tags"]
        .into_iter()
        .filter_map(|key| {
            change(
                format!("/kv/{}/{key}", node.addr.logical),
                &live[key],
                &node.desired[key],
                matches!(key, "engine" | "port"),
            )
        })
        .collect()
}
