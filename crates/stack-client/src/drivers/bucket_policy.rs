use super::*;
pub(super) fn request(node: &ResourceNode, action: &Action) -> Result<Wire> {
    let path = format!("/{}?policy", node.physical.as_str());
    let (method, body) = match action {
        Action::Recover => (Method::GET, Bytes::new()),
        Action::Delete(_) => (Method::DELETE, Bytes::new()),
        Action::Create | Action::Update(_) => (
            Method::PUT,
            canonical_json_bytes(&node.desired).map_err(failed)?.into(),
        ),
    };
    Request::builder()
        .method(method)
        .uri(path)
        .body(body)
        .map_err(failed)
}
pub(super) fn diff(node: &ResourceNode, live: &Value) -> Vec<FieldChange> {
    change(
        format!("/buckets/{}/policy", node.addr.logical),
        live,
        &node.desired,
        false,
    )
    .into_iter()
    .collect()
}

fn many(value: &Value) -> &[Value] {
    match value {
        Value::Array(list) => list,
        v => std::slice::from_ref(v),
    }
}

// Only the authorized live document supplies edges. Desired refs may have
// drifted, and inventory probes may not have a desired document at all.
pub(super) fn resources(
    document: &Value,
    parent: &str,
    region: &str,
) -> Result<std::collections::BTreeMap<ResourceAddr, String>> {
    let mut refs = std::collections::BTreeMap::new();
    for statement in many(document.get("Statement").ok_or_else(invalid)?) {
        let resources = match (statement.get("Resource"), statement.get("NotResource")) {
            (Some(resources), None) => resources,
            (None, Some(_)) => continue,
            _ => return Err(invalid()),
        };
        for value in many(resources) {
            let raw = value.as_str().ok_or_else(invalid)?;
            if raw == "*" {
                continue;
            }
            let arn = contracts::authz::parse_arn(raw).map_err(failed)?;
            let (kind, name) = match arn.canonical_service() {
                "s3" => {
                    let bucket = arn.s3_resource().map_err(failed)?.bucket;
                    if bucket == parent {
                        continue;
                    }
                    contracts::validation::validate_bucket_name(&bucket).map_err(failed)?;
                    (ResourceKind::Bucket, bucket)
                }
                "table" if arn.region == region && arn.namespace == "root" => {
                    let name = arn
                        .resource
                        .strip_prefix("table/")
                        .ok_or_else(invalid)?
                        .split('/')
                        .next()
                        .ok_or_else(invalid)?;
                    contracts::table::TableName::validate_str(name).map_err(failed)?;
                    (ResourceKind::Table, name.to_owned())
                }
                "sqs" if arn.region == region => {
                    let name = arn.resource.trim_end_matches("/*");
                    contracts::validation::validate_segment_id(name).map_err(failed)?;
                    (ResourceKind::Queue, name.to_owned())
                }
                _ => {
                    return Err(DriverError::failed(
                        "unsupported or out-of-scope live policy dependency",
                    ));
                }
            };
            let key = ResourceAddr::new(kind, name);
            if refs
                .insert(key, arn.namespace.clone())
                .is_some_and(|old| old != arn.namespace)
            {
                return Err(invalid());
            }
        }
    }
    Ok(refs)
}

pub(super) async fn describe(data: &Data, node: &ResourceNode) -> Result<Option<Observation>> {
    let Some(mut doc) = bucket::describe(data, node).await? else {
        return Ok(None);
    };
    doc.bindings.push(DependencyBinding {
        addr: ResourceAddr::new(ResourceKind::Bucket, &node.addr.logical),
        id: doc.id.clone(),
    });
    for (addr, namespace) in resources(&doc.fields, node.physical.as_str(), data.client.region())? {
        let probe = ResourceNode::new(
            addr.clone(),
            addr.logical.clone(),
            Value::Null,
            vec![],
            DeletionPolicy::Retain,
            false,
        )
        .map_err(failed)?;
        let dependency = match addr.kind {
            ResourceKind::Bucket => bucket::describe(data, &probe).await?,
            ResourceKind::Table => table::describe(data, &probe, Some(&namespace)).await?,
            ResourceKind::Queue => queue::describe(data, &probe).await?,
            _ => return Err(invalid()),
        }
        .ok_or(DriverError::Conflict)?;
        if addr.kind == ResourceKind::Queue
            && !dependency.id.as_str().starts_with(&format!(
                "{}/",
                data.arn(&namespace, ResourceKind::Queue, &addr.logical)
                    .to_gamja_arn()
            ))
        {
            return Err(invalid());
        }
        doc.bindings.push(DependencyBinding {
            addr,
            id: dependency.id,
        });
    }
    Ok(Some(doc))
}
