use super::*;
pub(super) fn request(node: &ResourceNode, action: &Action) -> Result<Wire> {
    let name = &node.physical.0;
    let req = match action {
        Action::Create => Request::put(format!("/{name}")),
        Action::Delete(_) => Request::delete(format!("/{name}")),
        Action::Recover => Request::get(format!("/{name}?location")),
        Action::Update(_) => return Err(invalid()),
    };
    req.body(Bytes::new()).map_err(failed)
}

pub(super) async fn describe(data: &Data, node: &ResourceNode) -> Result<Option<Observation>> {
    let name = node.physical.as_str();
    let policy = node.addr.kind == ResourceKind::BucketPolicy;
    let (req, action) = if policy {
        (
            Request::get(format!("/{name}?policy")),
            iam_actions::s3::GET_BUCKET_POLICY,
        )
    } else {
        (
            Request::head(format!("/{name}")),
            iam_actions::s3::LIST_BUCKET,
        )
    };
    let Some(r) = data
        .read(
            ServiceId::S3,
            req.body(Bytes::new()).map_err(failed)?,
            action,
            data.arn("root", ResourceKind::Bucket, name).to_gamja_arn(),
        )
        .await?
    else {
        return Ok(None);
    };
    let header = |key: &'static str| {
        r.headers
            .get(key)
            .and_then(|s| s.to_str().ok())
            .filter(|s| !s.is_empty())
            .ok_or_else(invalid)
    };
    let id = PhysicalId::from(header(headers::RESOURCE_INCARNATION)?);
    let revision = header(headers::RESOURCE_REVISION)?
        .parse::<u64>()
        .map_err(failed)?;
    if revision == 0 {
        return Err(invalid());
    }
    let (dataset, version) = id.as_str().split_once(':').ok_or_else(invalid)?;
    let version = version.parse::<u64>().map_err(failed)?;
    if dataset.parse::<u64>().is_err() || version == 0 || (!policy && version != revision) {
        return Err(invalid());
    }
    let fields = if policy {
        r.json().map_err(failed)?
    } else {
        let generation = header(headers::BUCKET_OWNER_GENERATION)?
            .parse::<u64>()
            .map_err(failed)?;
        if generation == 0 {
            return Err(invalid());
        }
        json!({"name":name,"ownerGeneration":generation})
    };
    Ok(Some(Observation {
        id,
        revision,
        fields,
        bindings: vec![],
    }))
}
pub(super) fn diff(node: &ResourceNode, live: &Value) -> Vec<FieldChange> {
    change(
        format!("/buckets/{}/name", node.addr.logical),
        &live["name"],
        &json!(node.physical),
        true,
    )
    .into_iter()
    .collect()
}
