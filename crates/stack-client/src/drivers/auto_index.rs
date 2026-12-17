use super::*;
use contracts::auto_rag::{BucketAutoIndexStatus, bucket_auto_index_policy_id};
use stack::spec::AutoIndexSpec;

pub(crate) fn check_destroy(record: &DeploymentRecord) -> std::result::Result<(), StateError> {
    if record
        .inventory()
        .keys()
        .chain(record.pending().keys())
        .chain(record.retiring().keys().map(|(addr, _)| addr))
        .any(|a| a.kind == ResourceKind::AutoIndex)
    {
        return Err(StateError::Storage("Remove autoIndex from the spec and apply before destroying this stack. Destroy cannot disable indexing safely.".into()));
    }
    let has_s3_trigger = record
        .inventory()
        .iter()
        .any(|(a, item)| a.kind == ResourceKind::Trigger && item.context["kind"] == "s3")
        || record.pending().iter().any(|(a, p)| {
            a.kind == ResourceKind::Trigger && p.desired["source"].get("s3").is_some()
        })
        || record
            .retiring()
            .iter()
            .any(|((a, _), r)| a.kind == ResourceKind::Trigger && r.old.context["kind"] == "s3");
    if has_s3_trigger {
        return Err(StateError::Storage("Remove S3 triggers from the spec and apply before destroying this stack. Notification updates are rejected under destroy.".into()));
    }
    Ok(())
}
fn path(node: &ResourceNode) -> String {
    format!("/{}?gamja-auto-index", node.physical.as_str())
}
pub(super) fn request(node: &ResourceNode, action: &Action) -> Result<Wire> {
    match action {
        Action::Recover => Request::get(path(node)).body(Bytes::new()).map_err(failed),
        Action::Create | Action::Update(_) => {
            let mut fields = node.desired.clone();
            fields
                .as_object_mut()
                .ok_or_else(invalid)?
                .remove("publication");
            let spec: AutoIndexSpec = serde_json::from_value(fields).map_err(failed)?;
            let body = spec.request(node.physical.as_str());
            body.validate().map_err(failed)?;
            Request::put(path(node))
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(serde_json::to_vec(&body).map_err(failed)?.into())
                .map_err(failed)
        }
        Action::Delete(_) => Err(invalid()),
    }
}
pub(super) fn disable(node: &ResourceNode) -> Result<ResourceNode> {
    let mut removal = node.clone();
    let evidence = &node.desired["publication"];
    text(&evidence["bucket"])?;
    removal.desired = json!({"enabled":false,"publication":evidence});
    Ok(removal)
}
pub(super) fn parent(node: &ResourceNode) -> ResourceAddr {
    ResourceAddr::new(ResourceKind::Bucket, &node.addr.logical)
}
pub(super) async fn dependencies(
    data: &Data,
    node: &ResourceNode,
    bindings: &[DependencyBinding],
    action: &Action,
) -> Result<Dependencies> {
    let head = bucket::describe(data, node)
        .await?
        .ok_or(DriverError::Conflict)?;
    bind(node, bindings, action, &head)
}
fn bind(
    node: &ResourceNode,
    bindings: &[DependencyBinding],
    action: &Action,
    head: &Observation,
) -> Result<Dependencies> {
    let evidence = &node.desired["publication"];
    let generation = head.fields["ownerGeneration"]
        .as_u64()
        .filter(|v| *v > 0)
        .ok_or_else(invalid)?;
    if !evidence.is_null()
        && (evidence["bucket"] != head.id.0 || evidence["bucketGeneration"] != generation)
    {
        return Err(DriverError::Conflict);
    }
    let mut deps = Dependencies::from([
        ("bucket".into(), head.id.0.clone()),
        ("bucketGeneration".into(), generation.to_string()),
    ]);
    if let Action::Update(id) = action {
        if id != head.id.as_str() {
            return Err(DriverError::Conflict);
        }
        deps.insert("incarnation".into(), text(&evidence["incarnation"])?.into());
    }
    let [binding] = bindings else {
        return Err(invalid());
    };
    if binding.addr != parent(node) || binding.id != head.id {
        return Err(DriverError::Conflict);
    }
    Ok(deps)
}
pub(super) async fn recover(
    data: &Data,
    node: &ResourceNode,
    bindings: &[DependencyBinding],
    id: String,
    generation: u64,
) -> Result<Live> {
    let head = bucket::describe(data, node)
        .await?
        .ok_or(DriverError::Conflict)?;
    if head.id.0 != id || head.fields["ownerGeneration"] != generation {
        return Err(DriverError::Conflict);
    }
    Ok(recovered(id, bindings))
}
pub(super) async fn review(
    data: &Data,
    node: &ResourceNode,
    id: Option<&PhysicalId>,
    review: &mut Review<'_>,
) -> Result<Live> {
    let Some(head) = bucket::describe(data, node).await? else {
        return if id.is_some() {
            Err(DriverError::Conflict)
        } else {
            Ok(Live::Absent)
        };
    };
    if id.is_some_and(|v| v != &head.id) {
        return Err(DriverError::Conflict);
    }
    let name = node.physical.as_str();
    let response = data
        .read(
            ServiceId::S3,
            Request::get(path(node))
                .body(Bytes::new())
                .map_err(failed)?,
            iam_actions::s3::GET_BUCKET_AUTO_INDEX,
            data.arn("root", ResourceKind::AutoIndex, name)
                .to_gamja_arn(),
        )
        .await?
        .ok_or_else(invalid)?;
    let status: BucketAutoIndexStatus = response.json().map_err(failed)?;
    if status.bucket != name
        || status.policy_id != bucket_auto_index_policy_id(name).map_err(failed)?
    {
        return Err(invalid());
    }
    let mut prepared = node.clone();
    let mut evidence = json!({"bucket":head.id,"bucketGeneration":head.fields["ownerGeneration"]});
    let live = match (status.revision, status.incarnation) {
        (0, None) if !status.enabled && id.is_none() => Live::Absent,
        (revision, Some(incarnation)) if revision > 0 => {
            evidence["revision"] = json!(revision);
            evidence["incarnation"] = json!(incarnation.to_string());
            // Newly created configurations receive an incarnation on their first status GET.
            let old = review
                .record
                .and_then(|r| r.inventory().get(&node.addr))
                .map_or(&node.desired["publication"], |item| &item.context);
            if !old.is_null()
                && ["bucket", "bucketGeneration", "incarnation"]
                    .iter()
                    .any(|k| old.get(*k).is_some_and(|v| v != &evidence[k]))
            {
                return Err(DriverError::Conflict);
            }
            Live::Present {
                id: head.id.clone(),
                bindings: vec![DependencyBinding {
                    addr: parent(node),
                    id: head.id,
                }],
                owned_marker: None,
                observed: json!({
                    "enabled":status.enabled,"providerId":status.provider_id,
                    "includePrefixes":status.include_prefixes,"includeSuffixes":status.include_suffixes,
                    "maxObjectBytes":status.max_object_bytes
                }),
            }
        }
        _ => return Err(DriverError::Conflict),
    };
    prepared.desired["publication"] = evidence;
    review.prepared = Some(prepared);
    Ok(live)
}
pub(super) fn diff(node: &ResourceNode, live: &Value) -> Vec<FieldChange> {
    [
        "enabled",
        "providerId",
        "includePrefixes",
        "includeSuffixes",
        "maxObjectBytes",
    ]
    .into_iter()
    .filter_map(|key| {
        let desired = node.desired.get(key)?;
        change(
            format!("/buckets/{}/autoIndex/{key}", node.addr.logical),
            &live[key],
            desired,
            false,
        )
    })
    .collect()
}
