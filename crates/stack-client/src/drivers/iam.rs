use super::*;
use stack_rpc::iam::{Observation as Entity, Observe};

pub(super) fn arn(data: &Data, account: &str, name: &str) -> Result<String> {
    let kind = match data.kind {
        Kind::IamPolicy => ResourceKind::IamPolicy,
        Kind::IamRole => ResourceKind::IamRole,
        _ => return Err(invalid()),
    };
    Ok(data.arn(account, kind, name).to_gamja_arn())
}
pub(super) fn owner(id: &str) -> Result<&str> {
    id.rsplit_once('/')
        .filter(|(_, epoch)| epoch.parse::<u64>().is_ok_and(|v| v > 0))
        .map(|(arn, _)| arn)
        .ok_or_else(invalid)
}
pub(super) fn dependencies(
    kind: Kind,
    bindings: &[DependencyBinding],
    action: &Action,
) -> Result<Dependencies> {
    if matches!(action, Action::Delete(_)) || kind == Kind::IamPolicy {
        return Ok(Dependencies::new());
    }
    let expected = if kind == Kind::IamRole {
        ResourceKind::IamPolicy
    } else {
        ResourceKind::IamRole
    };
    bindings
        .iter()
        .map(|b| {
            if b.addr.kind != expected {
                return Err(invalid());
            }
            Ok((owner(b.id.as_str())?.into(), b.id.0.clone()))
        })
        .collect()
}
fn collection(kind: Kind) -> Result<&'static str> {
    match kind {
        Kind::IamPolicy => Ok("/auth/v1/authz/policies"),
        Kind::IamRole => Ok("/auth/v1/authz/roles"),
        _ => Err(invalid()),
    }
}
fn role(d: &Value) -> Value {
    json!({
        "trust_policy_json":d["trust"]["document"],
        "attached_policies":d["policies"],
        "inline_policy_json":d["inlinePolicy"],
        "max_session_secs":d["maxSessionS"].as_u64().unwrap_or(3600),
        "enabled":true, "allow_console_admin":false, "permission_boundary":null
    })
}
pub(super) fn request(
    data: &Data,
    node: &ResourceNode,
    action: &Action,
    account: &str,
) -> Result<Wire> {
    let base = collection(data.kind)?;
    let name = node.physical.as_str();
    let item = format!("{base}/{account}/{name}");
    let builder = match action {
        Action::Recover => return Request::get(item).body(Bytes::new()).map_err(failed),
        Action::Create => Request::post(base),
        Action::Update(_) => Request::put(item),
        Action::Delete(_) => Request::delete(item),
    }
    .header(http::header::ORIGIN, data.client.origin());
    let bytes = if matches!(action, Action::Delete(_)) {
        Bytes::new()
    } else {
        let mut body = if data.kind == Kind::IamRole {
            if !node.desired["trust"]["document"].is_object() {
                return Err(DriverError::failed(
                    "IAM role requires a trust document or Kubernetes service account",
                ));
            }
            role(&node.desired)
        } else {
            json!({"policy_json":node.desired})
        };
        body["namespace"] = json!(account);
        body["name"] = json!(name);
        canonical_json_bytes(&body).map_err(failed)?.into()
    };
    builder
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(bytes)
        .map_err(failed)
}
pub(super) async fn observe(
    data: &Data,
    kind: Kind,
    name: &str,
    fence: &dyn MutationFence,
) -> Result<Option<Observation>> {
    let _guard = fence.publication_guard().await;
    let read = Observe {
        target: fence.target().clone(),
        lease: fence.lease(),
        kind,
        name: name.into(),
    };
    let account = &read.target.account;
    let expected = read.entity().map_err(failed)?.arn;
    let req = observation_request(
        format!("{}/{account}/{name}", collection(kind)?),
        read.encode().map_err(failed)?,
    )?;
    let permission = kind.iam_read_permission().map_err(failed)?;
    let response = data
        .client
        .call(ServiceId::Iam, req)
        .await
        .map_err(|e| api(e, permission, expected.clone()))?;
    let Some(row): Option<Entity<Value>> = response.json().map_err(failed)? else {
        return Ok(None);
    };
    let id = row.incarnation.ok_or(DriverError::Conflict)?;
    if row.arn != expected
        || owner(&id)? != expected
        || row.revision == 0
        || row.document["name"] != name
        || row.document["namespace"] != *account
    {
        return Err(invalid());
    }
    Ok(Some(Observation {
        id: id.into(),
        revision: row.revision,
        fields: row.document,
        bindings: vec![],
    }))
}
pub(super) async fn binding(
    data: &Data,
    kind: Kind,
    name: &str,
    fence: &dyn MutationFence,
) -> Result<DependencyBinding> {
    let live = observe(data, kind, name, fence)
        .await?
        .ok_or(DriverError::Conflict)?;
    let resource = if kind == Kind::IamRole {
        ResourceKind::IamRole
    } else {
        ResourceKind::IamPolicy
    };
    Ok(DependencyBinding {
        addr: ResourceAddr::new(resource, name),
        id: live.id,
    })
}
fn document(value: &Value) -> Result<Value> {
    serde_json::from_str(text(value)?).map_err(failed)
}
pub(super) async fn review(
    data: &Data,
    node: &ResourceNode,
    id: Option<&PhysicalId>,
    review: &Review<'_>,
) -> Result<Live> {
    let fence = review.fence.ok_or_else(invalid)?;
    let Some(mut live) = observe(data, data.kind, node.physical.as_str(), fence).await? else {
        return Ok(Live::Absent);
    };
    if id.is_some_and(|v| v != &live.id) {
        return Err(DriverError::Conflict);
    }
    let d = &mut live.fields;
    if data.kind == Kind::IamPolicy {
        live.fields = document(&d["policy_json"])?;
        // Policy Resource references are ARNs, with no physical IDs in IAM.
        // Retain ordering edges only for the exact document that produced them.
        if live.fields == node.desired
            && let Some(item) = review.record.and_then(|r| r.inventory().get(&node.addr))
            && item.id == live.id
            && item.digest == node.desired_digest
        {
            live.bindings.clone_from(&item.bindings);
        }
    } else {
        d["trust_policy_json"] = document(&d["trust_policy_json"])?;
        if !d["inline_policy_json"].is_null() {
            d["inline_policy_json"] = document(&d["inline_policy_json"])?;
        }
        let mut names = Vec::new();
        for p in d["attached_policies"].as_array().ok_or_else(invalid)? {
            let (ns, name) = text(p)?.split_once('/').ok_or_else(invalid)?;
            if ns != fence.target().account {
                return Err(invalid());
            }
            names.push(name.to_owned());
            live.bindings
                .push(binding(data, Kind::IamPolicy, name, fence).await?);
        }
        names.sort();
        d["attached_policies"] = json!(names);
    }
    Ok(live.live())
}
pub(super) fn diff(node: &ResourceNode, live: &Value) -> Vec<FieldChange> {
    if node.addr.kind == ResourceKind::IamPolicy {
        return change(
            format!("/iam/policies/{}", node.addr.logical),
            live,
            &node.desired,
            false,
        )
        .into_iter()
        .collect();
    }
    role(&node.desired)
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(key, value)| {
            change(
                format!("/iam/roles/{}/{key}", node.addr.logical),
                &live[key],
                value,
                false,
            )
        })
        .collect()
}
