//! The signed Data API owns DDL, credentials and the catalog snapshot.
use super::*;
use stack_rpc::rdb::{Catalog, DeletePolicy, PasswordVersion, Plan, Request as CatalogRequest};

pub(super) fn cluster(node: &ResourceNode) -> Result<&str> {
    text(&node.desired["publication"]["cluster"])
}

fn wire(node: &ResourceNode, plan: Plan) -> Result<Wire> {
    let request = CatalogRequest {
        admin_secret_arn: text(&node.desired["publication"]["adminSecretArn"])?.into(),
        plan,
    };
    json_wire(
        Request::post("/Execute"),
        serde_json::to_vec(&request).map_err(failed)?,
    )
}

pub(super) fn request(
    node: &ResourceNode,
    action: &Action,
    bindings: &[DependencyBinding],
) -> Result<Wire> {
    let d = &node.desired;
    let plan = match (node.addr.kind, action) {
        (ResourceKind::RdbDatabase, Action::Delete(_))
            if node.deletion == DeletionPolicy::Delete =>
        {
            Plan::DropDatabase {
                deletion_policy: DeletePolicy::Delete,
            }
        }
        (ResourceKind::RdbRole, Action::Delete(_)) if node.deletion == DeletionPolicy::Delete => {
            Plan::DropRole {}
        }
        (_, Action::Delete(_)) => return Err(invalid()),
        (ResourceKind::RdbDatabase, _) => Plan::Database {
            extensions: serde_json::from_value(d["extensions"].clone()).map_err(|_| invalid())?,
        },
        (ResourceKind::RdbRole, _) => {
            let (db, _) = node.addr.logical.split_once(':').ok_or_else(invalid)?;
            let mut member_of = std::collections::BTreeMap::new();
            for parent in d["memberOf"].as_array().ok_or_else(invalid)? {
                let name = text(parent)?;
                let addr = ResourceAddr::rdb_role(db, name).map_err(|_| invalid())?;
                let binding = bindings
                    .iter()
                    .find(|b| b.addr == addr)
                    .ok_or_else(invalid)?;
                member_of.insert(name.into(), binding.id.0.clone());
            }
            let password = if d["password"].is_null() {
                None
            } else {
                Some(PasswordVersion {
                    password_secret_arn: text(&d["publication"]["passwordSecretArn"])?.into(),
                    version_id: text(&d["publication"]["versionId"])?.into(),
                })
            };
            Plan::Role {
                login: d["login"].as_bool().ok_or_else(invalid)?,
                member_of,
                password,
            }
        }
        _ => return Err(invalid()),
    };
    wire(node, plan)
}

pub(super) fn reply(node: &ResourceNode, body: &[u8], recover: bool) -> Result<ServiceReply> {
    let v: Value = serde_json::from_slice(body).map_err(|_| invalid())?;
    if recover {
        if v == json!({"missing":true}) {
            return Ok(ServiceReply::Missing);
        }
        snapshot(node, &v)?.ok_or_else(invalid)?;
    }
    Ok(ServiceReply::Published(text(&v["incarnation"])?.into()))
}

pub(super) fn snapshot(node: &ResourceNode, v: &Value) -> Result<Option<Observation>> {
    for key in [
        "incarnation",
        "revision",
        "catalog",
        "applied",
        "currentVersionId",
    ] {
        if v.get(key).is_none() {
            return Err(invalid());
        }
    }
    if v["incarnation"].is_null() {
        if !v["revision"].is_null() || !v["applied"].is_null() || !v["catalog"].is_null() {
            return Err(invalid());
        }
        return Ok(None);
    }
    let revision = positive_u64(&v["revision"])?;
    let catalog: Catalog = serde_json::from_value(v["catalog"].clone()).map_err(|_| invalid())?;
    let mut fields = match (node.addr.kind, catalog) {
        (ResourceKind::RdbDatabase, Catalog::Database { mut extensions }) => {
            extensions.sort();
            json!({"extensions":extensions})
        }
        (
            ResourceKind::RdbRole,
            Catalog::Role {
                login,
                mut member_of,
                has_password,
            },
        ) => {
            member_of.sort();
            json!({"login":login,"memberOf":member_of,"hasPassword":has_password})
        }
        _ => return Err(invalid()),
    };
    fields["revision"] = json!(revision);
    fields["applied"] = v["applied"].clone();
    fields["currentVersionId"] = v["currentVersionId"].clone();
    Ok(Some(Observation {
        id: text(&v["incarnation"])?.into(),
        revision,
        fields,
        bindings: vec![],
    }))
}

pub(super) async fn describe(
    data: &Data,
    node: &ResourceNode,
    id: Option<&PhysicalId>,
    review: &mut Review<'_>,
) -> Result<Live> {
    let fence = review.fence.ok_or_else(invalid)?;
    let mut prepared = node.clone();
    let d = &mut prepared.desired;
    if d.get("adminSecret").is_some() {
        let cluster = d["cluster"].as_str().unwrap_or("default");
        if let Some(old) = review.record.and_then(|r| r.inventory().get(&node.addr))
            && old.context["cluster"] != cluster
        {
            return Err(DriverError::failed("cluster is immutable"));
        }
        d["publication"] =
            json!({"cluster":cluster,"adminSecretArn":text(&d["adminSecret"]["secretArn"])?});
        if let Some(extensions) = d["extensions"].as_array() {
            let mut names = std::collections::BTreeSet::new();
            for e in extensions {
                let name = text(e)?;
                if stack_rpc::rdb::extension_version(name).is_none() || !names.insert(name) {
                    return Err(DriverError::failed(
                        "unsupported or duplicate database extension",
                    ));
                }
            }
        }
        if d["memberOf"].as_array().is_some_and(|m| m.len() > 32) {
            return Err(invalid());
        }
    }
    let arn = if d["password"].is_null() {
        None
    } else {
        Some(text(&d["password"]["secretArn"])?.to_owned())
    };
    let request = wire(
        &prepared,
        Plan::Observe {
            password_secret_arn: arn.clone(),
        },
    )?;
    let operation = canonical_json_digest(&(
        "observe",
        fence.target(),
        &node.addr,
        &prepared.desired_digest,
    ))
    .map_err(failed)?;
    let cluster_name = cluster(&prepared)?.to_owned();
    let cluster_arn = data
        .arn(&fence.target().account, node.addr.kind, &cluster_name)
        .to_gamja_arn();
    let payload_digest = model::ChunkId::from_bytes(request.body()).0;
    let response = data
        .send_mutation(
            Mutation {
                kind: data.kind,
                logical: &prepared.addr.logical,
                name: prepared.physical.0.clone(),
                action: Action::Recover,
                operation: &operation,
                revision: None,
                dependencies: [("cluster".into(), cluster_name)].into(),
                payload_digest,
                request,
            },
            fence,
            |e, perm| api(e, perm, cluster_arn),
        )
        .await?;
    let v: Value = serde_json::from_slice(&response.body).map_err(|_| invalid())?;
    let live = snapshot(node, &v)?;
    if let Some(arn) = arn {
        let version = text(&v["currentVersionId"])?;
        if version.len() > 256 {
            return Err(invalid());
        }
        if !v["applied"].is_null()
            && (v["applied"]["passwordSecretArn"] != arn
                || text(&v["applied"]["versionId"]).is_err())
        {
            return Err(invalid());
        }
        prepared.desired["publication"]["passwordSecretArn"] = json!(arn);
        prepared.desired["publication"]["versionId"] = json!(version);
    } else if !v["currentVersionId"].is_null() || !v["applied"].is_null() {
        return Err(invalid());
    }
    if let Some(o) = &live {
        prepared.desired["publication"]["revision"] = json!(o.revision);
    }
    review.prepared = Some(prepared);
    let Some(mut o) = live else {
        return Ok(Live::Absent);
    };
    if id.is_some_and(|id| id != &o.id) {
        return Err(DriverError::Conflict);
    }
    if node.addr.kind == ResourceKind::RdbRole
        && let Some(record) = review.record
    {
        let (db, _) = node.addr.logical.split_once(':').ok_or_else(invalid)?;
        let mut bind = |addr| {
            if let Some(item) = record.inventory().get(&addr) {
                o.bindings.push(DependencyBinding {
                    addr,
                    id: item.id.clone(),
                });
            }
        };
        bind(ResourceAddr::new(ResourceKind::RdbDatabase, db));
        for parent in o.fields["memberOf"].as_array().ok_or_else(invalid)? {
            // External grants are still visible in the field diff.
            if let Ok(addr) = ResourceAddr::rdb_role(db, text(parent)?) {
                bind(addr);
            }
        }
    }
    Ok(o.live())
}

pub(super) fn cmp_sorted(d: &mut Diff<'_>, key: &str, rm: bool) {
    let (live, ls) = (&d.2[key], d.2[key].as_array().map(Vec::as_slice));
    let ds = d.1.desired[key].as_array().map_or(&[][..], Vec::as_slice);
    if ls == Some(ds) {
        return;
    }
    let mut refs: Vec<_> = ds.iter().collect();
    refs.sort_by_key(|v| v.as_str());
    if ls.is_some_and(|l| l.iter().eq(refs.iter().copied())) {
        return;
    }
    let imm = rm && ls.is_some_and(|o| o.iter().any(|e| !refs.contains(&e)));
    d.push(key, live, refs.into_iter().cloned().collect(), imm);
}
pub(super) fn diff_role(d: &mut Diff<'_>) {
    d.key("login", false);
    cmp_sorted(d, "memberOf", false);
    let (pw, applied) = (&d.1.desired["password"], &d.2["applied"]);
    let (secret, ver) = (&pw["secretArn"], &d.2["currentVersionId"]);
    let unbound = d.2["hasPassword"] == true && applied.is_null();
    let after = match pw.is_null() {
        true if !unbound && applied.is_null() => return,
        true => Value::Null,
        false
            if applied.as_object().is_some_and(|o| {
                o.len() == 2
                    && o.get("passwordSecretArn") == Some(secret)
                    && o.get("versionId") == Some(ver)
            }) =>
        {
            return;
        }
        false => json!({"passwordSecretArn": secret, "versionId": ver}),
    };
    let before = if unbound {
        json!("unbound")
    } else {
        applied.clone()
    };
    d.push("password", &before, after, false);
}
