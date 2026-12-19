//! Pure trigger identity, source/ARN parsing, routing classification, and field diffing.

use super::super::{Result, change, failed, invalid};
use contracts::{
    authz::{Arn, parse_arn},
    sqs::{canonical_queue_arn, parse_queue_arn},
};
use serde_json::{Value, json};
use stack::engine::{
    DeletionPolicy, DependencyBinding, DriverError, FieldChange, MutationFence, PhysicalId,
    ResourceAddr, ResourceKind, ResourceNode,
};

pub(super) const DEFAULT_DLQ: &str = "default-dlq";

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Route {
    S3,
    Esm,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum SourceKind {
    S3,
    Sqs,
    TableStream,
    Schedule,
}

impl SourceKind {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::S3 => "s3",
            Self::Sqs => "sqs",
            Self::TableStream => "tableStream",
            Self::Schedule => "schedule",
        }
    }

    pub(super) fn default_batch_size(self) -> Option<u64> {
        match self {
            Self::Sqs => Some(10),
            Self::TableStream => Some(100),
            Self::S3 | Self::Schedule => None,
        }
    }

    pub(super) fn from_source(src: &Value) -> Option<Self> {
        [Self::S3, Self::Sqs, Self::TableStream, Self::Schedule]
            .into_iter()
            .find(|kind| src.get(kind.as_str()).is_some())
    }
}

/// Single routing authority for review, create, recover_create, update and delete.
pub(super) fn route(node: &ResourceNode, id: Option<&PhysicalId>) -> Route {
    let is_s3 = match id {
        Some(existing) => existing.0.contains("/stack:"),
        None if node.desired["source"].is_object() => {
            SourceKind::from_source(&node.desired["source"]) == Some(SourceKind::S3)
        }
        None => node.desired["publication"]["kind"] == "s3",
    };
    if is_s3 { Route::S3 } else { Route::Esm }
}

pub(super) fn starting_position(value: &str, to_wire: bool) -> Result<&'static str> {
    match (to_wire, value) {
        (true, "latest") => Ok("LATEST"),
        (true, "trimHorizon") => Ok("TRIM_HORIZON"),
        (false, "LATEST") => Ok("latest"),
        (false, "TRIM_HORIZON") => Ok("trimHorizon"),
        _ => Err(invalid()),
    }
}

pub(super) fn owned_rule_id(stack: &str, logical: &str) -> String {
    format!("stack:{stack}:{logical}")
}

pub(super) fn verify_s3_id<'a>(
    id: &'a PhysicalId,
    node: &ResourceNode,
    fence: &dyn MutationFence,
) -> Result<(&'a str, String)> {
    let (bucket_id, rule_id) =
        id.0.find("/stack:")
            .map(|i| (&id.0[..i], &id.0[i + 1..]))
            .ok_or_else(invalid)?;
    let owned_id = owned_rule_id(&fence.target().stack, &node.addr.logical);
    if rule_id != owned_id {
        return Err(DriverError::Conflict);
    }
    Ok((bucket_id, owned_id))
}

pub(super) fn s3_bucket_name(
    node: &ResourceNode,
    inv: Option<&str>,
    has_id: bool,
) -> Result<String> {
    let d = &node.desired;
    let src = d.pointer("/source/s3/bucket").and_then(Value::as_str);
    let pub_b = d.pointer("/publication/bucket").and_then(Value::as_str);
    let name = if has_id {
        inv.or(pub_b).or(src)
    } else {
        src.or(pub_b)
    };
    name.filter(|s| !s.is_empty())
        .map(str::to_owned)
        .ok_or_else(invalid)
}

pub(super) fn req_binding(
    bindings: &[DependencyBinding],
    kind: ResourceKind,
) -> Result<&DependencyBinding> {
    bindings
        .iter()
        .find(|b| b.addr.kind == kind)
        .ok_or_else(invalid)
}

pub(super) fn queue_binding_id(bindings: &[DependencyBinding], queue_name: &str) -> Option<String> {
    let needle = format!(":{queue_name}/");
    bindings
        .iter()
        .find(|b| b.addr.kind == ResourceKind::Queue && b.id.0.contains(&needle))
        .map(|b| b.id.0.clone())
}

pub(super) fn probe_node(kind: ResourceKind, physical: &str) -> Result<ResourceNode> {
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

fn parsed_arn(raw: &str) -> Result<Arn> {
    parse_arn(raw).map_err(|_| invalid())
}

pub(super) fn canonical_stream_arn(raw: &str) -> Result<String> {
    let parsed = parsed_arn(raw)?;
    if parsed.canonical_service() != "table" || !parsed.resource.contains("/stream/") {
        return Err(invalid());
    }
    Ok(parsed.to_gamja_arn())
}

pub(super) fn parse_esm_source(raw: &str) -> Result<(SourceKind, String)> {
    let parsed = parsed_arn(raw)?;
    match parsed.canonical_service() {
        "sqs" => Ok((
            SourceKind::Sqs,
            canonical_queue_arn(raw).map_err(|_| invalid())?,
        )),
        "table" => Ok((SourceKind::TableStream, canonical_stream_arn(raw)?)),
        "scheduler" => Ok((SourceKind::Schedule, parsed.to_gamja_arn())),
        _ => Err(invalid()),
    }
}

pub(super) fn table_name_from_stream_arn(stream_arn: &str) -> Result<String> {
    let res = parsed_arn(stream_arn)?.resource;
    let name = res.strip_prefix("table/").and_then(|t| t.split('/').next());
    name.filter(|s| !s.is_empty())
        .map(str::to_owned)
        .ok_or_else(invalid)
}

pub(super) fn queue_name_from_arn(queue_arn: &str) -> Result<String> {
    parse_queue_arn(queue_arn)
        .map(|(_, _, n)| n)
        .map_err(|_| invalid())
}

pub(super) fn fn_name_from_arn(fn_arn: &str) -> Result<String> {
    let parsed = parsed_arn(fn_arn)?;
    if parsed.canonical_service() != "function" {
        return Err(invalid());
    }
    let name = parsed.resource.strip_prefix("function:");
    name.filter(|n| !n.is_empty() && !n.contains(':'))
        .map(str::to_owned)
        .ok_or_else(invalid)
}

pub(in crate::drivers) fn diff(node: &ResourceNode, live: &Value) -> Vec<FieldChange> {
    let (d, src) = (&node.desired, &node.desired["source"]);
    let Some(kind) = SourceKind::from_source(src) else {
        return Vec::new();
    };
    let (base, sk) = (format!("/triggers/{}", node.addr.logical), kind.as_str());
    let live_kind = live["kind"].as_str().unwrap_or("");
    if live_kind != sk {
        let ch = change(
            format!("{base}/source"),
            &json!(live_kind),
            &json!(sk),
            true,
        );
        return ch.into_iter().collect();
    }
    let mut changes = Vec::new();
    let mut cmp = |p: String, lk: &str, new: &Value, rep: bool| {
        changes.extend(change(format!("{base}/{p}"), &live[lk], new, rep));
    };
    let sc = |f: &str| format!("source/{sk}/{f}");
    let ks = &src[sk];
    if kind == SourceKind::S3 {
        cmp(sc("bucket"), "bucket", &ks["bucket"], true);
        cmp("function".into(), "functionArn", &d["functionArn"], false);
        for f in ["events", "prefix", "suffix"] {
            cmp(sc(f), f, &ks[f], false);
        }
        cmp("enabled".into(), "enabled", &d["enabled"], false);
        return changes;
    }
    cmp("function".into(), "function", &d["function"], true);
    match kind {
        SourceKind::Sqs => cmp(sc("arn"), "sourceArn", &ks["arn"], true),
        SourceKind::TableStream => {
            cmp(sc("table"), "table", &ks["table"], true);
            if let Some(arn) = ks.get("arn") {
                cmp(sc("arn"), "sourceArn", arn, true);
            }
            cmp(
                sc("startingPosition"),
                "startingPosition",
                &ks["startingPosition"],
                true,
            );
        }
        SourceKind::Schedule => {
            cmp(sc("arn"), "sourceArn", &ks["arn"], true);
            cmp(sc("expression"), "expression", &ks["expression"], false);
        }
        SourceKind::S3 => unreachable!(),
    }
    if let Some(def) = kind.default_batch_size() {
        let v = json!(d.get("batchSize").and_then(Value::as_u64).unwrap_or(def));
        cmp("batchSize".into(), "batchSize", &v, false);
    }
    cmp("enabled".into(), "enabled", &d["enabled"], false);
    cmp("onFailure".into(), "onFailure", &d["onFailure"], false);
    changes
}
