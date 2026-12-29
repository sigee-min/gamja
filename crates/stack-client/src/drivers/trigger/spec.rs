//! Pure trigger identity, source/ARN parsing, routing classification, and field diffing.

use super::super::{Diff, Result, invalid};
use contracts::{
    authz::{Arn, parse_arn},
    sqs::{canonical_queue_arn, parse_queue_arn},
};
use serde_json::{Value, json};
use stack::engine::{
    DependencyBinding, DriverError, MutationFence, PhysicalId, ResourceKind, ResourceNode,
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

pub(super) fn s3_physical_id(bucket_id: &str, owned_id: &str) -> String {
    format!("{bucket_id}/{owned_id}")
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

pub(in crate::drivers) fn diff(diff: &mut Diff<'_>) {
    let (d, live) = (&diff.1.desired, diff.2);
    let src = &d["source"];
    let Some(kind) = SourceKind::from_source(src) else {
        return;
    };
    let sk = kind.as_str();
    let live_kind = live["kind"].as_str().unwrap_or("");
    if live_kind != sk {
        diff.cmp("source", &json!(live_kind), &json!(sk), true);
        return;
    }
    let sc = |f: &str| format!("source/{sk}/{f}");
    let ks = &src[sk];
    if kind == SourceKind::S3 {
        diff.cmp(&sc("bucket"), &live["bucket"], &ks["bucket"], true);
        diff.cmp("function", &live["functionArn"], &d["functionArn"], false);
        for f in ["events", "prefix", "suffix"] {
            diff.cmp(&sc(f), &live[f], &ks[f], false);
        }
        diff.key("enabled", false);
        return;
    }
    diff.key("function", true);
    match kind {
        SourceKind::Sqs => diff.cmp(&sc("arn"), &live["sourceArn"], &ks["arn"], true),
        SourceKind::TableStream => {
            diff.cmp(&sc("table"), &live["table"], &ks["table"], true);
            if let Some(arn) = ks.get("arn") {
                diff.cmp(&sc("arn"), &live["sourceArn"], arn, true);
            }
            diff.cmp(
                &sc("startingPosition"),
                &live["startingPosition"],
                &ks["startingPosition"],
                true,
            );
        }
        SourceKind::Schedule => {
            diff.cmp(&sc("arn"), &live["sourceArn"], &ks["arn"], true);
            diff.cmp(
                &sc("expression"),
                &live["expression"],
                &ks["expression"],
                false,
            );
        }
        SourceKind::S3 => unreachable!(),
    }
    if let Some(def) = kind.default_batch_size() {
        let v = json!(d.get("batchSize").and_then(Value::as_u64).unwrap_or(def));
        diff.cmp("batchSize", &live["batchSize"], &v, false);
    }
    diff.fields(&["enabled", "onFailure"], false);
}
