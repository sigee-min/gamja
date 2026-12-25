//! Private Function owner projection. Keys and CAS expressions are derived at
//! the agent from the verified target and the server's table directory.
use super::{
    iam,
    mutation::{Action, Kind, MutationContext},
};
use crate::table::{
    AttributeValue::S, ConditionExpr, EnsurePlatformTableSpec, Item, KeyScalar, TableId, TableKey,
    TransactWriteAction as Write, platform_specs::*,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use model::{Error, Result};
use serde::{Deserialize, Serialize};

/// A live read binds the stack address without any mutation inputs.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Observe {
    pub target: super::StackTarget,
    pub lease: super::Lease,
    pub logical: String,
    pub name: String,
}

impl Observe {
    pub const PREFIX: &'static str = "observe-function.";

    pub fn validate(&self) -> Result<()> {
        super::validate_observation(&self.target, &self.lease)?;
        crate::authz::validate_namespace(&self.target.account)?;
        crate::validation::validate_segment_id(&self.logical)?;
        crate::validation::validate_segment_id(&self.name)
    }

    pub fn encode(&self) -> Result<String> {
        self.validate()?;
        super::encode_observation(Self::PREFIX, self)
    }

    pub fn decode(raw: &str) -> Result<Self> {
        super::decode_observation(Self::PREFIX, raw, Self::encode)
    }
    pub fn read(
        &self,
        table: &dyn crate::table::TablePort,
        table_id: TableId,
    ) -> Result<Option<LiveRow>> {
        let Some(item) = table
            .get_item(&crate::table::GetItemReq {
                table_id,
                key: key(&self.target.account, &self.name),
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: Default::default(),
            })?
            .item
        else {
            return Ok(None);
        };
        let attr = |key: &str| match item.get(key) {
            Some(S(value)) if !value.is_empty() => Ok(value.clone()),
            _ => Err(Error::conflict("inconsistent Function record")),
        };
        Ok(Some(LiveRow {
            instance_id: attr("instance_id")?,
            revision_id: attr("revision_id")?,
            payload: attr(FUNCTION_ROW_PAYLOAD_ATTR)?,
        }))
    }
}

/// Private agent reply. Only a verified inventory match may release a row.
#[derive(Serialize, Deserialize)]
pub struct LiveRow {
    pub instance_id: String,
    pub revision_id: String,
    pub payload: String,
}

#[derive(Serialize, Deserialize)]
pub struct Observation<T> {
    pub target: super::StackTarget,
    pub logical: String,
    pub instance_id: String,
    pub configuration: T,
}

/// The signed body binds the exact bucket/key. This dependency pins the
/// plaintext ZIP independently of object metadata and survives receipt replay.
pub const CODE_SHA256: &str = "CodeSha256";
pub const INSPECT: &str = "Inspect";

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum CodeBinding<'a> {
    InlineOrAbsent,
    Inspect,
    Pinned(&'a str),
}

impl MutationContext {
    pub fn function_code(&self) -> Result<CodeBinding<'_>> {
        let Some(value) = self.dependencies.get(CODE_SHA256) else {
            return Ok(CodeBinding::InlineOrAbsent);
        };
        match (self.kind, &self.action) {
            (Kind::Function, Action::Create | Action::Recover)
            | (Kind::FunctionCode, Action::Update(_)) => {}
            _ => return Err(Error::Unauthorized),
        }
        if value == INSPECT && self.action != Action::Recover {
            return Ok(CodeBinding::Inspect);
        }
        if !STANDARD.decode(value).is_ok_and(|bytes| bytes.len() == 32) {
            return Err(Error::Unauthorized);
        }
        Ok(CodeBinding::Pinned(value))
    }
}

#[derive(Serialize, Deserialize)]
pub enum Child {
    Version(String),
    Alias(String),
    Config(String),
    Policy(String),
}

#[derive(Serialize, Deserialize)]
pub struct Row {
    pub payload: String,
    pub etag: String,
    pub revision: String,
}

#[derive(Serialize, Deserialize)]
pub struct Projection {
    pub instance: String,
    pub previous_etag: Option<String>,
    pub next: Option<Row>,
    pub cleanup: Option<Row>,
    pub children: Vec<Child>,
}

pub fn key(ns: &str, name: &str) -> TableKey {
    TableKey {
        pk: KeyScalar::String(ns.into()),
        sk: Some(KeyScalar::String(name.into())),
    }
}
fn exists(attr: &str, present: bool) -> ConditionExpr {
    ConditionExpr {
        expression: if present {
            "attribute_exists(#pk)"
        } else {
            "attribute_not_exists(#pk)"
        }
        .into(),
        expr_attr_names: [("#pk".into(), attr.into())].into(),
        expr_attr_values: Default::default(),
    }
}

impl Row {
    fn item(&self) -> Item {
        [
            ("row_etag".into(), S(self.etag.clone())),
            ("revision_id".into(), S(self.revision.clone())),
            (FUNCTION_ROW_PAYLOAD_ATTR.into(), S(self.payload.clone())),
        ]
        .into()
    }
}

impl Projection {
    pub fn publication(
        &self,
        c: &MutationContext,
        mut resolve: impl FnMut(EnsurePlatformTableSpec) -> Result<TableId>,
    ) -> Result<Vec<Write>> {
        let ns = &c.target.account;
        let name = &c.name;
        let partition = format!("{ns}/{name}");
        let table_id = resolve(function_functions_spec())?;
        let mut actions = Vec::new();
        if self.instance.is_empty() || self.instance.contains('/') {
            return Err(Error::Unauthorized);
        }
        let delete = matches!(c.action, Action::Delete(_));
        let code = c.kind == Kind::FunctionCode;
        if self.cleanup.is_some() != (code || delete)
            || self.next.is_none() != delete
            || (!delete && !self.children.is_empty())
        {
            return Err(Error::Unauthorized);
        }
        let condition = Some(match (&c.action, &self.previous_etag) {
            (Action::Create, None) => exists("namespace", false),
            (Action::Update(id) | Action::Delete(id), Some(etag)) if id == &self.instance => {
                let revision = c
                    .dependencies
                    .get("RevisionId")
                    .ok_or(Error::Unauthorized)?;
                ConditionExpr {
                    expression: "#revision = :revision AND #etag = :etag AND #instance = :instance"
                        .into(),
                    expr_attr_names: [
                        ("#revision".into(), "revision_id".into()),
                        ("#etag".into(), "row_etag".into()),
                        ("#instance".into(), "instance_id".into()),
                    ]
                    .into(),
                    expr_attr_values: [
                        (":revision".into(), S(revision.clone())),
                        (":etag".into(), S(etag.clone())),
                        (":instance".into(), S(id.clone())),
                    ]
                    .into(),
                }
            }
            _ => return Err(Error::Unauthorized),
        });
        for child in &self.children {
            let (spec, sort) = match child {
                Child::Version(k) => (function_versions_spec(), k),
                Child::Alias(k) => (function_aliases_spec(), k),
                Child::Config(k) => (function_event_invoke_configs_spec(), k),
                Child::Policy(k) => (function_policies_spec(), k),
            };
            actions.push(Write::Delete {
                table_id: resolve(spec)?,
                key: key(&partition, sort),
                condition: Some(exists("function_key", true)),
            });
        }
        if let Some(row) = &self.cleanup {
            let payload: serde_json::Value =
                serde_json::from_str(&row.payload).map_err(|_| Error::Unauthorized)?;
            if payload["namespace"] != *ns
                || payload["function_name"] != *name
                || payload["id"] != row.revision
                || (delete
                    && (payload["deleted_instance_id"] != self.instance
                        || payload["deleted_invocation_partition"]
                            != format!("{partition}/{}", self.instance)))
                || (!delete
                    && (!payload["deleted_instance_id"].is_null()
                        || !payload["deleted_invocation_partition"].is_null()))
                || !payload["deleted_blob_keys"].as_array().is_some_and(|keys| {
                    keys.iter().all(|k| {
                        k.as_str()
                            .is_some_and(|k| k.starts_with(&format!("code/{partition}/")))
                    })
                })
            {
                return Err(Error::Unauthorized);
            }
            let mut item = row.item();
            item.insert("function_key".into(), S("cleanup".into()));
            item.insert("version".into(), S(row.revision.clone()));
            actions.push(Write::Put {
                table_id: resolve(function_versions_spec())?,
                item,
                condition: Some(exists("function_key", false)),
            });
        }
        if let Some(row) = &self.next {
            let payload: serde_json::Value =
                serde_json::from_str(&row.payload).map_err(|_| Error::Unauthorized)?;
            let pinned = match c.function_code()? {
                CodeBinding::Inspect => return Err(Error::Unauthorized),
                CodeBinding::InlineOrAbsent => false,
                CodeBinding::Pinned(digest) => {
                    if payload["code"]["sha256_base64"] != digest
                        || payload["code"]["blob_key"]
                            != format!("code/{partition}/{}", row.revision)
                    {
                        return Err(Error::Unauthorized);
                    }
                    true
                }
            };
            if payload["namespace"] != *ns
                || payload["name"] != *name
                || payload["instance_id"] != self.instance
                || payload["revision_id"] != row.revision
                || c.dependencies.len()
                    != 1 + usize::from(self.previous_etag.is_some()) + usize::from(pinned)
            {
                return Err(Error::Unauthorized);
            }
            let (account, role) = crate::authz::canonical_role_key(
                payload["settings"]["role_arn"]
                    .as_str()
                    .ok_or(Error::Unauthorized)?,
            )?;
            if account != *ns {
                return Err(Error::Unauthorized);
            }
            actions.push(iam::dependency(
                resolve(auth_policies_spec())?,
                c,
                "role",
                &role,
            )?);
            let mut item = row.item();
            item.extend([
                ("namespace".into(), S(ns.clone())),
                ("function_name".into(), S(name.clone())),
                ("instance_id".into(), S(self.instance.clone())),
            ]);
            actions.push(Write::Put {
                table_id,
                item,
                condition,
            });
        } else {
            if c.dependencies.len() != 1 {
                return Err(Error::Unauthorized);
            }
            actions.push(Write::Delete {
                table_id,
                key: key(ns, name),
                condition,
            });
        }
        Ok(actions)
    }
}

pub fn valid_esm_uuid(uuid: &str) -> bool {
    !uuid.is_empty()
        && uuid.len() <= 128
        && uuid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Canonical `(event_source_arn, function_arn)` claim key shared by ESM storage
/// and the Agent stack publication owner.
pub fn esm_pair_key(source: &crate::authz::Arn, target: &crate::authz::Arn) -> String {
    let mut target = target.clone();
    target.partition = crate::authz::Partition::Aws;
    target.service = target.aws_wire_service().to_owned();
    let source_key = if source.service == "scheduler" {
        source.to_gamja_arn()
    } else {
        source.to_aws_arn()
    };
    format!("{source_key}|{}", target.canonical_string())
}

#[derive(Serialize, Deserialize)]
pub struct EsmRow {
    pub payload: String,
    pub etag: String,
    pub revision: String,
    pub poll_state: String,
    pub lease_owner: String,
    pub lease_expires_at_ms: u64,
    pub pending_schedule: Option<String>,
}

#[derive(Serialize, Deserialize)]
pub struct EsmParentFence {
    pub instance_id: String,
    pub previous_etag: Option<String>,
    pub previous_revision: Option<String>,
    pub next: Option<Row>,
}

#[derive(Serialize, Deserialize)]
pub struct EsmProjection {
    pub uuid: String,
    pub previous_etag: Option<String>,
    pub previous_revision: Option<String>,
    pub next: Option<EsmRow>,
    pub parent: Option<EsmParentFence>,
    pub checkpoint_shards: Vec<String>,
}

impl EsmRow {
    fn item(&self, ns: &str, uuid: &str) -> Item {
        let mut item = Item::from([
            ("namespace".into(), S(ns.into())),
            ("uuid".into(), S(uuid.into())),
            ("row_etag".into(), S(self.etag.clone())),
            ("revision_id".into(), S(self.revision.clone())),
            (FUNCTION_ROW_PAYLOAD_ATTR.into(), S(self.payload.clone())),
            ("poll_state".into(), S(self.poll_state.clone())),
            ("lease_owner".into(), S(self.lease_owner.clone())),
            (
                "lease_expires_at_ms".into(),
                crate::table::AttributeValue::N(self.lease_expires_at_ms.to_string()),
            ),
        ]);
        if let Some(pending) = &self.pending_schedule {
            item.insert("pending_schedule_dispatch".into(), S(pending.clone()));
        }
        item
    }
}

fn esm_row_cas(revision: &str, etag: &str) -> ConditionExpr {
    ConditionExpr {
        expression: "#revision = :revision AND #etag = :etag".into(),
        expr_attr_names: [
            ("#revision".into(), "revision_id".into()),
            ("#etag".into(), "row_etag".into()),
        ]
        .into(),
        expr_attr_values: [
            (":revision".into(), S(revision.into())),
            (":etag".into(), S(etag.into())),
        ]
        .into(),
    }
}

fn esm_claim_owner(uuid: &str) -> ConditionExpr {
    ConditionExpr {
        expression: "#owner = :owner".into(),
        expr_attr_names: [("#owner".into(), "owner_uuid".into())].into(),
        expr_attr_values: [(":owner".into(), S(uuid.into()))].into(),
    }
}

impl EsmProjection {
    pub fn publication(
        &self,
        c: &MutationContext,
        region: &str,
        mut resolve: impl FnMut(EnsurePlatformTableSpec) -> Result<TableId>,
    ) -> Result<Vec<Write>> {
        if c.kind != Kind::EventSourceMapping || !valid_esm_uuid(&self.uuid) {
            return Err(Error::Unauthorized);
        }
        let ns = &c.target.account;
        let fn_name = &c.name;
        let source_arn = c.dependencies.get("sourceArn").ok_or(Error::Unauthorized)?;
        let parsed_source = crate::authz::parse_arn(source_arn)?;
        if parsed_source.region != region
            || parsed_source.namespace != *ns
            || parsed_source.to_gamja_arn() != *source_arn
        {
            return Err(Error::Unauthorized);
        }
        let target_arn = crate::authz::Arn::function(region, ns, fn_name, None);
        let pair_key = esm_pair_key(&parsed_source, &target_arn);
        let esm_table = resolve(function_event_source_mappings_spec())?;
        let claim_table = resolve(function_event_source_mapping_claims_spec())?;
        let mut actions = Vec::new();
        let check_esm_payload = |row: &EsmRow| -> Result<()> {
            if row.etag.is_empty()
                || row.revision.is_empty()
                || !matches!(row.poll_state.as_str(), "Enabled" | "Disabled")
                || (row.lease_owner.is_empty() && row.lease_expires_at_ms != 0)
            {
                return Err(Error::Unauthorized);
            }
            let payload: serde_json::Value =
                serde_json::from_str(&row.payload).map_err(|_| Error::Unauthorized)?;
            if payload["uuid"] != self.uuid
                || payload["namespace"] != *ns
                || payload["event_source_arn"] != *source_arn
                || payload["function_name"] != *fn_name
                || !payload["qualifier"].is_null()
                || payload["function_arn"] != target_arn.to_gamja_arn()
                || payload["revision_id"] != row.revision
                || payload["state"] != row.poll_state
            {
                return Err(Error::Unauthorized);
            }
            Ok(())
        };
        match &c.action {
            Action::Create => {
                if self.previous_etag.is_some()
                    || self.previous_revision.is_some()
                    || !self.checkpoint_shards.is_empty()
                {
                    return Err(Error::Unauthorized);
                }
                let next = self.next.as_ref().ok_or(Error::Unauthorized)?;
                let parent = self.parent.as_ref().ok_or(Error::Unauthorized)?;
                if c.dependencies.get("functionId") != Some(&parent.instance_id)
                    || parent.instance_id.is_empty()
                    || !next.lease_owner.is_empty()
                    || next.lease_expires_at_ms != 0
                    || next.pending_schedule.is_some()
                {
                    return Err(Error::Unauthorized);
                }
                check_esm_payload(next)?;
                let (Some(prev_etag), Some(prev_rev), Some(parent_next)) = (
                    &parent.previous_etag,
                    &parent.previous_revision,
                    &parent.next,
                ) else {
                    return Err(Error::Unauthorized);
                };
                let fn_payload: serde_json::Value =
                    serde_json::from_str(&parent_next.payload).map_err(|_| Error::Unauthorized)?;
                if fn_payload["namespace"] != *ns
                    || fn_payload["name"] != *fn_name
                    || fn_payload["instance_id"] != parent.instance_id
                    || fn_payload["revision_id"] != parent_next.revision
                    || parent_next.revision != *prev_rev
                {
                    return Err(Error::Unauthorized);
                }
                let claim_item = Item::from([
                    ("namespace".into(), S(ns.clone())),
                    ("pair_key".into(), S(pair_key)),
                    ("owner_uuid".into(), S(self.uuid.clone())),
                ]);
                actions.push(Write::Put {
                    table_id: claim_table,
                    item: claim_item,
                    condition: Some(exists("namespace", false)),
                });
                actions.push(Write::Put {
                    table_id: esm_table,
                    item: next.item(ns, &self.uuid),
                    condition: Some(exists("namespace", false)),
                });
                let mut parent_item = parent_next.item();
                parent_item.extend([
                    ("namespace".into(), S(ns.clone())),
                    ("function_name".into(), S(fn_name.clone())),
                    ("instance_id".into(), S(parent.instance_id.clone())),
                ]);
                actions.push(Write::Put {
                    table_id: resolve(function_functions_spec())?,
                    item: parent_item,
                    condition: Some(ConditionExpr {
                        expression:
                            "#revision = :revision AND #etag = :etag AND #instance = :instance"
                                .into(),
                        expr_attr_names: [
                            ("#revision".into(), "revision_id".into()),
                            ("#etag".into(), "row_etag".into()),
                            ("#instance".into(), "instance_id".into()),
                        ]
                        .into(),
                        expr_attr_values: [
                            (":revision".into(), S(prev_rev.clone())),
                            (":etag".into(), S(prev_etag.clone())),
                            (":instance".into(), S(parent.instance_id.clone())),
                        ]
                        .into(),
                    }),
                });
            }
            Action::Update(expected_uuid) => {
                if expected_uuid != &self.uuid || !self.checkpoint_shards.is_empty() {
                    return Err(Error::Unauthorized);
                }
                let (Some(prev_etag), Some(prev_rev), Some(next), Some(parent)) = (
                    &self.previous_etag,
                    &self.previous_revision,
                    &self.next,
                    &self.parent,
                ) else {
                    return Err(Error::Unauthorized);
                };
                if parent.next.is_some()
                    || parent.previous_etag.is_some()
                    || parent.previous_revision.is_some()
                    || c.dependencies.get("functionId") != Some(&parent.instance_id)
                    || parent.instance_id.is_empty()
                {
                    return Err(Error::Unauthorized);
                }
                check_esm_payload(next)?;
                actions.push(Write::ConditionCheck {
                    table_id: claim_table,
                    key: key(ns, &pair_key),
                    condition: esm_claim_owner(&self.uuid),
                });
                actions.push(Write::ConditionCheck {
                    table_id: resolve(function_functions_spec())?,
                    key: key(ns, fn_name),
                    condition: ConditionExpr {
                        expression: "#instance = :instance".into(),
                        expr_attr_names: [("#instance".into(), "instance_id".into())].into(),
                        expr_attr_values: [(":instance".into(), S(parent.instance_id.clone()))]
                            .into(),
                    },
                });
                actions.push(Write::Put {
                    table_id: esm_table,
                    item: next.item(ns, &self.uuid),
                    condition: Some(esm_row_cas(prev_rev, prev_etag)),
                });
            }
            Action::Delete(expected_uuid) => {
                if expected_uuid != &self.uuid || self.next.is_some() || self.parent.is_some() {
                    return Err(Error::Unauthorized);
                }
                let (Some(prev_etag), Some(prev_rev)) =
                    (&self.previous_etag, &self.previous_revision)
                else {
                    return Err(Error::Unauthorized);
                };
                actions.push(Write::Delete {
                    table_id: esm_table,
                    key: key(ns, &self.uuid),
                    condition: Some(esm_row_cas(prev_rev, prev_etag)),
                });
                actions.push(Write::Delete {
                    table_id: claim_table,
                    key: key(ns, &pair_key),
                    condition: Some(esm_claim_owner(&self.uuid)),
                });
                if !self.checkpoint_shards.is_empty() {
                    let cp_table = resolve(function_esm_checkpoints_spec())?;
                    let pk = format!("{ns}/{}", self.uuid);
                    let mut seen = std::collections::BTreeSet::new();
                    for shard in &self.checkpoint_shards {
                        if shard.is_empty() || !seen.insert(shard.as_str()) {
                            return Err(Error::Unauthorized);
                        }
                        actions.push(Write::Delete {
                            table_id: cp_table,
                            key: key(&pk, shard),
                            condition: Some(exists("esm_key", true)),
                        });
                    }
                }
            }
            Action::Recover | Action::DisableRetain(_) => return Err(Error::Unauthorized),
        }
        Ok(actions)
    }
}
