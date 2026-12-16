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
