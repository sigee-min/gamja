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
use model::{Error, Result};
use serde::{Deserialize, Serialize};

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
            if payload["namespace"] != *ns
                || payload["name"] != *name
                || payload["instance_id"] != self.instance
                || payload["revision_id"] != row.revision
                || c.dependencies.len() != 1 + usize::from(self.previous_etag.is_some())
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
