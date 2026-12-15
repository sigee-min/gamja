//! Project a validated IAM owner plan onto the agent's physical policy table.
//! The wire contains no physical keys, predicates, table IDs or epoch writes.
use super::{
    bucket::Record,
    mutation::{Action, EpochGuards, Kind, MutationContext},
};
use crate::{
    authz::{Arn, validate_namespace, validate_policy_name, validate_role_name},
    table::{
        AttributeValue::{N, S},
        KeyScalar, TableId, TableKey, TransactWriteAction as Write,
    },
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Projection {
    counts: Option<Record>,
    entity: Record,
}

pub struct Target {
    pk: String,
    sk: String,
    pub arn: String,
}

impl Target {
    pub fn new(c: &MutationContext) -> Result<Self> {
        let ns = &c.target.account;
        validate_namespace(ns)?;
        let (kind, arn) = match c.kind {
            Kind::IamRole => {
                validate_role_name(&c.name)?;
                ("role", Arn::iam_role(ns, &c.name))
            }
            Kind::IamPolicy => {
                validate_policy_name(&c.name)?;
                ("policy", Arn::iam_policy(ns, &c.name))
            }
            _ => return Err(Error::Unauthorized),
        };
        Ok(Self {
            pk: format!("ns:{ns}"),
            sk: format!("{kind}/{}", c.name),
            arn: arn.to_gamja_arn(),
        })
    }
    pub fn key(&self) -> TableKey {
        TableKey {
            pk: KeyScalar::String(self.pk.clone()),
            sk: Some(KeyScalar::String(self.sk.clone())),
        }
    }
}

impl Projection {
    pub fn capture(c: &MutationContext, g: &EpochGuards, actions: &[Write]) -> Result<Self> {
        let (counts, entity) = match actions {
            [counts, entity, _] => (Some(Record::capture(counts)?), entity),
            [entity, _] => (None, entity),
            _ => return Err(Error::Unauthorized),
        };
        let image = Self {
            counts,
            entity: Record::capture(entity)?,
        };
        if image.plan(c, g, entity.table_id())? != actions {
            return Err(Error::Unauthorized);
        }
        Ok(image)
    }

    fn plan(&self, c: &MutationContext, g: &EpochGuards, table: TableId) -> Result<Vec<Write>> {
        let target = Target::new(c)?;
        let epoch = g.policy_advance()?;
        let ns = &c.target.account;
        let mut plan = Vec::new();
        match (
            &c.action,
            self.entity.previous,
            self.entity.value.as_ref(),
            &self.counts,
        ) {
            (Action::Create, None, Some(_), Some(counts))
            | (Action::Delete(_), Some(_), None, Some(counts))
                if counts.previous.is_some() && counts.value.is_some() =>
            {
                plan.push(counts.action(
                    table,
                    &target.pk,
                    "meta/counts",
                    &format!("authz/v1/ns/{ns}/meta/counts"),
                    None,
                ));
            }
            (Action::Update(_), Some(_), Some(_), None) => {}
            _ => {
                return Err(Error::conflict(
                    "IAM operation no longer matches the live entity",
                ));
            }
        }
        plan.push(self.entity.action(
            table,
            &target.pk,
            &target.sk,
            &format!("authz/v1/ns/{ns}/{}", target.sk),
            Some(epoch),
        ));
        plan.push(
            Record {
                previous: g.policy_revision(),
                value: Some(epoch.to_be_bytes().to_vec()),
            }
            .action(table, "meta", "epoch", "authz/v1/epoch", Some(epoch)),
        );
        Ok(plan)
    }

    pub fn publication(
        &self,
        c: &MutationContext,
        g: &EpochGuards,
        table: TableId,
    ) -> Result<(String, Vec<Write>)> {
        let mut plan = self.plan(c, g, table)?;
        let entity = match &mut plan[..] {
            [entity, _] | [_, entity, _] => entity,
            _ => return Err(Error::Unauthorized),
        };
        // Ordinary replacements discard ownership. Even a byte-identical recreation
        // cannot satisfy the original incarnation and row epoch predicates.
        let id = match &c.action {
            Action::Create => format!("{}/{}", Target::new(c)?.arn, g.policy_advance()?),
            Action::Update(id) | Action::Delete(id) => {
                let cond = match entity {
                    Write::Put {
                        condition: Some(cond),
                        ..
                    }
                    | Write::Delete {
                        condition: Some(cond),
                        ..
                    } => cond,
                    _ => return Err(Error::Unauthorized),
                };
                cond.expression
                    .push_str(" AND #owner = :owner AND #epoch = :epoch");
                cond.expr_attr_names.extend([
                    ("#owner".into(), "stack_owner".into()),
                    ("#epoch".into(), "epoch".into()),
                ]);
                cond.expr_attr_values.extend([
                    (":owner".into(), S(id.clone())),
                    (
                        ":epoch".into(),
                        N(c.expected_revision.ok_or(Error::Unauthorized)?.to_string()),
                    ),
                ]);
                id.clone()
            }
            _ => return Err(Error::Unauthorized),
        };
        if let Write::Put { item, .. } = entity {
            item.insert("stack_owner".into(), S(id.clone()));
        }
        if c.kind == Kind::IamRole
            && let Some(bytes) = &self.entity.value
        {
            #[derive(Deserialize)]
            struct References {
                attached_policies: Vec<String>,
                permission_boundary: Option<String>,
            }
            let references: References =
                serde_json::from_slice(bytes).map_err(|_| Error::Unauthorized)?;
            let names = references
                .attached_policies
                .into_iter()
                .chain(references.permission_boundary)
                .collect::<std::collections::BTreeSet<_>>();
            if names.len() != c.dependencies.len() {
                return Err(Error::Unauthorized);
            }
            for reference in names {
                let (ns, name) = reference.split_once('/').ok_or(Error::Unauthorized)?;
                if ns != c.target.account {
                    return Err(Error::Unauthorized);
                }
                validate_policy_name(name)?;
                plan.push(dependency(table, c, "policy", name)?);
            }
        } else if !c.dependencies.is_empty() {
            return Err(Error::Unauthorized);
        }
        Ok((id, plan))
    }
}

/// A managed IAM reference is bound by its exact ARN and creation epoch.
/// The transaction also compares the policy epoch for edits to the same owner.
pub(super) fn dependency(
    table: TableId,
    c: &MutationContext,
    kind: &str,
    name: &str,
) -> Result<Write> {
    let ns = &c.target.account;
    let arn = match kind {
        "policy" => Arn::iam_policy(ns, name),
        "role" => Arn::iam_role(ns, name),
        _ => return Err(Error::Unauthorized),
    }
    .to_gamja_arn();
    let owner = c.dependencies.get(&arn).ok_or(Error::Unauthorized)?;
    if !owner
        .strip_prefix(&format!("{arn}/"))
        .is_some_and(|s| s.parse::<u64>().is_ok_and(|n| n > 0))
    {
        return Err(Error::Unauthorized);
    }
    Ok(Write::ConditionCheck {
        table_id: table,
        key: TableKey {
            pk: KeyScalar::String(format!("ns:{ns}")),
            sk: Some(KeyScalar::String(format!("{kind}/{name}"))),
        },
        condition: crate::table::ConditionExpr {
            expression: "#owner = :owner".into(),
            expr_attr_names: [("#owner".into(), "stack_owner".into())].into(),
            expr_attr_values: [(":owner".into(), S(owner.clone()))].into(),
        },
    })
}
