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

/// Canonical STACK_MUTATION value for a live GET. No create operation or
/// receipt digest is needed, even on a deployment's first plan.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Observe {
    pub target: super::StackTarget,
    pub lease: super::Lease,
    pub kind: Kind,
    pub name: String,
}

impl Observe {
    pub const PREFIX: &'static str = "observe.";

    pub fn entity(&self) -> Result<Target> {
        super::validate_observation(&self.target, &self.lease)?;
        Target::entity(self.kind, &self.target.account, &self.name)
    }

    pub fn encode(&self) -> Result<String> {
        self.entity()?;
        super::encode_observation(Self::PREFIX, self)
    }

    pub fn decode(raw: &str) -> Result<Self> {
        super::decode_observation(Self::PREFIX, raw, Self::encode)
    }
}

/// None means authorized absence. Compare the stored incarnation with the
/// managed ID. An ordinary IAM write clears it, a new stack create replaces it.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Observation<T> {
    pub arn: String,
    pub incarnation: Option<String>,
    pub revision: u64,
    pub document: T,
}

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
        Self::entity(c.kind, &c.target.account, &c.name)
    }

    fn entity(kind: Kind, ns: &str, name: &str) -> Result<Self> {
        validate_namespace(ns)?;
        let (kind, arn) = match kind {
            Kind::IamRole => {
                validate_role_name(name)?;
                ("role", Arn::iam_role(ns, name))
            }
            Kind::IamPolicy => {
                validate_policy_name(name)?;
                ("policy", Arn::iam_policy(ns, name))
            }
            _ => return Err(Error::Unauthorized),
        };
        Ok(Self {
            pk: format!("ns:{ns}"),
            sk: format!("{kind}/{name}"),
            arn: arn.to_gamja_arn(),
        })
    }
    /// The epoch and owner must come from the same consistent image as val.
    pub fn read(
        &self,
        tables: &dyn crate::table::TablePort,
        table_id: TableId,
    ) -> Result<Option<Observation<Vec<u8>>>> {
        use crate::table::{AttributeValue::B, GetItemReq};
        let Some(mut item) = tables
            .get_item(&GetItemReq {
                table_id,
                key: self.key(),
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: Default::default(),
            })?
            .item
        else {
            return Ok(None);
        };
        let (Some(B(document)), Some(N(epoch))) = (item.remove("val"), item.remove("epoch")) else {
            return Err(Error::Unauthorized);
        };
        let revision = epoch
            .parse::<u64>()
            .ok()
            .filter(|n| *n > 0)
            .ok_or(Error::Unauthorized)?;
        let incarnation = match item.remove("stack_owner") {
            None => None,
            Some(S(id)) if !id.is_empty() => Some(id),
            _ => return Err(Error::Unauthorized),
        };
        Ok(Some(Observation {
            arn: self.arn.clone(),
            incarnation,
            revision,
            document,
        }))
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
                // The submitted image may change only the selected entity count.
                // Reconstruct its exact predecessor, including the resource fence.
                let mut before: crate::ownership::NamespaceCounts =
                    serde_json::from_slice(counts.value.as_deref().ok_or(Error::Unauthorized)?)
                        .map_err(|_| Error::Unauthorized)?;
                let value = match c.kind {
                    Kind::IamRole => &mut before.roles,
                    Kind::IamPolicy => &mut before.policies,
                    _ => return Err(Error::Unauthorized),
                };
                *value = match c.action {
                    Action::Create => value.checked_sub(1),
                    Action::Delete(_) => value.checked_add(1),
                    _ => None,
                }
                .ok_or(Error::Unauthorized)?;
                if counts.previous
                    != Some(
                        model::ChunkId::from_bytes(
                            &serde_json::to_vec(&before).map_err(Error::backend)?,
                        )
                        .0,
                    )
                {
                    return Err(Error::Unauthorized);
                }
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
