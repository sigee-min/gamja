//! Scoped projection of an AuthzStore plan. No table, key, expression,
//! epoch or arbitrary action is accepted over the service wire.
use super::mutation::EpochGuards;
use crate::{
    containers::{
        Container,
        ownership::{BUCKET_OWNER_S3_PREFIX, PolicyClose, PolicyPlan, revision_condition},
    },
    table::{
        AttributeValue::{B, N, S},
        ConditionExpr, KeyScalar, TableId, TableKey, TransactWriteAction as Write,
    },
};
use model::{ChunkId, Error, Result};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Projection {
    instance: String,
    token: String,
    change: Change,
}

#[derive(Serialize, Deserialize)]
enum Change {
    Activate(Record),
    Retire {
        owner: [u8; 32],
        policy: Option<[u8; 32]>,
    },
    Close(Record),
    Publish {
        owner: Record,
        policy: Record,
    },
}

#[derive(Serialize, Deserialize)]
pub(super) struct Record {
    pub(super) previous: Option<[u8; 32]>,
    pub(super) value: Option<Vec<u8>>,
}

impl Record {
    pub(super) fn capture(action: &Write) -> Result<Self> {
        let (condition, value) = match action {
            Write::Put {
                item,
                condition: Some(c),
                ..
            } if let Some(B(value)) = item.get("val") => (c, Some(value.clone())),
            Write::Delete {
                condition: Some(c), ..
            } => (c, None),
            _ => return Err(Error::Unauthorized),
        };
        let previous = match condition.expr_attr_values.get(":rev") {
            Some(B(bytes)) => Some(
                bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| Error::Unauthorized)?,
            ),
            _ => None,
        };
        Ok(Self { previous, value })
    }

    fn revision(&self) -> Result<[u8; 32]> {
        self.previous.ok_or(Error::Unauthorized)
    }

    pub(super) fn action(
        &self,
        table_id: TableId,
        pk: &str,
        sk: &str,
        key: &str,
        index: Option<u64>,
    ) -> Write {
        let condition = Some(self.previous.map_or_else(
            || ConditionExpr {
                expression: "attribute_not_exists(pk)".into(),
                expr_attr_values: Default::default(),
                expr_attr_names: Default::default(),
            },
            |rev| revision_condition(ChunkId(rev)),
        ));
        let Some(value) = &self.value else {
            return Write::Delete {
                table_id,
                key: TableKey {
                    pk: KeyScalar::String(pk.into()),
                    sk: Some(KeyScalar::String(sk.into())),
                },
                condition,
            };
        };
        let mut item = std::collections::BTreeMap::from([
            ("pk".into(), S(pk.into())),
            ("sk".into(), S(sk.into())),
            ("key_bucket".into(), S("all".into())),
            ("full_key".into(), S(key.into())),
            ("rev".into(), B(ChunkId::from_bytes(value).0.to_vec())),
            ("val".into(), B(value.clone())),
        ]);
        if let Some(n) = index {
            item.insert("epoch_bucket".into(), S("all".into()));
            item.insert("epoch".into(), N(n.to_string()));
        }
        Write::Put {
            table_id,
            item,
            condition,
        }
    }
}

impl Projection {
    /// Round-trip the complete source plan before forwarding. A changed
    /// condition, additional field or unexpected key invalidates the plan.
    fn checked(
        bucket: &Container,
        token: String,
        change: Change,
        actions: &[Write],
        guards: &EpochGuards,
    ) -> Result<Self> {
        let this = Self {
            instance: bucket.bucket_instance_id(),
            token,
            change,
        };
        let table = actions.first().ok_or(Error::Unauthorized)?.table_id();
        if this.actions(bucket, table, guards)? != actions {
            return Err(Error::Unauthorized);
        }
        Ok(this)
    }

    pub fn activation(
        bucket: &Container,
        token: String,
        action: Write,
        guards: &EpochGuards,
    ) -> Result<Self> {
        Self::checked(
            bucket,
            token,
            Change::Activate(Record::capture(&action)?),
            &[action],
            guards,
        )
    }

    pub fn retirement(bucket: &Container, actions: &[Write], guards: &EpochGuards) -> Result<Self> {
        let owner = Record::capture(actions.first().ok_or(Error::Unauthorized)?)?.revision()?;
        let policy = Record::capture(actions.last().ok_or(Error::Unauthorized)?)?.previous;
        Self::checked(
            bucket,
            bucket.creation_token.clone().ok_or(Error::Unauthorized)?,
            Change::Retire { owner, policy },
            actions,
            guards,
        )
    }

    pub fn policy(bucket: &Container, plan: PolicyPlan, guards: &EpochGuards) -> Result<Self> {
        let token = bucket.creation_token.clone().ok_or(Error::Unauthorized)?;
        match plan {
            PolicyPlan::Close(close) => {
                let action = close.into_action(bucket)?;
                Self::checked(
                    bucket,
                    token,
                    Change::Close(Record::capture(&action)?),
                    &[action],
                    guards,
                )
            }
            PolicyPlan::Draining => Err(crate::containers::ownership::publication_pending()),
            PolicyPlan::Publish(actions) => {
                let [owner, policy, _] = actions.as_slice() else {
                    return Err(Error::Unauthorized);
                };
                Self::checked(
                    bucket,
                    token,
                    Change::Publish {
                        owner: Record::capture(owner)?,
                        policy: Record::capture(policy)?,
                    },
                    &actions,
                    guards,
                )
            }
        }
    }

    fn actions(
        &self,
        bucket: &Container,
        table: TableId,
        guards: &EpochGuards,
    ) -> Result<Vec<Write>> {
        let name = &bucket.name;
        if self.instance != bucket.bucket_instance_id()
            || crate::containers::bucket_owner_generation(name, &self.token).is_none()
            || (!matches!(self.change, Change::Activate(_))
                && bucket.creation_token.as_ref() != Some(&self.token))
        {
            return Err(Error::Unauthorized);
        }
        let owner_key = format!("{BUCKET_OWNER_S3_PREFIX}{name}");
        let owner = |r: &Record| r.action(table, "other", &owner_key, &owner_key, None);
        let (next, index) = guards.resource_advance()?;
        let policy = |r: &Record| {
            r.action(
                table,
                "s3",
                name,
                &format!("authz-resource/v1/s3/{name}"),
                Some(index),
            )
        };
        let epoch = || {
            Record {
                previous: guards.resource_revision(),
                value: Some(next.to_be_bytes().to_vec()),
            }
            .action(
                table,
                "meta",
                "epoch",
                "authz-resource/v1/epoch",
                Some(index),
            )
        };
        Ok(match &self.change {
            Change::Activate(r) if r.value.is_some() => vec![owner(r)],
            Change::Retire {
                owner: rev,
                policy: previous,
            } => {
                let mut result = vec![owner(&Record {
                    previous: Some(*rev),
                    value: None,
                })];
                if previous.is_some() {
                    result.push(epoch());
                }
                result.push(policy(&Record {
                    previous: *previous,
                    value: None,
                }));
                result
            }
            Change::Close(r) if r.value.is_some() && r.previous.is_some() => vec![owner(r)],
            Change::Publish {
                owner: r,
                policy: p,
            } if r.value.is_some() && r.previous.is_some() => vec![owner(r), policy(p), epoch()],
            _ => return Err(Error::Unauthorized),
        })
    }

    pub fn activate(
        &self,
        bucket: &Container,
        table: TableId,
        guards: &EpochGuards,
    ) -> Result<(String, Write)> {
        if !matches!(self.change, Change::Activate(_)) {
            return Err(Error::Unauthorized);
        }
        Ok((
            self.token.clone(),
            self.actions(bucket, table, guards)?
                .pop()
                .ok_or(Error::Unauthorized)?,
        ))
    }

    pub fn retire(
        &self,
        bucket: &Container,
        table: TableId,
        guards: &EpochGuards,
    ) -> Result<Vec<Write>> {
        if !matches!(self.change, Change::Retire { .. }) {
            return Err(Error::Unauthorized);
        }
        self.actions(bucket, table, guards)
    }

    pub fn plan(
        &self,
        bucket: &Container,
        table: TableId,
        guards: &EpochGuards,
        create: bool,
        delete: bool,
    ) -> Result<PolicyPlan> {
        let mut actions = self.actions(bucket, table, guards)?;
        match &self.change {
            Change::Close(r) => Ok(PolicyPlan::Close(Box::new(PolicyClose::new(
                &bucket.name,
                bucket.bucket_instance(),
                ChunkId(r.revision()?),
                actions.pop().ok_or(Error::Unauthorized)?,
            )?))),
            Change::Publish { policy, .. }
                if policy.previous.is_none() == create && policy.value.is_none() == delete =>
            {
                Ok(PolicyPlan::Publish(actions))
            }
            _ => Err(Error::Unauthorized),
        }
    }
}
