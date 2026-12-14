//! The policy row is the handoff point between a verified writer and its successor.
use super::*;

impl PlatformTableAutopilotStore {
    pub(super) fn read_policy(&self) -> Result<Option<Tier2ApprovalMode>> {
        if self.held_epoch().is_some() && self.usable_epoch().is_none() {
            return Err(Error::Conflict(
                "autopilot policy requires a new lease epoch".into(),
            ));
        }
        let item = self
            .read_state(MODE_STATE_KEY)
            .map_err(Error::backend_message)?;
        let Some(item) = item else {
            if self.held_epoch().is_none()
                && self.read_lease().map_err(Error::backend_message)?.is_none()
            {
                return Ok(None);
            }
            return Err(Error::corruption("missing autopilot policy"));
        };
        if let Some(epoch) = self.held_epoch()
            && parse_u64_attr(&item, "fence_epoch").map_err(Error::corruption)? != epoch
        {
            return Err(Error::corruption(
                "autopilot policy epoch does not match lease",
            ));
        }
        Self::revision(&item).map_err(Error::corruption)?;
        decode_mode(&item).map(Some)
    }

    pub(super) fn save_policy(&self, mode: Tier2ApprovalMode) -> std::result::Result<(), String> {
        let lease = self.active_lease(now_ms())?;
        let epoch = lease.fence_epoch;
        let previous = self.read_state(MODE_STATE_KEY)?.ok_or("missing policy")?;
        let revision = Self::revision(&previous)?;
        self.put_policy(
            CommitFence::new(lease, revision)?,
            AttributeValue::S(mode.to_string()),
            ConditionExpr {
                expression: "fence_epoch = :epoch".into(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([(
                    ":epoch".into(),
                    AttributeValue::N(epoch.to_string()),
                )]),
            },
        )
        .inspect_err(|_| {
            // A read cannot exclude a late commit. Force acquisition through
            // advance_policy_epoch even if the holder and lease are unchanged.
            self.uncertain_policy_epoch
                .fetch_max(epoch, Ordering::AcqRel);
        })
    }

    // Preserve the exact selection observed, even during interrupted bootstrap.
    // If the old writer wins first, fail acquisition and retry from a fresh read.
    pub(super) fn advance_policy_epoch(&self, lease: &ReplicaLeaseRecord) -> Result<()> {
        let epoch = lease.fence_epoch;
        let (value, condition, revision) = match self
            .read_state(MODE_STATE_KEY)
            .map_err(Error::backend_message)?
        {
            None if lease.policy_init_epoch != 0 => {
                return Err(Error::corruption("missing initialized autopilot policy"));
            }
            None => (
                AttributeValue::S(self.bootstrap_mode.to_string()),
                ConditionExpr {
                    expression: format!("attribute_not_exists({STATE_PK_ATTR})"),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::new(),
                },
                0,
            ),
            Some(item) => {
                let previous = parse_u64_attr(&item, "fence_epoch").map_err(Error::corruption)?;
                if previous < lease.policy_init_epoch || previous >= epoch {
                    return Err(Error::corruption("invalid autopilot policy fence"));
                }
                decode_mode(&item)?;
                let value = item["mode"].clone();
                let condition = ConditionExpr {
                    expression: "fence_epoch = :epoch AND mode = :previous".into(),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::from([
                        (":epoch".into(), AttributeValue::N(previous.to_string())),
                        (":previous".into(), value.clone()),
                    ]),
                };
                (
                    value,
                    condition,
                    Self::revision(&item).map_err(Error::corruption)?,
                )
            }
        };
        self.put_policy(
            CommitFence::new(lease.clone(), revision).map_err(Error::corruption)?,
            value,
            condition,
        )
        .map_err(Error::backend_message)
    }

    fn put_policy(
        &self,
        fence: CommitFence,
        value: AttributeValue,
        mut condition: ConditionExpr,
    ) -> std::result::Result<(), String> {
        let epoch = fence.epoch;
        let revision = fence
            .revision
            .checked_add(1)
            .ok_or("policy revision exhausted")?;
        if fence.revision != 0 {
            condition.expression.push_str(" AND revision = :revision");
            condition.expr_attr_values.insert(
                ":revision".into(),
                AttributeValue::N(fence.revision.to_string()),
            );
        }
        let mut item = BTreeMap::from([
            ("revision".into(), AttributeValue::N(revision.to_string())),
            (
                STATE_PK_ATTR.into(),
                AttributeValue::S(MODE_STATE_KEY.into()),
            ),
            ("fence_epoch".into(), AttributeValue::N(epoch.to_string())),
            (
                "updated_at_ms".into(),
                AttributeValue::N(now_ms().to_string()),
            ),
        ]);
        item.insert("mode".into(), value);
        self.fenced_put(&fence, item, condition)
            .map_err(|e| format!("failed to persist autopilot policy: {e}"))
    }
}

fn decode_mode(item: &Item) -> Result<Tier2ApprovalMode> {
    match (item.get("mode"), item.get("use_config")) {
        (Some(AttributeValue::S(value)), None) => Tier2ApprovalMode::parse(value),
        _ => None,
    }
    .ok_or_else(|| Error::corruption("corrupt autopilot Tier-2 approval mode"))
}
