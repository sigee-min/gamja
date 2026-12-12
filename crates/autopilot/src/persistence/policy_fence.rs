//! The policy row is the handoff point between a verified writer and its successor.
use super::*;

impl PlatformTableAutopilotStore {
    pub(super) fn read_policy(&self) -> std::result::Result<Option<Tier2ApprovalMode>, String> {
        let item = self.read_state(MODE_STATE_KEY)?;
        if let Some(epoch) = self.held_epoch()
            && item
                .as_ref()
                .map(|i| parse_u64_attr(i, "fence_epoch"))
                .transpose()?
                != Some(epoch)
        {
            return Err("autopilot policy epoch does not match lease".into());
        }
        item.as_ref()
            .map(decode_mode)
            .transpose()
            .map(Option::flatten)
    }

    pub(super) fn save_policy(&self, mode: Tier2ApprovalMode) -> std::result::Result<(), String> {
        let epoch = self.verify_lease_at(now_ms())?;
        self.put_policy(
            epoch,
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
    }

    // Preserve the exact selection observed, including an explicit unselected row.
    // If the old writer wins first, fail acquisition and retry from a fresh read.
    pub(super) fn advance_policy_epoch(&self, epoch: u64) -> std::result::Result<(), String> {
        let (value, condition) = match self.read_state(MODE_STATE_KEY)? {
            None => (
                AttributeValue::Null,
                ConditionExpr {
                    expression: format!("attribute_not_exists({STATE_PK_ATTR})"),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::new(),
                },
            ),
            Some(item) => {
                let previous = parse_u64_attr(&item, "fence_epoch")?;
                if previous >= epoch {
                    return Err("autopilot policy fence did not advance".into());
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
                (value, condition)
            }
        };
        self.put_policy(epoch, value, condition)
    }

    fn put_policy(
        &self,
        epoch: u64,
        value: AttributeValue,
        condition: ConditionExpr,
    ) -> std::result::Result<(), String> {
        let mut item = BTreeMap::from([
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
        // A null alone could be a damaged operator selection. Only a deliberately
        // initialized, unselected row may defer to the configured startup mode.
        if value == AttributeValue::Null {
            item.insert("use_config".into(), AttributeValue::Bool(true));
        }
        item.insert("mode".into(), value);
        self.client
            .tables()
            .put_item(&PutItemReq {
                table_id: self.state_table,
                item,
                condition: Some(condition),
                return_values: ReturnValues::None,
            })
            .map(drop)
            .map_err(|e| format!("failed to persist autopilot policy: {e}"))
    }
}

fn decode_mode(item: &Item) -> std::result::Result<Option<Tier2ApprovalMode>, String> {
    match (item.get("mode"), item.get("use_config")) {
        (Some(AttributeValue::Null), Some(AttributeValue::Bool(true))) => return Ok(None),
        (Some(AttributeValue::S(value)), None) => Tier2ApprovalMode::parse(value),
        _ => None,
    }
    .map(Some)
    .ok_or_else(|| "corrupt autopilot Tier-2 approval mode".to_owned())
}
