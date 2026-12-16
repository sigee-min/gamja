//! Single row shared by ordinary S3 PUT and the Agent publication participant.
use serde::{Deserialize, Serialize};
/// Single S3 -> SQS bucket notification rule.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BucketNotificationRule {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub queue_arn: String,
    pub events: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suffix: Option<String>,
}

/// Single S3 -> Function bucket notification rule (mapped at the AWS S3 wire boundary to/from
/// `LambdaFunctionConfigurations`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionNotificationRule {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub function_arn: String,
    pub events: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suffix: Option<String>,
    /// Internal bucket instance generation binding (never accepted from or serialized to S3 XML).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bucket_generation: Option<String>,
}

/// Persisted bucket notification configuration (`SQS` queue rules and `Function` trigger rules).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BucketNotificationConfig {
    pub queue_configurations: Vec<BucketNotificationRule>,
    pub function_configurations: Vec<FunctionNotificationRule>,
}

use crate::table::{
    AttributeValue as V, ConditionExpr, GetItemReq, Item, KeyScalar, TableId, TableKey,
};
use model::{Error, Result};

#[derive(Default)]
pub struct Document {
    pub revision: u64,
    pub config: BucketNotificationConfig,
}

impl Document {
    pub fn read(table_id: TableId, bucket: &str) -> GetItemReq {
        GetItemReq {
            table_id,
            key: TableKey {
                pk: KeyScalar::String(bucket.into()),
                sk: None,
            },
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: Default::default(),
        }
    }

    pub fn decode(row: Option<Item>) -> Result<Self> {
        let Some(row) = row else {
            return Ok(Self::default());
        };
        let invalid = || Error::corruption("invalid S3 notification configuration");
        let (Some(V::S(json)), Some(V::N(version))) = (row.get("config_json"), row.get("revision"))
        else {
            return Err(invalid());
        };
        let revision = version
            .parse()
            .ok()
            .filter(|v: &u64| *v > 0)
            .ok_or_else(invalid)?;
        Ok(Self {
            revision,
            config: serde_json::from_str(json).map_err(|_| invalid())?,
        })
    }

    pub fn replace(
        &self,
        bucket: &str,
        config: &BucketNotificationConfig,
    ) -> Result<(Item, ConditionExpr)> {
        let next = self
            .revision
            .checked_add(1)
            .ok_or_else(|| Error::conflict("notification revision exhausted"))?;
        let item = Item::from([
            ("pk".into(), V::S(bucket.into())),
            (
                "config_json".into(),
                V::S(serde_json::to_string(config).map_err(Error::backend)?),
            ),
            ("revision".into(), V::N(next.to_string())),
        ]);
        let (expression, expr_attr_values) = if self.revision == 0 {
            ("attribute_not_exists(pk)", Default::default())
        } else {
            (
                "revision = :v",
                std::collections::BTreeMap::from([(":v".into(), V::N(self.revision.to_string()))]),
            )
        };
        Ok((
            item,
            ConditionExpr {
                expression: expression.into(),
                expr_attr_names: Default::default(),
                expr_attr_values,
            },
        ))
    }
}

/// Canonical (`arn:gamja:function:`) form of a function notification target accepted in either
/// partition by `parse_arn`; malformed, non-function, or ESM ARNs fail closed.
pub fn canonical_function_target(raw: &str) -> Option<String> {
    let parsed = crate::authz::parse_arn(raw).ok()?;
    (parsed.canonical_service() == "function" && parsed.resource.starts_with("function:"))
        .then(|| parsed.to_gamja_arn())
}

#[test]
fn notification_records_require_event_and_configuration_lists() {
    use crate::test_support::assert_required_keys;
    assert_required_keys(&BucketNotificationRule::default(), &["events"], &[]);
    assert_required_keys(&FunctionNotificationRule::default(), &["events"], &[]);
    assert_required_keys(
        &BucketNotificationConfig::default(),
        &["queue_configurations", "function_configurations"],
        &[],
    );
}
