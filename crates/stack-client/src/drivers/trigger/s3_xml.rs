use contracts::{
    notification::{
        BucketNotificationConfig, BucketNotificationRule, FunctionNotificationRule,
        canonical_function_target,
    },
    sqs::canonical_queue_arn,
};
use stack::engine::DriverError;
use std::collections::BTreeSet;
use xmltree::Element;

type Result<T> = std::result::Result<T, DriverError>;

fn invalid(msg: &str) -> DriverError {
    DriverError::failed(msg)
}

fn child_text(el: &Element, name: &str) -> Option<String> {
    el.get_child(name)
        .and_then(|c| c.get_text())
        .map(|s| s.into_owned())
}

fn extract_filter(el: &Element) -> Result<(Option<String>, Option<String>)> {
    let Some(filter) = el.get_child("Filter") else {
        return Ok((None, None));
    };
    let mut prefix = None;
    let mut suffix = None;
    let Some(s3_key) = filter.get_child("S3Key") else {
        return Err(invalid("unsupported S3 notification filter"));
    };
    for child in &s3_key.children {
        let Some(rule) = child.as_element() else {
            continue;
        };
        if rule.name != "FilterRule" {
            return Err(invalid("unexpected S3Key filter element"));
        }
        let name = child_text(rule, "Name")
            .ok_or_else(|| invalid("missing S3 notification FilterRule Name"))?
            .to_ascii_lowercase();
        let value = child_text(rule, "Value").unwrap_or_default();
        match name.as_str() {
            "prefix" => prefix = Some(value),
            "suffix" => suffix = Some(value),
            _ => return Err(invalid("unsupported S3 notification FilterRule Name")),
        }
    }
    Ok((prefix, suffix))
}

fn extract_events(el: &Element) -> Result<Vec<String>> {
    let mut events = Vec::new();
    for child in &el.children {
        if let Some(ev) = child.as_element()
            && ev.name == "Event"
        {
            let text = ev
                .get_text()
                .map(|s| s.into_owned())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| invalid("empty Event in S3 notification"))?;
            events.push(text);
        }
    }
    if events.is_empty() {
        return Err(invalid("S3 notification rule missing Event"));
    }
    Ok(events)
}

/// Strictly decode `GetBucketNotificationConfiguration` XML into canonical `BucketNotificationConfig`.
/// Unknown rule blocks fail closed so foreign rules are never silently dropped during merge.
pub(super) fn parse_notification_xml(xml: &[u8]) -> Result<BucketNotificationConfig> {
    if xml.is_empty() {
        return Ok(BucketNotificationConfig::default());
    }
    let root =
        Element::parse(xml).map_err(|e| invalid(&format!("invalid notification XML: {e}")))?;
    if root.name != "NotificationConfiguration" {
        return Err(invalid("unexpected root element in S3 notification XML"));
    }
    let mut queue_configurations = Vec::new();
    let mut function_configurations = Vec::new();
    for child in &root.children {
        let Some(el) = child.as_element() else {
            continue;
        };
        match el.name.as_str() {
            "QueueConfiguration" => {
                let raw_arn = child_text(el, "Queue")
                    .ok_or_else(|| invalid("QueueConfiguration missing Queue ARN"))?;
                let queue_arn = canonical_queue_arn(&raw_arn)
                    .map_err(|_| invalid("invalid Queue ARN in S3 notification XML"))?;
                let events = extract_events(el)?;
                let (prefix, suffix) = extract_filter(el)?;
                queue_configurations.push(BucketNotificationRule {
                    id: child_text(el, "Id"),
                    queue_arn,
                    events,
                    prefix,
                    suffix,
                });
            }
            "CloudFunctionConfiguration" => {
                let raw_arn = child_text(el, "CloudFunction")
                    .ok_or_else(|| invalid("CloudFunctionConfiguration missing CloudFunction"))?;
                let function_arn = canonical_function_target(&raw_arn)
                    .ok_or_else(|| invalid("invalid CloudFunction ARN in S3 notification XML"))?;
                let events = extract_events(el)?;
                let (prefix, suffix) = extract_filter(el)?;
                function_configurations.push(FunctionNotificationRule {
                    id: child_text(el, "Id"),
                    function_arn,
                    events,
                    prefix,
                    suffix,
                    bucket_generation: None,
                });
            }
            _ => {
                return Err(invalid(&format!(
                    "unsupported S3 notification block <{}>",
                    el.name
                )));
            }
        }
    }
    Ok(BucketNotificationConfig {
        queue_configurations,
        function_configurations,
    })
}

fn check_ownership_conflicts(cfg: &BucketNotificationConfig, owned_id: &str) -> Result<()> {
    let mut seen = BTreeSet::new();
    for id in cfg
        .queue_configurations
        .iter()
        .filter_map(|r| r.id.as_deref())
    {
        if id == owned_id || !seen.insert(id) {
            return Err(DriverError::Conflict);
        }
    }
    for id in cfg
        .function_configurations
        .iter()
        .filter_map(|r| r.id.as_deref())
    {
        if !seen.insert(id) {
            return Err(DriverError::Conflict);
        }
    }
    Ok(())
}

/// Inspect the document for `owned_id`, failing with Conflict on duplicate IDs or queue collision.
pub(super) fn find_owned<'a>(
    cfg: &'a BucketNotificationConfig,
    owned_id: &str,
) -> Result<Option<&'a FunctionNotificationRule>> {
    check_ownership_conflicts(cfg, owned_id)?;
    Ok(cfg
        .function_configurations
        .iter()
        .find(|r| r.id.as_deref() == Some(owned_id)))
}

/// Merge only `owned_id` into `cfg`, preserving every queue rule and every other function rule
/// (including order, events and filters). Returns `true` if `cfg` changed.
pub(super) fn merge_owned(
    cfg: &mut BucketNotificationConfig,
    owned_id: &str,
    desired: Option<FunctionNotificationRule>,
) -> Result<bool> {
    check_ownership_conflicts(cfg, owned_id)?;
    let pos = cfg
        .function_configurations
        .iter()
        .position(|r| r.id.as_deref() == Some(owned_id));
    match (pos, desired) {
        (Some(idx), Some(rule)) => {
            if cfg.function_configurations[idx] == rule {
                return Ok(false);
            }
            cfg.function_configurations[idx] = rule;
            Ok(true)
        }
        (None, Some(rule)) => {
            cfg.function_configurations.push(rule);
            Ok(true)
        }
        (Some(idx), None) => {
            cfg.function_configurations.remove(idx);
            Ok(true)
        }
        (None, None) => Ok(false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_merge_preserves_foreign_rules_and_rejects_conflicts() {
        let xml = br#"<NotificationConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
            <QueueConfiguration>
                <Id>foreign-q</Id>
                <Queue>arn:aws:sqs:us-east-1:000000000000:jobs</Queue>
                <Event>s3:ObjectCreated:Put</Event>
                <Filter><S3Key><FilterRule><Name>prefix</Name><Value>in/</Value></FilterRule></S3Key></Filter>
            </QueueConfiguration>
            <CloudFunctionConfiguration>
                <Id>foreign-fn</Id>
                <CloudFunction>arn:aws:lambda:us-east-1:root:function:other</CloudFunction>
                <Event>s3:ObjectRemoved:Delete</Event>
            </CloudFunctionConfiguration>
        </NotificationConfiguration>"#;
        let mut cfg = parse_notification_xml(xml).unwrap();
        assert_eq!(cfg.queue_configurations.len(), 1);
        assert_eq!(
            cfg.queue_configurations[0].queue_arn,
            "arn:gamja:sqs:us-east-1:root:jobs"
        );
        assert_eq!(cfg.queue_configurations[0].prefix.as_deref(), Some("in/"));
        assert_eq!(cfg.function_configurations.len(), 1);
        assert_eq!(
            cfg.function_configurations[0].function_arn,
            "arn:gamja:function:us-east-1:root:function:other"
        );

        let owned = "stack:shop:on-upload";
        let rule = FunctionNotificationRule {
            id: Some(owned.into()),
            function_arn: "arn:gamja:function:us-east-1:root:function:worker".into(),
            events: vec!["s3:ObjectCreated:*".into()],
            prefix: Some("uploads/".into()),
            suffix: Some(".png".into()),
            bucket_generation: None,
        };
        assert!(merge_owned(&mut cfg, owned, Some(rule.clone())).unwrap());
        assert_eq!(cfg.function_configurations.len(), 2);
        assert_eq!(
            cfg.function_configurations[0].id.as_deref(),
            Some("foreign-fn")
        );
        assert_eq!(cfg.function_configurations[1], rule);
        assert!(!merge_owned(&mut cfg, owned, Some(rule)).unwrap());
        assert!(merge_owned(&mut cfg, owned, None).unwrap());
        assert_eq!(cfg.function_configurations.len(), 1);
        assert_eq!(
            cfg.function_configurations[0].id.as_deref(),
            Some("foreign-fn")
        );
        assert!(!merge_owned(&mut cfg, owned, None).unwrap());

        // Queue using owned ID conflicts.
        assert!(matches!(
            find_owned(&cfg, "foreign-q"),
            Err(DriverError::Conflict)
        ));
    }
}
