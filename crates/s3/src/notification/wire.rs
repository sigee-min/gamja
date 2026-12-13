//! S3 notification XML DTO conversion, rule matching, and AWS v2.1 event payload builders.

use super::{
    BucketNotificationConfig, BucketNotificationRule, EVENT_SEQ, EventRequestContext,
    FunctionNotificationRule,
};
use contracts::{
    authz::{Arn, parse_arn},
    sqs::{canonical_queue_arn, wire_queue_arn},
};
use model::{
    encoding::uri_encode,
    time::{format_rfc3339_utc, now_ms, now_secs},
};
use s3s::{S3Result, dto::*};
use serde_json::json;
use std::sync::atomic::Ordering;

pub(crate) fn extract_etag(etag: Option<&ETag>) -> Option<String> {
    etag.map(|e| match e {
        ETag::Strong(s) | ETag::Weak(s) => s.trim_matches('"').to_owned(),
    })
}

fn extract_key_filter(
    filter: Option<&NotificationConfigurationFilter>,
) -> (Option<String>, Option<String>) {
    let mut prefix = None;
    let mut suffix = None;
    if let Some(f) = filter
        && let Some(ref k) = f.key
        && let Some(ref frs) = k.filter_rules
    {
        for r in frs {
            let name = r.name.as_ref().map(|n| n.as_str().to_ascii_lowercase());
            let val = r.value.clone();
            match name.as_deref() {
                Some("prefix") => prefix = val,
                Some("suffix") => suffix = val,
                _ => {}
            }
        }
    }
    (prefix, suffix)
}

fn build_key_filter(
    prefix: Option<&String>,
    suffix: Option<&String>,
) -> Option<NotificationConfigurationFilter> {
    let mut filter_rules = Vec::new();
    if let Some(p) = prefix {
        filter_rules.push(FilterRule {
            name: Some(FilterRuleName::from(FilterRuleName::PREFIX.to_owned())),
            value: Some(p.clone()),
        });
    }
    if let Some(s) = suffix {
        filter_rules.push(FilterRule {
            name: Some(FilterRuleName::from(FilterRuleName::SUFFIX.to_owned())),
            value: Some(s.clone()),
        });
    }
    if filter_rules.is_empty() {
        None
    } else {
        Some(NotificationConfigurationFilter {
            key: Some(S3KeyFilter {
                filter_rules: Some(filter_rules),
            }),
        })
    }
}

fn invalid_destination(message: &str) -> s3s::S3Error {
    s3s::S3Error::with_message(s3s::S3ErrorCode::InvalidArgument, message.to_owned())
}

fn corrupt_stored_destination() -> s3s::S3Error {
    s3s::S3Error::with_message(
        s3s::S3ErrorCode::InternalError,
        "Stored bucket notification destination is invalid",
    )
}

/// Canonical (`arn:gamja:function:`) form of a function notification target accepted in either
/// partition by `parse_arn`; malformed, non-function, or ESM ARNs fail closed.
fn canonical_function_target(raw: &str) -> Option<String> {
    let parsed = parse_arn(raw).ok()?;
    (parsed.canonical_service() == "function" && parsed.resource.starts_with("function:"))
        .then(|| parsed.to_gamja_arn())
}

/// AWS wire (`arn:aws:lambda:`) rendering of a stored function target in either partition.
fn wire_function_target(stored: &str) -> S3Result<String> {
    let canonical = canonical_function_target(stored).ok_or_else(corrupt_stored_destination)?;
    parse_arn(&canonical)
        .map(|arn| arn.to_aws_arn())
        .map_err(|_| corrupt_stored_destination())
}

/// Decode a GetBucketNotificationConfiguration response using the same destination
/// validation and ARN normalization as the S3 write path.
pub fn decode_function_notifications(
    xml: &[u8],
) -> model::Result<Vec<super::FunctionNotificationRule>> {
    use s3s::xml::{Deserialize, Deserializer};
    let invalid = || model::Error::InvalidArgument("Invalid S3 notification response".into());
    let mut reader = Deserializer::new(xml);
    let cfg = NotificationConfiguration::deserialize(&mut reader).map_err(|_| invalid())?;
    reader.expect_eof().map_err(|_| invalid())?;
    Ok(from_s3s_input(&cfg)
        .map_err(|_| invalid())?
        .function_configurations)
}

/// Parse a notification configuration, canonicalizing every destination ARN to `arn:gamja:`.
pub(super) fn from_s3s_input(
    cfg: &NotificationConfiguration,
) -> S3Result<BucketNotificationConfig> {
    let mut rules = Vec::new();
    if let Some(ref list) = cfg.queue_configurations {
        for q in list {
            let (prefix, suffix) = extract_key_filter(q.filter.as_ref());
            let events = q
                .events
                .iter()
                .map(|e| e.as_ref().to_owned())
                .collect::<Vec<_>>();
            if events.is_empty() {
                return Err(s3s::S3Error::with_message(
                    s3s::S3ErrorCode::InvalidArgument,
                    "QueueConfiguration requires at least one Event",
                ));
            }
            rules.push(BucketNotificationRule {
                id: q.id.clone(),
                queue_arn: canonical_queue_arn(&q.queue_arn)
                    .map_err(|e| invalid_destination(&e.message))?,
                events,
                prefix,
                suffix,
            });
        }
    }
    let mut fn_rules = Vec::new();
    if let Some(ref list) = cfg.lambda_function_configurations {
        for f in list {
            let (prefix, suffix) = extract_key_filter(f.filter.as_ref());
            let events = f
                .events
                .iter()
                .map(|e| e.as_ref().to_owned())
                .collect::<Vec<_>>();
            if events.is_empty() {
                return Err(s3s::S3Error::with_message(
                    s3s::S3ErrorCode::InvalidArgument,
                    "LambdaFunctionConfiguration requires at least one Event",
                ));
            }
            fn_rules.push(FunctionNotificationRule {
                id: f.id.clone(),
                function_arn: canonical_function_target(&f.lambda_function_arn).ok_or_else(
                    || {
                        invalid_destination(
                            "Unable to validate the following destination configurations",
                        )
                    },
                )?,
                events,
                prefix,
                suffix,
                bucket_generation: None,
            });
        }
    }
    Ok(BucketNotificationConfig {
        queue_configurations: rules,
        function_configurations: fn_rules,
    })
}

/// Render a stored notification configuration with AWS wire (`arn:aws:`) destination ARNs.
pub(super) fn to_s3s_output(
    cfg: &BucketNotificationConfig,
) -> S3Result<GetBucketNotificationConfigurationOutput> {
    let queue_configurations = if cfg.queue_configurations.is_empty() {
        None
    } else {
        Some(
            cfg.queue_configurations
                .iter()
                .map(|r| {
                    Ok(QueueConfiguration {
                        events: r.events.iter().cloned().map(Event::from).collect(),
                        filter: build_key_filter(r.prefix.as_ref(), r.suffix.as_ref()),
                        id: r.id.clone(),
                        queue_arn: wire_queue_arn(&r.queue_arn)
                            .map_err(|_| corrupt_stored_destination())?,
                    })
                })
                .collect::<S3Result<Vec<_>>>()?,
        )
    };
    let lambda_function_configurations = if cfg.function_configurations.is_empty() {
        None
    } else {
        Some(
            cfg.function_configurations
                .iter()
                .map(|r| {
                    Ok(LambdaFunctionConfiguration {
                        events: r.events.iter().cloned().map(Event::from).collect(),
                        filter: build_key_filter(r.prefix.as_ref(), r.suffix.as_ref()),
                        id: r.id.clone(),
                        lambda_function_arn: wire_function_target(&r.function_arn)?,
                    })
                })
                .collect::<S3Result<Vec<_>>>()?,
        )
    };
    Ok(GetBucketNotificationConfigurationOutput {
        queue_configurations,
        lambda_function_configurations,
        ..Default::default()
    })
}

/// Match an S3 event (`s3:ObjectCreated:Put`, etc.) and key against a rule's event list and filters.
pub fn rule_matches(rule: &BucketNotificationRule, emitted_event: &str, key: &str) -> bool {
    matches_event_and_key(
        rule.prefix.as_deref(),
        rule.suffix.as_deref(),
        &rule.events,
        emitted_event,
        key,
    )
}

/// Match an S3 event and key against a Function notification rule's event list and filters.
pub fn function_rule_matches(
    rule: &FunctionNotificationRule,
    emitted_event: &str,
    key: &str,
) -> bool {
    matches_event_and_key(
        rule.prefix.as_deref(),
        rule.suffix.as_deref(),
        &rule.events,
        emitted_event,
        key,
    )
}

fn matches_event_and_key(
    prefix: Option<&str>,
    suffix: Option<&str>,
    events: &[String],
    emitted_event: &str,
    key: &str,
) -> bool {
    if let Some(p) = prefix
        && !key.starts_with(p)
    {
        return false;
    }
    if let Some(s) = suffix
        && !key.ends_with(s)
    {
        return false;
    }
    let emitted_norm = emitted_event.strip_prefix("s3:").unwrap_or(emitted_event);
    events.iter().any(|sub| {
        let sub_norm = sub.strip_prefix("s3:").unwrap_or(sub.as_str());
        if sub_norm == "*" || sub_norm == emitted_norm {
            return true;
        }
        if let Some(prefix_pat) = sub_norm.strip_suffix('*') {
            return emitted_norm.starts_with(prefix_pat);
        }
        false
    })
}

fn build_object_json(key: &str, size: Option<i64>, e_tag: Option<&str>) -> serde_json::Value {
    let seq = format!(
        "{:016x}{:08x}",
        now_ms(),
        EVENT_SEQ.fetch_add(1, Ordering::Relaxed)
    );
    let mut obj = json!({
        "key": uri_encode(key.as_bytes()),
        "sequencer": seq,
    });
    if let Some(obj_map) = obj.as_object_mut() {
        if let Some(sz) = size {
            obj_map.insert("size".into(), json!(sz));
        }
        if let Some(tag) = e_tag {
            obj_map.insert("eTag".into(), json!(tag));
        }
    }
    obj
}

/// Build the official AWS S3 Event Notification v2.1 `Records[]` JSON payload (SQS path).
pub fn build_s3_event_record_json(
    region: &str,
    bucket: &str,
    key: &str,
    event_name: &str,
    config_id: &str,
    size: Option<i64>,
    e_tag: Option<&str>,
) -> String {
    let event_short = event_name.strip_prefix("s3:").unwrap_or(event_name);
    let ts = format_rfc3339_utc(now_secs());
    let obj = build_object_json(key, size, e_tag);
    json!({
        "Records": [{
            "eventVersion": "2.1",
            "eventSource": "aws:s3",
            "awsRegion": region,
            "eventTime": ts,
            "eventName": event_short,
            "userIdentity": { "principalId": "gamja:s3" },
            "s3": {
                "s3SchemaVersion": "1.0",
                "configurationId": config_id,
                "bucket": {
                    "name": bucket,
                    "arn": Arn::s3_bucket(bucket).to_aws_arn()
                },
                "object": obj
            }
        }]
    })
    .to_string()
}

/// Build the documented AWS S3 Event Notification v2.1 `Records[]` JSON payload for Function
/// triggers, including `requestParameters`, `responseElements`, and `s3.bucket.ownerIdentity`.
pub fn build_function_s3_event_record_json(
    region: &str,
    bucket: &str,
    key: &str,
    event_name: &str,
    config_id: &str,
    object_meta: (Option<i64>, Option<&str>),
    owner_and_ctx: (&str, &EventRequestContext),
) -> String {
    let (size, e_tag) = object_meta;
    let (owner_principal_id, ctx) = owner_and_ctx;
    let event_short = event_name.strip_prefix("s3:").unwrap_or(event_name);
    let ts = format_rfc3339_utc(now_secs());
    let obj = build_object_json(key, size, e_tag);
    let principal_id = if ctx.principal_id.is_empty() {
        "gamja:s3"
    } else {
        ctx.principal_id.as_str()
    };
    json!({
        "Records": [{
            "eventVersion": "2.1",
            "eventSource": "aws:s3",
            "awsRegion": region,
            "eventTime": ts,
            "eventName": event_short,
            "userIdentity": { "principalId": principal_id },
            "requestParameters": {
                "sourceIPAddress": ctx.source_ip
            },
            "responseElements": {
                "x-amz-request-id": ctx.request_id,
                "x-amz-id-2": ctx.host_id
            },
            "s3": {
                "s3SchemaVersion": "1.0",
                "configurationId": config_id,
                "bucket": {
                    "name": bucket,
                    "ownerIdentity": { "principalId": owner_principal_id },
                    "arn": Arn::s3_bucket(bucket).to_aws_arn()
                },
                "object": obj
            }
        }]
    })
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_matching_and_records_json_format() {
        let rule = BucketNotificationRule {
            id: Some("uploads-to-sqs".into()),
            queue_arn: "arn:aws:sqs:us-east-1:root:s3-events".into(),
            events: vec!["s3:ObjectCreated:*".into()],
            prefix: Some("logs/".into()),
            suffix: Some(".json".into()),
        };
        assert!(rule_matches(&rule, "s3:ObjectCreated:Put", "logs/a.json"));
        assert!(!rule_matches(
            &rule,
            "s3:ObjectRemoved:Delete",
            "logs/a.json"
        ));
        assert!(!rule_matches(&rule, "s3:ObjectCreated:Put", "other/a.json"));
        assert!(!rule_matches(&rule, "s3:ObjectCreated:Put", "logs/a.txt"));

        let payload = build_s3_event_record_json(
            "us-east-1",
            "my-bucket",
            "logs/a.json",
            "s3:ObjectCreated:Put",
            "uploads-to-sqs",
            Some(42),
            Some("abc123"),
        );
        let parsed: serde_json::Value = serde_json::from_str(&payload).unwrap();
        let rec = &parsed["Records"][0];
        assert_eq!(rec["eventSource"], "aws:s3");
        assert_eq!(rec["eventName"], "ObjectCreated:Put");
        assert_eq!(rec["s3"]["bucket"]["name"], "my-bucket");
        assert_eq!(rec["s3"]["object"]["size"], 42);
        assert_eq!(rec["s3"]["object"]["eTag"], "abc123");
    }

    #[test]
    fn s3s_dto_roundtrip_and_event_emission() {
        let cfg = BucketNotificationConfig {
            queue_configurations: vec![BucketNotificationRule {
                id: Some("rule-1".into()),
                queue_arn: "arn:aws:sqs:us-east-1:root:events".into(),
                events: vec!["s3:ObjectCreated:*".into()],
                prefix: Some("in/".into()),
                suffix: Some(".csv".into()),
            }],
            function_configurations: vec![FunctionNotificationRule {
                id: Some("fn-rule-1".into()),
                function_arn: "arn:aws:lambda:us-east-1:team-a:function:resize".into(),
                events: vec!["s3:ObjectCreated:Put".into(), "s3:ObjectRemoved:*".into()],
                prefix: Some("uploads/".into()),
                suffix: Some(".jpg".into()),
                bucket_generation: None,
            }],
        };
        // `cfg` is a record stored before #634 (AWS spellings): the wire output stays AWS and the
        // round trip stores canonical `arn:gamja:` destinations.
        let out = to_s3s_output(&cfg).unwrap();
        let back = from_s3s_input(&NotificationConfiguration {
            queue_configurations: out.queue_configurations,
            lambda_function_configurations: out.lambda_function_configurations,
            ..Default::default()
        })
        .unwrap();
        let mut canonical = cfg.clone();
        canonical.queue_configurations[0].queue_arn = "arn:gamja:sqs:us-east-1:root:events".into();
        canonical.function_configurations[0].function_arn =
            "arn:gamja:function:us-east-1:team-a:function:resize".into();
        assert_eq!(back, canonical);

        let fn_rule = &cfg.function_configurations[0];
        assert!(function_rule_matches(
            fn_rule,
            "s3:ObjectCreated:Put",
            "uploads/cat.jpg"
        ));
        assert!(function_rule_matches(
            fn_rule,
            "s3:ObjectRemoved:Delete",
            "uploads/cat.jpg"
        ));
        assert!(!function_rule_matches(
            fn_rule,
            "s3:ObjectCreated:Copy",
            "uploads/cat.jpg"
        ));
        assert!(!function_rule_matches(
            fn_rule,
            "s3:ObjectCreated:Put",
            "other/cat.jpg"
        ));
        assert!(!function_rule_matches(
            fn_rule,
            "s3:ObjectCreated:Put",
            "uploads/cat.png"
        ));
    }
}

#[cfg(test)]
#[path = "wire_arn_tests.rs"]
mod arn_tests;
