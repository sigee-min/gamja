//! S3 notification XML DTO conversion.

use super::{BucketNotificationConfig, BucketNotificationRule, FunctionNotificationRule};
use contracts::{
    authz::parse_arn,
    sqs::{canonical_queue_arn, wire_queue_arn},
};
use s3s::{S3Result, dto::*};

pub(crate) fn extract_etag(etag: Option<&ETag>) -> Option<String> {
    etag.map(|e| match e {
        ETag::Strong(s) | ETag::Weak(s) => s.trim_matches('"').to_owned(),
    })
}

fn extract_key_filter(
    filter: Option<&NotificationConfigurationFilter>,
) -> S3Result<(Option<String>, Option<String>)> {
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
                _ => {
                    return Err(invalid_destination(
                        "Unsupported S3 notification filter rule name",
                    ));
                }
            }
        }
    }
    Ok((prefix, suffix))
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

use contracts::notification::canonical_function_target;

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

fn map_events(events: &[Event], err: &'static str) -> S3Result<Vec<String>> {
    if events.is_empty() {
        return Err(invalid_destination(err));
    }
    let mut mapped = Vec::with_capacity(events.len());
    for event in events {
        let value = event.as_ref();
        if value.trim().is_empty() {
            return Err(invalid_destination("Notification Event must not be empty"));
        }
        mapped.push(value.to_owned());
    }
    Ok(mapped)
}

fn wire_events(events: &[String]) -> Vec<Event> {
    events.iter().cloned().map(Event::from).collect()
}

/// Validate and parse a notification configuration, rejecting unsupported destination kinds
/// and malformed rules, and canonicalizing every destination ARN to `arn:gamja:`.
pub(super) fn from_s3s_input(
    cfg: &NotificationConfiguration,
) -> S3Result<BucketNotificationConfig> {
    if cfg
        .topic_configurations
        .as_deref()
        .is_some_and(|topics| !topics.is_empty())
    {
        return Err(s3s::s3_error!(
            NotImplemented,
            "TopicConfiguration notifications are not supported"
        ));
    }
    if cfg.event_bridge_configuration.is_some() {
        return Err(s3s::s3_error!(
            NotImplemented,
            "EventBridgeConfiguration notifications are not supported"
        ));
    }
    let queue_configurations = cfg
        .queue_configurations
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(|q| {
            let (prefix, suffix) = extract_key_filter(q.filter.as_ref())?;
            Ok(BucketNotificationRule {
                id: q.id.clone(),
                queue_arn: canonical_queue_arn(&q.queue_arn)
                    .map_err(|e| invalid_destination(&e.message))?,
                events: map_events(&q.events, "QueueConfiguration requires at least one Event")?,
                prefix,
                suffix,
            })
        })
        .collect::<S3Result<_>>()?;
    let function_configurations = cfg
        .lambda_function_configurations
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(|f| {
            let (prefix, suffix) = extract_key_filter(f.filter.as_ref())?;
            Ok(FunctionNotificationRule {
                id: f.id.clone(),
                function_arn: canonical_function_target(&f.lambda_function_arn).ok_or_else(
                    || {
                        invalid_destination(
                            "Unable to validate the following destination configurations",
                        )
                    },
                )?,
                events: map_events(
                    &f.events,
                    "LambdaFunctionConfiguration requires at least one Event",
                )?,
                prefix,
                suffix,
                bucket_generation: None,
            })
        })
        .collect::<S3Result<_>>()?;
    Ok(BucketNotificationConfig {
        queue_configurations,
        function_configurations,
    })
}

/// Render a stored notification configuration with AWS wire (`arn:aws:`) destination ARNs.
pub(super) fn to_s3s_output(
    cfg: &BucketNotificationConfig,
) -> S3Result<GetBucketNotificationConfigurationOutput> {
    fn non_empty<T>(v: Vec<T>) -> Option<Vec<T>> {
        (!v.is_empty()).then_some(v)
    }
    let queue_configurations = non_empty(
        cfg.queue_configurations
            .iter()
            .map(|r| {
                Ok(QueueConfiguration {
                    events: wire_events(&r.events),
                    filter: build_key_filter(r.prefix.as_ref(), r.suffix.as_ref()),
                    id: r.id.clone(),
                    queue_arn: wire_queue_arn(&r.queue_arn)
                        .map_err(|_| corrupt_stored_destination())?,
                })
            })
            .collect::<S3Result<Vec<_>>>()?,
    );
    let lambda_function_configurations = non_empty(
        cfg.function_configurations
            .iter()
            .map(|r| {
                Ok(LambdaFunctionConfiguration {
                    events: wire_events(&r.events),
                    filter: build_key_filter(r.prefix.as_ref(), r.suffix.as_ref()),
                    id: r.id.clone(),
                    lambda_function_arn: wire_function_target(&r.function_arn)?,
                })
            })
            .collect::<S3Result<Vec<_>>>()?,
    );
    Ok(GetBucketNotificationConfigurationOutput {
        queue_configurations,
        lambda_function_configurations,
        ..Default::default()
    })
}
