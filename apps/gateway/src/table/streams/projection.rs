//! AWS DynamoDB Streams record projection per [`StreamViewType`] and response sizing.

use crate::table::{
    dynamo::encode_item,
    error::{DynamoError, DynamoErrorCode, DynamoErrorMapper},
};
use contracts::table::{
    CdcEventKind, Item, MAX_ITEM_BYTES, StreamViewType, TableSchema, TableStreamRecord,
    validated_item_bytes,
};
use serde_json::{Map, Value, json};

/// AWS DynamoDB Streams `GetRecords` page budget in logical bytes (1 MiB).
pub const MAX_GET_RECORDS_BYTES: usize = 1024 * 1024;

/// Format a CDC sequence number as a canonical 21-digit zero-padded AWS Streams sequence string.
pub fn format_sequence_number(seq: u64) -> String {
    format!("{seq:021}")
}

/// Project one [`TableStreamRecord`] into an AWS DynamoDB Streams JSON 1.0 `Record` object
/// according to `view_type`, returning `(record_json, logical_bytes)`.
pub fn project_stream_record(
    record: &TableStreamRecord,
    schema: &TableSchema,
    view_type: StreamViewType,
    region: &str,
) -> Result<(Value, usize), DynamoError> {
    let event_name = match record.kind {
        CdcEventKind::Insert => "INSERT",
        CdcEventKind::Modify => "MODIFY",
        CdcEventKind::Remove => "REMOVE",
    };

    let mut keys = Item::from([(
        schema.key_schema.partition_key.name.clone(),
        record.key.pk.to_attribute_value(),
    )]);
    if let (Some(attr), Some(value)) = (&schema.key_schema.sort_key, &record.key.sk) {
        keys.insert(attr.name.clone(), value.to_attribute_value());
    }
    let mut size_bytes =
        validated_item_bytes(&keys, MAX_ITEM_BYTES).map_err(DynamoErrorMapper::from_model_error)?;

    let include_new = matches!(
        view_type,
        StreamViewType::NewImage | StreamViewType::NewAndOldImages
    );
    let include_old = matches!(
        view_type,
        StreamViewType::OldImage | StreamViewType::NewAndOldImages
    );

    let mut ddb = Map::new();
    ddb.insert(
        "ApproximateCreationDateTime".to_owned(),
        json!(record.timestamp_ms as f64 / 1000.0),
    );
    ddb.insert("Keys".to_owned(), Value::Object(encode_item(&keys)?));

    for (include, name, image) in [
        (include_new, "NewImage", &record.new_image),
        (include_old, "OldImage", &record.old_image),
    ] {
        if include && let Some(image) = image {
            size_bytes += validated_item_bytes(image, MAX_ITEM_BYTES)
                .map_err(DynamoErrorMapper::from_model_error)?;
            ddb.insert(name.to_owned(), Value::Object(encode_item(image)?));
        }
    }

    ddb.insert(
        "SequenceNumber".to_owned(),
        Value::String(format_sequence_number(record.sequence)),
    );
    ddb.insert("SizeBytes".to_owned(), json!(size_bytes));
    ddb.insert(
        "StreamViewType".to_owned(),
        serde_json::to_value(view_type).map_err(|e| {
            DynamoError::new(
                DynamoErrorCode::InternalServerError,
                format!("failed to encode StreamViewType: {e}"),
            )
        })?,
    );

    let event_id = format!(
        "{}:{}:{}",
        record.table_id.0, record.partition_id.0, record.sequence
    );
    let value = json!({
        "eventID": event_id,
        "eventName": event_name,
        "eventVersion": "1.1",
        "eventSource": "aws:dynamodb",
        "awsRegion": region,
        "dynamodb": Value::Object(ddb),
    });

    Ok((value, size_bytes))
}
