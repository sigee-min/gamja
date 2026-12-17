//! AWS SQS Extended Client Library (`PayloadS3Pointer`) JSON pointer convention helpers.

use serde::{Deserialize, Serialize};

/// Canonical class marker emitted by `amazon-sqs-java-extended-client-lib` / `boto3` extended client.
pub const PAYLOAD_S3_POINTER_CLASS: &str = "software.amazon.payloadoffloading.PayloadS3Pointer";

/// Default inline-to-SlabFabric spill threshold (`4 KiB`).
pub const SLAB_SPILL_THRESHOLD_BYTES: usize = 4096;

/// JSON payload body of an AWS SQS Extended Client S3 pointer message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PayloadS3Pointer {
    #[serde(rename = "s3BucketName")]
    pub s3_bucket_name: String,
    #[serde(rename = "s3Key")]
    pub s3_key: String,
}

impl PayloadS3Pointer {
    pub fn new(s3_bucket_name: impl Into<String>, s3_key: impl Into<String>) -> Self {
        Self {
            s3_bucket_name: s3_bucket_name.into(),
            s3_key: s3_key.into(),
        }
    }

    /// Encode into the exact 2-element JSON array expected by AWS SQS Extended Client SDKs.
    pub fn to_message_body(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(&(PAYLOAD_S3_POINTER_CLASS, self))
    }

    /// Parse an incoming SQS message body if it follows the `PayloadS3Pointer` convention.
    pub fn parse_message_body(body: &str) -> Option<Self> {
        let trimmed = body.trim();
        if !trimmed.starts_with('[') {
            return None;
        }
        let (class, ptr): (String, PayloadS3Pointer) = serde_json::from_str(trimmed).ok()?;
        if class == PAYLOAD_S3_POINTER_CLASS
            && !ptr.s3_bucket_name.is_empty()
            && !ptr.s3_key.is_empty()
        {
            Some(ptr)
        } else {
            None
        }
    }
}

