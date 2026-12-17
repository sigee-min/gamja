//! Borrowed AWS JSON views of ReceiveMessage results.

use base64::{display::Base64Display, engine::general_purpose::STANDARD as B64};
use contracts::sqs::{SqsMessage, SqsMessageAttributeValue};
use serde::{Serialize, Serializer};
use std::collections::BTreeMap;

#[derive(Serialize)]
pub(super) struct Messages<'a> {
    #[serde(rename = "Messages", serialize_with = "serialize_messages")]
    pub messages: &'a [SqsMessage],
}

fn serialize_messages<S: Serializer>(
    messages: &[SqsMessage],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.collect_seq(messages.iter().map(|message| Message {
        message_id: &message.message_id,
        receipt_handle: &message.receipt_handle,
        md5_of_body: &message.md5_of_body,
        body: &message.body,
        attributes: &message.attributes,
        md5_of_message_attributes: message.md5_of_message_attributes.as_deref(),
        message_attributes: &message.message_attributes,
    }))
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct Message<'a> {
    message_id: &'a str,
    receipt_handle: &'a str,
    #[serde(rename = "MD5OfBody")]
    md5_of_body: &'a str,
    body: &'a str,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    attributes: &'a BTreeMap<String, String>,
    #[serde(
        rename = "MD5OfMessageAttributes",
        skip_serializing_if = "Option::is_none"
    )]
    md5_of_message_attributes: Option<&'a str>,
    #[serde(
        skip_serializing_if = "BTreeMap::is_empty",
        serialize_with = "serialize_attributes"
    )]
    message_attributes: &'a BTreeMap<String, SqsMessageAttributeValue>,
}

fn serialize_attributes<S: Serializer>(
    attributes: &BTreeMap<String, SqsMessageAttributeValue>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.collect_map(attributes.iter().map(|(name, value)| {
        (
            name,
            Attribute {
                data_type: &value.data_type,
                string_value: value.string_value.as_deref(),
                binary_value: value.binary_value.as_deref().map(Base64),
                string_list_values: &value.string_list_values,
                binary_list_values: &value.binary_list_values,
            },
        )
    }))
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct Attribute<'a> {
    data_type: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    string_value: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    binary_value: Option<Base64<'a>>,
    #[serde(skip_serializing_if = "<[String]>::is_empty")]
    string_list_values: &'a [String],
    #[serde(
        skip_serializing_if = "<[Vec<u8>]>::is_empty",
        serialize_with = "serialize_binary_list"
    )]
    binary_list_values: &'a [Vec<u8>],
}

fn serialize_binary_list<S: Serializer>(
    values: &[Vec<u8>],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.collect_seq(values.iter().map(|value| Base64(value)))
}

struct Base64<'a>(&'a [u8]);

impl Serialize for Base64<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&Base64Display::new(self.0, &B64))
    }
}
