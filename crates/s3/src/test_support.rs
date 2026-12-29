//! In-memory `PersistentState` test helpers for unit tests in `crates/s3`.

use std::sync::Arc;

use contracts::table::PlatformTableClient;
use contracts_test_support::MemTable;
use model::Result;

use crate::PersistentState;

pub fn mem_tables() -> PlatformTableClient {
    PlatformTableClient::from_unified(Arc::new(MemTable::new()))
}

pub fn in_memory_persistent_state() -> PersistentState {
    PersistentState {
        tables: mem_tables(),
        parts: Arc::new(contracts_test_support::MemObjects::default()),
    }
}

pub struct AllowAllTestProvider {
    pub access_key: String,
    pub secret_key: String,
}

impl AllowAllTestProvider {
    pub fn arc(access_key: &str, secret_key: &str) -> Arc<dyn crate::CredentialProvider> {
        Arc::new(Self {
            access_key: access_key.to_owned(),
            secret_key: secret_key.to_owned(),
        })
    }
}

#[async_trait::async_trait]
impl crate::CredentialProvider for AllowAllTestProvider {
    async fn lookup(&self, access_key: &str) -> Result<Option<crate::SigningCredential>> {
        Ok(
            (access_key == self.access_key).then(|| crate::SigningCredential {
                secret_key: self.secret_key.as_str().into(),
                session_token: None,
                expires_at: None,
                principal: format!("user:{access_key}"),
            }),
        )
    }

    async fn authorize(&self, access_key: &str, _: Option<&str>, _: &str, _: &str) -> Result<bool> {
        Ok(access_key == self.access_key)
    }
}

#[cfg(feature = "test-support")]
impl crate::notification::SqsEventDispatcher for contracts_test_support::RecordingSqs {
    fn dispatch_event(
        &self,
        queue_arn: String,
        bucket: String,
        body_json: String,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send>> {
        let res = self.record_message(contracts::sqs::SendMessageReq {
            queue_url: queue_arn,
            message_body: body_json,
            delay_seconds: None,
            message_attributes: std::collections::BTreeMap::from([(
                "bucket".to_owned(),
                contracts::sqs::SqsMessageAttributeValue {
                    data_type: "String".to_owned(),
                    string_value: Some(bucket),
                    binary_value: None,
                    string_list_values: Vec::new(),
                    binary_list_values: Vec::new(),
                },
            )]),
            message_system_attributes: std::collections::BTreeMap::new(),
            message_deduplication_id: None,
            message_group_id: None,
        });
        Box::pin(async move { res.map(|_| ()) })
    }
}

#[cfg(feature = "test-support")]
pub mod http;
