#![forbid(unsafe_code)]

use super::metadata::{FunctionKey, PlatformFunctionMetadataStore};
use crate::{FunctionError, FunctionResult, record::FunctionPolicyRecord};

impl PlatformFunctionMetadataStore {
    pub(crate) async fn get_function_policy(
        &self,
        namespace: &str,
        function_name: &str,
        qualifier: &str,
    ) -> FunctionResult<Option<FunctionPolicyRecord>> {
        let key = FunctionKey::new(namespace, function_name).policy(self, qualifier);
        self.read_record(self.policies.clone(), key).await
    }

    pub(crate) async fn put_function_policy(
        &self,
        record: FunctionPolicyRecord,
        expected_revision_id: Option<&str>,
    ) -> FunctionResult<FunctionPolicyRecord> {
        let key = FunctionKey::new(&record.namespace, &record.function_name);
        let meta = (record.qualifier.clone(), record.revision_id.clone());
        let expected = expected_revision_id.map(str::to_owned);
        self.put_child_cas(
            self.policies.clone(),
            key,
            meta,
            record,
            Some(Some(
                "We currently do not support adding policies for $LATEST.",
            )),
            move |table, old| match (expected.as_deref(), old) {
                (Some(expected), Some(old)) => {
                    old.record.check_revision(expected)?;
                    Ok(old.cas(expected))
                }
                (Some(expected), None) => Err(FunctionError::PreconditionFailed(format!(
                    "The RevisionId provided ({expected}) does not match the latest RevisionId."
                ))),
                (None, Some(old)) => Err(FunctionError::PreconditionFailed(format!(
                    "A policy already exists with RevisionId ({}); expected no existing policy.",
                    old.record.revision_id
                ))),
                (None, None) => Ok(table.existence(false)),
            },
        )
        .await
    }

    pub(crate) async fn delete_function_policy(
        &self,
        namespace: &str,
        function_name: &str,
        qualifier: &str,
        expected_revision_id: &str,
    ) -> FunctionResult<()> {
        let expected = expected_revision_id.to_owned();
        self.delete_child_cas::<FunctionPolicyRecord>(
            self.policies.clone(),
            namespace,
            function_name,
            "Policy",
            qualifier,
            move |record| {
                record.check_revision(&expected)?;
                Ok(expected.clone())
            },
        )
        .await
    }
}
