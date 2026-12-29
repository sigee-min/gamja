#![forbid(unsafe_code)]

use super::{
    metadata::{FunctionKey, PlatformFunctionMetadataStore},
    rows::not_found,
};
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
        let policy_key = key.policy(self, &record.qualifier);
        let expected = expected_revision_id.map(str::to_owned);
        self.blocking(move |store| {
            store.transact_with_parent(&key, |_| {
                let old = store
                    .policies
                    .read::<FunctionPolicyRecord>(&store.client, policy_key.clone())?;
                let condition = match (expected.as_deref(), old) {
                    (Some(expected), Some(old)) => {
                        old.record.check_revision(expected)?;
                        old.cas(expected)
                    }
                    (Some(expected), None) => {
                        return Err(FunctionError::PreconditionFailed(format!(
                            "The RevisionId provided ({expected}) does not match the latest RevisionId."
                        )));
                    }
                    (None, Some(old)) => {
                        return Err(FunctionError::PreconditionFailed(format!(
                            "A policy already exists with RevisionId ({}); expected no existing policy.",
                            old.record.revision_id
                        )));
                    }
                    (None, None) => store.policies.existence(false),
                };
                let mut actions = Vec::with_capacity(2);
                if let Some(check) = store.check_qualifier_target(
                    &key,
                    &record.qualifier,
                    Some("We currently do not support adding policies for $LATEST."),
                )? {
                    actions.push(check);
                }
                actions.push(store.policies.put(
                    store
                        .policies
                        .item(policy_key.clone(), &record, &record.revision_id)?,
                    Some(condition),
                ));
                Ok((actions, record.clone()))
            })
        })
        .await
    }

    pub(crate) async fn delete_function_policy(
        &self,
        namespace: &str,
        function_name: &str,
        qualifier: &str,
        expected_revision_id: &str,
    ) -> FunctionResult<()> {
        let key = FunctionKey::new(namespace, function_name);
        let policy_key = key.policy(self, qualifier);
        let qualifier = qualifier.to_owned();
        let expected = expected_revision_id.to_owned();
        self.blocking(move |store| {
            store.transact_with_parent(&key, |_| {
                let old = store
                    .policies
                    .read::<FunctionPolicyRecord>(&store.client, policy_key.clone())?
                    .ok_or_else(|| not_found("Policy", &qualifier))?;
                old.record.check_revision(&expected)?;
                let action = store
                    .policies
                    .delete(policy_key.clone(), Some(old.cas(&expected)));
                Ok((vec![action], ()))
            })
        })
        .await
    }
}
