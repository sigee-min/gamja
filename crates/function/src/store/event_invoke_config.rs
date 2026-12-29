#![forbid(unsafe_code)]

use super::{
    metadata::{FunctionKey, PlatformFunctionMetadataStore},
    rows::not_found,
};
use crate::{FunctionResult, ports::Page, record::EventInvokeConfigRecord};

impl PlatformFunctionMetadataStore {
    pub(crate) async fn put_event_invoke_config(
        &self,
        record: EventInvokeConfigRecord,
    ) -> FunctionResult<EventInvokeConfigRecord> {
        let key = FunctionKey::new(&record.namespace, &record.function_name);
        let cfg_key = key.event_invoke_config(self, &record.qualifier);
        self.blocking(move |store| {
            store.transact_with_parent(&key, |_| {
                let old = store
                    .event_invoke_configs
                    .read::<EventInvokeConfigRecord>(&store.client, cfg_key.clone())?;
                let condition = match old {
                    Some(old) => old.cas(&old.record.revision_id),
                    None => store.event_invoke_configs.existence(false),
                };
                let mut actions = Vec::with_capacity(2);
                if let Some(check) = store.check_qualifier_target(&key, &record.qualifier, None)? {
                    actions.push(check);
                }
                actions.push(store.event_invoke_configs.put(
                    store.event_invoke_configs.item(
                        cfg_key.clone(),
                        &record,
                        &record.revision_id,
                    )?,
                    Some(condition),
                ));
                Ok((actions, record.clone()))
            })
        })
        .await
    }

    pub(crate) async fn get_event_invoke_config(
        &self,
        namespace: &str,
        function_name: &str,
        qualifier: &str,
    ) -> FunctionResult<Option<EventInvokeConfigRecord>> {
        let key = FunctionKey::new(namespace, function_name).event_invoke_config(self, qualifier);
        self.read_record(self.event_invoke_configs.clone(), key)
            .await
    }

    pub(crate) async fn update_event_invoke_config(
        &self,
        record: EventInvokeConfigRecord,
        expected_revision_id: &str,
    ) -> FunctionResult<EventInvokeConfigRecord> {
        let key = FunctionKey::new(&record.namespace, &record.function_name);
        let cfg_key = key.event_invoke_config(self, &record.qualifier);
        let expected = expected_revision_id.to_owned();
        self.blocking(move |store| {
            store.transact_with_parent(&key, |_| {
                let old = store
                    .event_invoke_configs
                    .read::<EventInvokeConfigRecord>(&store.client, cfg_key.clone())?
                    .ok_or_else(|| not_found("EventInvokeConfig", &record.qualifier))?;
                old.record.check_revision(&expected)?;
                let action = store.event_invoke_configs.put(
                    store.event_invoke_configs.item(
                        cfg_key.clone(),
                        &record,
                        &record.revision_id,
                    )?,
                    Some(old.cas(&expected)),
                );
                Ok((vec![action], record.clone()))
            })
        })
        .await
    }

    pub(crate) async fn delete_event_invoke_config(
        &self,
        namespace: &str,
        function_name: &str,
        qualifier: &str,
    ) -> FunctionResult<()> {
        let key = FunctionKey::new(namespace, function_name);
        let cfg_key = key.event_invoke_config(self, qualifier);
        let qualifier = qualifier.to_owned();
        self.blocking(move |store| {
            store.transact_with_parent(&key, |_| {
                let old = store
                    .event_invoke_configs
                    .read::<EventInvokeConfigRecord>(&store.client, cfg_key.clone())?
                    .ok_or_else(|| not_found("EventInvokeConfig", &qualifier))?;
                let action = store
                    .event_invoke_configs
                    .delete(cfg_key.clone(), Some(old.cas(&old.record.revision_id)));
                Ok((vec![action], ()))
            })
        })
        .await
    }

    pub(crate) async fn list_event_invoke_configs(
        &self,
        namespace: &str,
        function_name: &str,
        marker: Option<&str>,
        max_items: usize,
    ) -> FunctionResult<Page<EventInvokeConfigRecord>> {
        let key = FunctionKey::new(namespace, function_name);
        let marker = marker.map(str::to_owned);
        self.list_children(self.event_invoke_configs.clone(), key, marker, max_items)
            .await
    }
}
