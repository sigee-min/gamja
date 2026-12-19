#![forbid(unsafe_code)]

use contracts::table::{MAX_TRANSACT_WRITE_ITEMS, TableKey, TransactWriteAction};

use super::{
    invocations::invocation_pk,
    metadata::PlatformFunctionMetadataStore,
    rows::{Row, conflict, not_found},
};
use crate::{
    FunctionError, FunctionResult,
    ports::CleanupIntent,
    record::{
        AliasRecord, EventInvokeConfigRecord, FunctionPolicyRecord, FunctionRecord,
        FunctionVersionRecord, VersionRef,
    },
};

// The parent delete and durable cleanup intent commit with the children.
pub(super) const DELETE_CHILD_CAPACITY: usize = MAX_TRANSACT_WRITE_ITEMS - 2;

pub(super) struct FunctionKey {
    pub namespace: String,
    pub name: String,
    pub child_partition: String,
}

impl FunctionKey {
    pub(super) fn new(namespace: &str, name: &str) -> Self {
        Self {
            namespace: namespace.into(),
            name: name.into(),
            child_partition: format!("{namespace}/{name}"),
        }
    }

    pub fn parent(&self, store: &PlatformFunctionMetadataStore) -> TableKey {
        store.functions.key(&self.namespace, &self.name)
    }

    pub fn version(&self, store: &PlatformFunctionMetadataStore, version: u64) -> TableKey {
        store
            .versions
            .key(&self.child_partition, &format!("{version:020}"))
    }

    pub fn alias(&self, store: &PlatformFunctionMetadataStore, alias: &str) -> TableKey {
        store.aliases.key(&self.child_partition, alias)
    }

    pub fn event_invoke_config(
        &self,
        store: &PlatformFunctionMetadataStore,
        qualifier: &str,
    ) -> TableKey {
        store
            .event_invoke_configs
            .key(&self.child_partition, qualifier)
    }

    pub fn policy(&self, store: &PlatformFunctionMetadataStore, qualifier: &str) -> TableKey {
        store.policies.key(&self.child_partition, qualifier)
    }
}

impl PlatformFunctionMetadataStore {
    pub(super) fn check_qualifier_target(
        &self,
        key: &FunctionKey,
        qualifier: &str,
        latest_error: Option<&'static str>,
    ) -> FunctionResult<Option<TransactWriteAction>> {
        if qualifier.is_empty() && latest_error.is_some() {
            return Ok(None);
        }
        match crate::aws::validation::Qualifier::parse(qualifier)? {
            crate::aws::validation::Qualifier::Version(VersionRef::Latest) => match latest_error {
                Some(msg) => Err(FunctionError::invalid(msg)),
                None => Ok(None),
            },
            crate::aws::validation::Qualifier::Version(VersionRef::Published(version)) => {
                let version_key = key.version(self, version);
                self.versions
                    .read::<FunctionVersionRecord>(&self.client, version_key.clone())?
                    .ok_or_else(|| not_found("Version", &version.to_string()))?;
                Ok(Some(self.versions.check_exists(version_key)))
            }
            crate::aws::validation::Qualifier::Alias(alias) => {
                let alias_key = key.alias(self, &alias);
                self.aliases
                    .read::<AliasRecord>(&self.client, alias_key.clone())?
                    .ok_or_else(|| not_found("Alias", &alias))?;
                Ok(Some(self.aliases.check_exists(alias_key)))
            }
        }
    }

    pub(super) fn write_alias(
        &self,
        key: &FunctionKey,
        record: &AliasRecord,
        expected: Option<&str>,
    ) -> FunctionResult<()> {
        let alias_key = key.alias(self, &record.name);
        self.retry(|| {
            let parent = self.require_function(key)?;
            let old = self
                .aliases
                .read::<AliasRecord>(&self.client, alias_key.clone())?;
            let condition = match (expected, old) {
                (Some(expected), Some(old)) => {
                    old.record.check_revision(expected)?;
                    old.cas(expected)
                }
                (Some(_), None) => return Err(not_found("Alias", &record.name)),
                (None, Some(_)) => return Err(conflict("Alias", &record.name)),
                (None, None) => self.aliases.existence(false),
            };

            let mut actions = Vec::with_capacity(3);
            if let VersionRef::Published(version) = record.target {
                let version_key = key.version(self, version);
                self.versions
                    .read::<FunctionVersionRecord>(&self.client, version_key.clone())?
                    .ok_or_else(|| not_found("Version", &version.to_string()))?;
                actions.push(self.versions.check_exists(version_key));
            }
            actions.push(TransactWriteAction::Put {
                table_id: self.aliases.id,
                item: self.alias_item(alias_key.clone(), record)?,
                condition: Some(condition),
            });
            let parent = self.replace_parent(key, &parent, &parent.record)?;
            Ok(self.transact(actions, parent)?.then_some(()))
        })
    }

    pub(super) fn delete_version(
        &self,
        key: &FunctionKey,
        parent: &Row<FunctionRecord>,
        version: u64,
    ) -> FunctionResult<Option<CleanupIntent>> {
        let version_key = key.version(self, version);
        let row = self
            .versions
            .read::<FunctionVersionRecord>(&self.client, version_key.clone())?
            .ok_or_else(|| not_found("Version", &version.to_string()))?;

        let aliases = self.aliases_by_target(key, VersionRef::Published(version), None, 1)?;
        if !aliases.items.is_empty() {
            return Err(FunctionError::ResourceConflict(format!(
                "Version {version} is referenced by an alias"
            )));
        }
        // A concurrent alias write changes the parent etag and invalidates the index read.
        let intent = key.cleanup_intent(
            vec![row.record.code.blob_key.clone()],
            vec![version],
            None,
            None,
        )?;
        let version_str = version.to_string();
        let cfg_key = key.event_invoke_config(self, &version_str);
        let pol_key = key.policy(self, &version_str);
        let committed = self.transact(
            vec![
                self.versions
                    .delete(version_key, Some(row.cas(&row.record.revision_id))),
                self.event_invoke_configs.delete(cfg_key, None),
                self.policies.delete(pol_key, None),
                self.enqueue_cleanup(&intent)?,
            ],
            self.replace_parent(key, parent, &parent.record)?,
        )?;
        Ok(committed.then_some(intent))
    }

    pub(super) fn delete_alias_sync(&self, key: &FunctionKey, alias: &str) -> FunctionResult<()> {
        let alias_key = key.alias(self, alias);
        let cfg_key = key.event_invoke_config(self, alias);
        let pol_key = key.policy(self, alias);
        self.retry(|| {
            let parent = self.require_function(key)?;
            let committed = self.transact(
                vec![
                    self.aliases.delete(alias_key.clone(), None),
                    self.event_invoke_configs.delete(cfg_key.clone(), None),
                    self.policies.delete(pol_key.clone(), None),
                ],
                self.replace_parent(key, &parent, &parent.record)?,
            )?;
            Ok(committed.then_some(()))
        })
    }

    pub(super) fn delete_all(
        &self,
        key: &FunctionKey,
        parent: &Row<FunctionRecord>,
    ) -> FunctionResult<Option<CleanupIntent>> {
        let (mut actions, intent) = self.delete_plan(key, parent, DELETE_CHILD_CAPACITY)?;
        actions.push(self.enqueue_cleanup(&intent)?);
        let delete_parent = self.functions.delete(
            key.parent(self),
            Some(parent.cas(&parent.record.revision_id)),
        );
        Ok(self.transact(actions, delete_parent)?.then_some(intent))
    }

    pub(super) fn delete_plan(
        &self,
        key: &FunctionKey,
        parent: &Row<FunctionRecord>,
        capacity: usize,
    ) -> FunctionResult<(Vec<TransactWriteAction>, CleanupIntent)> {
        let versions = self.versions.page::<FunctionVersionRecord>(
            &self.client,
            &key.child_partition,
            None,
            capacity,
            |_| true,
        )?;
        let aliases = self.aliases.page::<AliasRecord>(
            &self.client,
            &key.child_partition,
            None,
            capacity - versions.items.len(),
            |_| true,
        )?;
        let configs = self.event_invoke_configs.page::<EventInvokeConfigRecord>(
            &self.client,
            &key.child_partition,
            None,
            capacity - versions.items.len() - aliases.items.len(),
            |_| true,
        )?;
        let policies = self.policies.page::<FunctionPolicyRecord>(
            &self.client,
            &key.child_partition,
            None,
            capacity - versions.items.len() - aliases.items.len() - configs.items.len(),
            |_| true,
        )?;
        if versions.has_more || aliases.has_more || configs.has_more || policies.has_more {
            // A series of independent deletes cannot fulfill the one-commit port contract.
            return Err(FunctionError::ResourceConflict(format!(
                "Delete published versions or aliases (or event invoke configs / policies) before deleting a function with more than {capacity} children"
            )));
        }

        let mut actions = Vec::with_capacity(
            versions.items.len()
                + aliases.items.len()
                + configs.items.len()
                + policies.items.len()
                + 1,
        );
        let mut deleted_blob_keys = vec![parent.record.code.blob_key.clone()];
        let mut deleted_versions = Vec::with_capacity(versions.items.len());
        for version in versions.items {
            deleted_versions.push(version.version);
            actions.push(
                self.versions
                    .delete(key.version(self, version.version), None),
            );
            deleted_blob_keys.push(version.code.blob_key);
        }
        for alias in aliases.items {
            actions.push(self.aliases.delete(key.alias(self, &alias.name), None));
        }
        for config in configs.items {
            actions.push(
                self.event_invoke_configs
                    .delete(key.event_invoke_config(self, &config.qualifier), None),
            );
        }
        for policy in policies.items {
            actions.push(
                self.policies
                    .delete(key.policy(self, &policy.qualifier), None),
            );
        }
        // Invocation rows are isolated under `{ns}/{name}/{instance_id}` and purged asynchronously
        // in bounded batches via the durable CleanupIntent so high-volume functions never exceed
        // MAX_TRANSACT_WRITE_ITEMS on DeleteFunction.
        let invocation_partition =
            invocation_pk(&key.namespace, &key.name, &parent.record.instance_id);
        let intent = key.cleanup_intent(
            deleted_blob_keys,
            deleted_versions,
            Some(parent.record.instance_id.clone()),
            Some(invocation_partition),
        )?;
        Ok((actions, intent))
    }
}
