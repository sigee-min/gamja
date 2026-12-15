#![forbid(unsafe_code)]

//! Alias rows and the `by_target` local secondary index that serves target-filtered listing
//! and the version-delete reference check without reading unrelated aliases.

use contracts::table::{
    AttributeValue, Item, TableKey,
    platform_specs::{
        FUNCTION_ALIAS_BY_TARGET_INDEX, FUNCTION_ALIAS_TARGET_KEY_ATTR, function_alias_target_key,
        function_alias_target_range,
    },
};

use super::metadata::{FunctionKey, PlatformFunctionMetadataStore};
use crate::{
    FunctionResult,
    ports::Page,
    record::{AliasRecord, VersionRef},
};

impl PlatformFunctionMetadataStore {
    /// Encodes an alias row with its `by_target` sort key; the table engine maintains the
    /// index entry in the same write transaction as the row.
    pub(super) fn alias_item(&self, key: TableKey, record: &AliasRecord) -> FunctionResult<Item> {
        let mut item = self.aliases.item(key, record, &record.revision_id)?;
        item.insert(
            FUNCTION_ALIAS_TARGET_KEY_ATTR.into(),
            AttributeValue::S(function_alias_target_key(
                &record.target.to_string(),
                &record.name,
            )),
        );
        Ok(item)
    }

    /// Lists aliases of one function that point at `target`, ordered by alias name and
    /// resuming strictly after `marker`. Reads only the index range of `target`.
    pub(super) fn aliases_by_target(
        &self,
        key: &FunctionKey,
        target: VersionRef,
        marker: Option<&str>,
        max_items: usize,
    ) -> FunctionResult<Page<AliasRecord>> {
        let (low, high) = function_alias_target_range(&target.to_string(), marker.unwrap_or(""));
        self.aliases.page_index_range(
            &self.client,
            FUNCTION_ALIAS_BY_TARGET_INDEX,
            &key.child_partition,
            (FUNCTION_ALIAS_TARGET_KEY_ATTR, low, high),
            max_items,
            |alias: &AliasRecord| marker == Some(alias.name.as_str()),
        )
    }
}
