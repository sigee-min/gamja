#![forbid(unsafe_code)]
//! IAM-scoped User Space Table & Vector operations for `gamja-console`.

mod catalog;
mod items;

pub use crate::user_table_codec::CreateUserTableRequest;
pub use catalog::{create_user_table, delete_user_table, list_all_tables};
pub use items::{
    delete_table_item, put_table_item, query_table_items, resolve_table_branch_context,
    update_table_item,
};

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Clone, Debug, Serialize)]
pub struct UserTablesResponse {
    pub tables: Vec<crate::table_view::TableOverviewView>,
    pub can_create: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TableItemsQueryRequest {
    pub mode: String,
    #[serde(default)]
    pub pk: Option<String>,
    #[serde(default)]
    pub sk: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub branch_name: Option<String>,
    #[serde(default)]
    pub as_of_ms: Option<u64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct TableItemsResponse {
    pub items: Vec<Value>,
    pub count: usize,
    pub next_cursor: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PutUserTableItemRequest {
    pub item: Value,
    #[serde(default)]
    pub branch_name: Option<String>,
    #[serde(default)]
    pub as_of_ms: Option<u64>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateUserTableItemRequest {
    pub key: Value,
    pub set: Value,
    pub remove: Vec<String>,
    #[serde(default)]
    pub branch_name: Option<String>,
    #[serde(default)]
    pub as_of_ms: Option<u64>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteUserTableItemRequest {
    pub key: Value,
    #[serde(default)]
    pub branch_name: Option<String>,
    #[serde(default)]
    pub as_of_ms: Option<u64>,
}

/// Canonical IAM resource ARN for a user-space table.
pub fn table_arn(table_name: &str) -> String {
    contracts::authz::Arn::table("us-east-1", "root", table_name).to_gamja_arn()
}

/// Map a table operation keyword to its canonical `ACTION_CATALOG` IAM action.
pub const fn table_iam_action(action: &str) -> &'static str {
    let bytes = action.as_bytes();
    match bytes {
        b"create" => "tables-console:Create",
        b"delete" => "tables-console:Delete",
        b"get" | b"describe" => "tables-console:Describe",
        b"query" | b"scan" => "tables-console:Query",
        b"hybrid_search" => "gamjavector:HybridSearch",
        b"multivec_search" => "gamjavector:MultiVectorSearch",
        _ => "tables-console:Write",
    }
}
