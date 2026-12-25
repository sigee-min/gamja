//! `_gamja.auth.denials` platform-table persistence store keyed by `(account, request_id)`.

use contracts::table::{
    AttributeValue, GetItemReq, Item, KeyCondition, KeyScalar, PlatformTableClient, PutItemReq,
    QueryReq, ReturnValues, TableKey,
    denial::{
        ATTR_ACCOUNT, ATTR_ACTION, ATTR_AT_MS, ATTR_PRINCIPAL_ARN, ATTR_TTL, AccessDenialRecord,
        MAX_DENIAL_PAGE_BYTES, decode_item, item_owner_id, req_str, req_u64, validate_request_id,
    },
    platform_specs::{auth_denials_insert_condition, auth_denials_spec},
};
use model::{
    Error, Result,
    time::{Clock, SystemClock},
};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, sync::Arc};

/// Default page size returned by `ListAccessDenials`.
pub const DEFAULT_DENIAL_PAGE_LIMIT: usize = 50;
/// Maximum page size accepted by `ListAccessDenials`.
pub const MAX_DENIAL_PAGE_LIMIT: usize = 200;
/// Bounded maximum number of underlying partition pages scanned per `ListAccessDenials` call.
const MAX_QUERY_SCAN_PAGES: usize = 16;
// Reserve space for the JSON envelope and the fixed-size sealed continuation token.
const MAX_PAGE_ITEMS_BYTES: usize = MAX_DENIAL_PAGE_BYTES - 256;

/// Filter and pagination parameters for `ListAccessDenials`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ListDenialsQuery {
    /// Restrict even account-wide readers to their canonical owner identity.
    pub own_only: bool,
    pub principal_arn: Option<String>,
    pub action: Option<String>,
    pub since_ms: Option<u64>,
    pub page: Option<String>,
    pub limit: Option<usize>,
}

/// Paginated response returned by `ListAccessDenials`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessDenialPage {
    pub items: Vec<AccessDenialRecord>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_page: Option<String>,
}

/// Port implemented by durable denial-record storage backends consumed by [`super::DenialWriter`].
pub trait DenialStoragePort: Send + Sync {
    fn put_denial(&self, record: &AccessDenialRecord) -> Result<()>;
}

/// Platform-table store over `_gamja.auth.denials` (`pk = account`, `sk = request_id`, `ttl`).
#[derive(Clone)]
pub struct AccessDenialStore {
    tables: PlatformTableClient,
    clock: Arc<dyn Clock>,
}

impl AccessDenialStore {
    pub fn new(tables: PlatformTableClient) -> Self {
        Self::with_clock(tables, Arc::new(SystemClock))
    }

    pub fn with_clock(tables: PlatformTableClient, clock: Arc<dyn Clock>) -> Self {
        Self { tables, clock }
    }

    pub fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }

    /// Persist a single access-denial record into `_gamja.auth.denials`.
    pub fn put_denial(&self, record: &AccessDenialRecord) -> Result<()> {
        let table_id = self.tables.ensure_table(&auth_denials_spec())?;
        self.tables.tables().put_item(&PutItemReq {
            table_id,
            item: record.encode_item()?,
            condition: Some(auth_denials_insert_condition()),
            return_values: ReturnValues::None,
        })?;
        Ok(())
    }

    /// Fetch a non-expired access denial by `(account, request_id)`.
    pub(crate) fn get_denial(
        &self,
        account: &str,
        request_id: &str,
        authorize: impl FnOnce(Option<&str>) -> Result<()>,
    ) -> Result<Option<AccessDenialRecord>> {
        let Some(table_id) = self.tables.ensure_or_resolve(&auth_denials_spec())? else {
            return Ok(None);
        };
        let resp = self.tables.tables().get_item(&GetItemReq {
            table_id,
            key: TableKey {
                pk: KeyScalar::String(account.to_owned()),
                sk: Some(KeyScalar::String(request_id.to_owned())),
            },
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: false,
        })?;
        let Some(item) = resp.item else {
            return Ok(None);
        };
        if req_u64(&item, ATTR_TTL)? <= self.clock.now_secs() {
            return Ok(None);
        }
        authorize(item_owner_id(&item))?;
        decode_item(&item).map(Some)
    }

    /// List non-expired access denials for `account`, newest `request_id` first, with bounded scan work.
    pub(crate) fn list_denials(
        &self,
        account: &str,
        query: &ListDenialsQuery,
        required_owner: Option<&str>,
        filter_record: impl Fn(AccessDenialRecord) -> Result<AccessDenialRecord>,
    ) -> Result<AccessDenialPage> {
        if let Some(ref cursor) = query.page {
            validate_request_id(cursor)?;
        }
        let limit = query
            .limit
            .unwrap_or(DEFAULT_DENIAL_PAGE_LIMIT)
            .clamp(1, MAX_DENIAL_PAGE_LIMIT);
        let Some(table_id) = self.tables.ensure_or_resolve(&auth_denials_spec())? else {
            return Ok(AccessDenialPage {
                items: Vec::new(),
                next_page: None,
            });
        };
        let now_secs = self.clock.now_secs();
        let mut exclusive_start_key = query.page.as_ref().map(|cursor| TableKey {
            pk: KeyScalar::String(account.to_owned()),
            sk: Some(KeyScalar::String(cursor.clone())),
        });

        let mut items: Vec<AccessDenialRecord> = Vec::with_capacity(limit);
        let mut items_bytes = 0;
        let mut next_page = None;
        for _ in 0..MAX_QUERY_SCAN_PAGES {
            let resp = self.tables.tables().query(&QueryReq {
                table_id,
                index_name: None,
                key_condition: KeyCondition {
                    expression: format!("{ATTR_ACCOUNT} = :pk"),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::from([(
                        ":pk".to_owned(),
                        AttributeValue::S(account.to_owned()),
                    )]),
                },
                filter: None,
                selection: Default::default(),
                expr_attr_names: BTreeMap::new(),
                scan_index_forward: false,
                limit,
                exclusive_start_key: exclusive_start_key.take(),
                consistent_read: false,
            })?;
            let batch_len = resp.items.len();
            let mut stopped_early = false;
            for (idx, item) in resp.items.into_iter().enumerate() {
                if required_owner.is_some_and(|id| item_owner_id(&item) != Some(id))
                    || req_u64(&item, ATTR_TTL)? <= now_secs
                    || !matches_query(&item, query)?
                {
                    continue;
                }
                let record = filter_record(decode_item(&item)?)?;
                let row_bytes = serde_json::to_vec(&record).map_err(Error::backend)?.len() + 1;
                if items_bytes + row_bytes > MAX_PAGE_ITEMS_BYTES {
                    let last = items.last().ok_or_else(|| {
                        Error::ResourceExhausted(
                            "denial record exceeds list response budget".into(),
                        )
                    })?;
                    return Ok(AccessDenialPage {
                        next_page: Some(last.request_id.clone()),
                        items,
                    });
                }
                items_bytes += row_bytes;
                let cursor_id = record.request_id.clone();
                items.push(record);
                if items.len() >= limit {
                    let has_more_in_batch = idx + 1 < batch_len;
                    if has_more_in_batch || resp.last_evaluated_key.is_some() {
                        next_page = Some(cursor_id);
                    }
                    stopped_early = true;
                    break;
                }
            }
            if stopped_early {
                break;
            }
            let Some(last_key) = resp.last_evaluated_key else {
                break;
            };
            exclusive_start_key = Some(last_key);
        }

        if next_page.is_none()
            && let Some(TableKey {
                sk: Some(KeyScalar::String(cursor)),
                ..
            }) = exclusive_start_key
        {
            next_page = Some(cursor);
        }

        Ok(AccessDenialPage { items, next_page })
    }
}

impl DenialStoragePort for AccessDenialStore {
    fn put_denial(&self, record: &AccessDenialRecord) -> Result<()> {
        Self::put_denial(self, record)
    }
}

fn matches_query(item: &Item, query: &ListDenialsQuery) -> Result<bool> {
    if let Some(ref principal_arn) = query.principal_arn
        && req_str(item, ATTR_PRINCIPAL_ARN)? != principal_arn.as_str()
    {
        return Ok(false);
    }
    if let Some(ref action) = query.action
        && !req_str(item, ATTR_ACTION)?.eq_ignore_ascii_case(action)
    {
        return Ok(false);
    }
    if let Some(since_ms) = query.since_ms
        && req_u64(item, ATTR_AT_MS)? < since_ms
    {
        return Ok(false);
    }
    Ok(true)
}
