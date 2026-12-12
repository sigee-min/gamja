use super::{
    IdpDirectoryStore, SCIM_SCHEMA_LIST,
    http::{parse_scim_eq_filter, scim_json},
};
use crate::Authority;
use bytes::Bytes;
use http_body_util::Full;
use hyper::Response;
use model::{Error, Result};
use serde::Serialize;
use serde_json::Value;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ListResponse {
    schemas: [&'static str; 1],
    total_results: usize,
    start_index: usize,
    items_per_page: usize,
    #[serde(rename = "Resources")]
    resources: Vec<Value>,
}

pub(super) const MAX_RESULTS: usize = 128;

pub(super) struct Page<T> {
    start: usize,
    count: usize,
    filter: Option<(String, String)>,
    total: usize,
    records: Vec<T>,
}

impl<T> Page<T> {
    fn parse(query: &str) -> Result<Self> {
        let params = crate::http::form(query.as_bytes())?;
        let number = |key: &str, default: usize, minimum: usize| -> Result<usize> {
            let Some(raw) = params.get(key) else {
                return Ok(default);
            };
            let invalid = || Error::InvalidArgument("invalid SCIM pagination parameter".into());
            let value = raw.parse::<i64>().map_err(|_| invalid())?;
            Ok(usize::try_from(value.max(0))
                .map_err(|_| invalid())?
                .max(minimum))
        };
        let start = number("startIndex", 1, 1)?;
        let count = number("count", MAX_RESULTS, 0)?.min(MAX_RESULTS);
        let filter = params
            .get("filter")
            .and_then(|f| parse_scim_eq_filter(f))
            .map(|(field, value)| (field.to_owned(), value.to_owned()));
        Ok(Self {
            start,
            count,
            filter,
            total: 0,
            records: Vec::new(),
        })
    }

    pub(super) fn extend(&mut self, batch: Vec<T>, matches: impl Fn(&T, &str, &str) -> bool) {
        for record in batch {
            if self
                .filter
                .as_ref()
                .is_some_and(|(field, value)| !matches(&record, field, value))
            {
                continue;
            }
            // Compare one-based ranks directly, avoiding offset + count overflow.
            self.total += 1;
            if self.total >= self.start && self.records.len() < self.count {
                self.records.push(record);
            }
        }
    }

    pub(super) fn records(&self) -> &[T] {
        &self.records
    }
}

impl Authority {
    pub(super) async fn scim_list<T: Send + 'static>(
        &self,
        query: &str,
        collect: impl FnOnce(&IdpDirectoryStore, &mut Page<T>) -> Result<Vec<Value>> + Send + 'static,
    ) -> Result<Response<Full<Bytes>>> {
        let mut page = Page::parse(query)?;
        let store = self.idp_directory.clone();
        tokio::task::spawn_blocking(move || {
            let resources = collect(&store, &mut page)?;
            scim_json(
                200,
                &ListResponse {
                    schemas: [SCIM_SCHEMA_LIST],
                    total_results: page.total,
                    start_index: page.start,
                    items_per_page: resources.len(),
                    resources,
                },
            )
        })
        .await
        .map_err(|_| Error::ResourceExhausted("idp directory worker failed".into()))?
    }
}
