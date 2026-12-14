//! Strongly consistent reads scoped to the current function generation.
use super::{
    FunctionKey, FunctionResult, GetInvocationRequest, InvocationSummary, ListInvocationsRequest,
    ListInvocationsResponse, PK_ATTR, PlatformFunctionMetadataStore, SK_ATTR, decode_record,
    invocation_pk, invocation_sk, service_error,
};
use crate::FunctionError;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use contracts::table::{AttributeValue, GetItemReq, KeyCondition, KeyScalar, QueryReq, TableKey};
use serde::{Deserialize, Serialize};

const ROW_BUDGET: usize = 1000;
const MAX_PAGE_SIZE: usize = 100;
// The persisted key orders epoch milliseconds as 13 decimal digits.
const TIMESTAMP_CEILING: u64 = 10_000_000_000_000;

#[cfg(test)]
mod tests;

#[derive(Serialize, Deserialize)]
struct Cursor {
    instance: String,
    sk: String,
    digest: String,
}

fn invalid_page() -> FunctionError {
    FunctionError::invalid("Invalid invocation page")
}

fn key(pk: &str, sk: String) -> TableKey {
    TableKey {
        pk: KeyScalar::String(pk.into()),
        sk: Some(KeyScalar::String(sk)),
    }
}

impl Cursor {
    fn resume(token: &str, instance: &str, digest: &str) -> FunctionResult<String> {
        if token.len() > 4096 {
            return Err(invalid_page());
        }
        let bytes = URL_SAFE_NO_PAD.decode(token).map_err(|_| invalid_page())?;
        let cursor: Self = serde_json::from_slice(&bytes).map_err(|_| invalid_page())?;
        if cursor.instance != instance
            || cursor.digest != digest
            || cursor.sk.len() > contracts::table::MAX_SORT_KEY_BYTES
            || !cursor.sk.contains('#')
        {
            return Err(invalid_page());
        }
        Ok(cursor.sk)
    }

    fn encode(self) -> FunctionResult<String> {
        Ok(URL_SAFE_NO_PAD.encode(serde_json::to_vec(&self).map_err(service_error)?))
    }
}

impl PlatformFunctionMetadataStore {
    pub(super) fn get_invocation_blocking(
        &self,
        ns: &str,
        req: GetInvocationRequest,
    ) -> FunctionResult<InvocationSummary> {
        let parent = self.require_function(&FunctionKey::new(ns, &req.function))?;
        let pk = invocation_pk(ns, &req.function, &parent.record.instance_id);
        let item = self
            .client
            .tables()
            .get_item(&GetItemReq {
                table_id: self.invocations.id,
                key: key(&pk, invocation_sk(req.started_ms, &req.request_id)),
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: Default::default(),
            })
            .map_err(service_error)?
            .item;
        item.as_ref()
            .map(decode_record)
            .transpose()?
            .filter(|r| r.ttl > model::time::now_secs())
            .map(InvocationSummary::from)
            .ok_or_else(|| {
                FunctionError::InvocationNotFound(format!(
                    "Invocation {} does not exist",
                    req.request_id
                ))
            })
    }

    pub(super) fn list_invocations_blocking(
        &self,
        ns: &str,
        req: ListInvocationsRequest,
    ) -> FunctionResult<ListInvocationsResponse> {
        let size = req.page_size.unwrap_or(50);
        if !(1..=MAX_PAGE_SIZE).contains(&size) {
            return Err(FunctionError::invalid(
                "page_size must be between 1 and 100",
            ));
        }
        let filters =
            serde_json::to_vec(&(ns, &req.function, req.since_ms, req.until_ms, req.status))
                .map_err(service_error)?;
        let digest = crate::invocations::payload_digest(&filters);
        let instance = self
            .require_function(&FunctionKey::new(ns, &req.function))
            .map_err(|err| match err {
                FunctionError::ResourceNotFound(_) if req.page.is_some() => invalid_page(),
                other => other,
            })?
            .record
            .instance_id;
        // Never accept a partition from the continuation, even when filters match.
        let pk = invocation_pk(ns, &req.function, &instance);
        let start = req
            .page
            .as_deref()
            .map(|token| Cursor::resume(token, &instance, &digest))
            .transpose()?;
        let since = req.since_ms.unwrap_or_default();
        if since >= TIMESTAMP_CEILING || req.until_ms.is_some_and(|end| end <= since) {
            return Ok(ListInvocationsResponse::default());
        }
        // An unadorned timestamp sorts before every timestamp#request_id at
        // that millisecond, making BETWEEN's inclusive upper bound exclusive.
        // A colon sorts immediately after the last decimal digit.
        let upper = req
            .until_ms
            .filter(|ms| *ms < TIMESTAMP_CEILING)
            .map_or_else(|| ":".to_owned(), |ms| format!("{ms:013}"));
        let mut query = QueryReq {
            table_id: self.invocations.id,
            index_name: None,
            key_condition: KeyCondition {
                expression: "#pk = :pk AND #sk BETWEEN :lo AND :hi".into(),
                expr_attr_names: [
                    ("#pk".into(), PK_ATTR.into()),
                    ("#sk".into(), SK_ATTR.into()),
                ]
                .into(),
                expr_attr_values: [
                    (":pk".into(), AttributeValue::S(pk.clone())),
                    (":lo".into(), AttributeValue::S(invocation_sk(since, ""))),
                    (":hi".into(), AttributeValue::S(upper)),
                ]
                .into(),
            },
            filter: None,
            projection_expr: None,
            expr_attr_names: Default::default(),
            scan_index_forward: false,
            consistent_read: true,
            limit: size,
            exclusive_start_key: start.map(|sk| key(&pk, sk)),
        };
        let mut out = ListInvocationsResponse::default();
        let mut remaining = ROW_BUDGET;
        let now = model::time::now_secs();
        loop {
            let page = self.client.tables().query(&query).map_err(service_error)?;
            remaining = remaining.saturating_sub(page.scanned_count.max(page.items.len()));
            for (index, item) in page.items.iter().enumerate() {
                let record = decode_record(item)?;
                if record.ttl > now && req.status.is_none_or(|status| status == record.status) {
                    out.invocations.push(record.into());
                    if out.invocations.len() == size && index + 1 < page.items.len() {
                        // Resume at the last returned row, not the end of a prefetched batch.
                        let Some(AttributeValue::S(sk)) = item.get(SK_ATTR) else {
                            return Err(service_error("missing invocation sort key"));
                        };
                        out.next_page = Some(
                            Cursor {
                                instance,
                                sk: sk.clone(),
                                digest,
                            }
                            .encode()?,
                        );
                        return Ok(out);
                    }
                }
            }
            let Some(last) = page.last_evaluated_key else {
                break;
            };
            if out.invocations.len() == size || remaining == 0 {
                let Some(KeyScalar::String(sk)) = last.sk else {
                    return Err(service_error("missing invocation sort key"));
                };
                out.next_page = Some(
                    Cursor {
                        instance,
                        sk,
                        digest,
                    }
                    .encode()?,
                );
                break;
            }
            if page.scanned_count == 0 || query.exclusive_start_key.as_ref() == Some(&last) {
                return Err(service_error("invocation query made no progress"));
            }
            query.exclusive_start_key = Some(last);
            // Keep sparse filters bounded to ten additional table calls even for page_size=1.
            query.limit = remaining.min(MAX_PAGE_SIZE);
        }
        Ok(out)
    }
}
