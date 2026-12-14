use super::*;
use hyper::body::Body;

#[derive(Clone)]
pub(super) struct Plan {
    pub range: Option<String>,
    pub digest: Option<String>,
    length: Option<u64>,
    limit: u64,
    closing: bool,
}
impl Plan {
    pub fn new(
        config: &Config,
        headers: &http::HeaderMap,
        fields: &BTreeMap<String, String>,
        body: &Incoming,
        closing: bool,
    ) -> Result<Self> {
        let digest = fields
            .get("digest")
            .map(|digest| wire::digest(digest))
            .transpose()?;
        if headers.get_all("content-range").iter().count() > 1 {
            return Err(Error::new(
                416,
                "BLOB_UPLOAD_INVALID",
                "ambiguous upload range",
            ));
        }
        let range = headers
            .get("content-range")
            .map(|value| value.to_str().map(str::to_owned))
            .transpose()
            .map_err(|_| Error::new(416, "BLOB_UPLOAD_INVALID", "invalid upload range"))?;
        if headers.get_all("content-length").iter().count() > 1 {
            return Err(Error::new(400, "SIZE_INVALID", "ambiguous upload length"));
        }
        let length = headers
            .get("content-length")
            .map(|value| {
                value
                    .to_str()
                    .ok()
                    .filter(|value| {
                        !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit())
                    })
                    .and_then(|value| value.parse::<u64>().ok())
                    .ok_or_else(|| Error::new(400, "SIZE_INVALID", "invalid upload length"))
            })
            .transpose()?
            .or_else(|| body.size_hint().exact());
        let limit = if closing {
            config.max_blob_bytes
        } else {
            config.max_patch_bytes
        };
        if length.is_some_and(|length| length > limit) {
            return Err(Error::new(
                413,
                "SIZE_INVALID",
                "upload request exceeds configured limit",
            ));
        }
        Ok(Self {
            range,
            digest,
            length,
            limit,
            closing,
        })
    }
    pub fn check_start(&self, config: &Config) -> Result<()> {
        crate::upload::validate_start(self.range.as_deref(), self.length, config.max_blob_bytes)
    }
    pub fn check(
        &self,
        state: &State,
        repo: &str,
        id: &str,
        owner: &str,
    ) -> Result<(u64, u64, crate::upload::Upload)> {
        let (value, _) = crate::upload::get(state, repo, id, owner)?;
        let limit = self.check_value(state, &value, self.length)?;
        let durable_bytes =
            storage::quota_stripes::preflight_bytes(state, self.length.unwrap_or(limit))?;
        let occupied = durable_bytes.saturating_add(state.inflight_bytes());
        if self.length.is_some_and(|length| {
            length > 0
                && occupied
                    .checked_add(length)
                    .is_none_or(|used| used > state.config.max_spool_bytes)
        }) {
            return Err(Error::busy());
        }
        Ok((limit, durable_bytes, value))
    }
    pub fn check_value(
        &self,
        state: &State,
        value: &crate::upload::Upload,
        length: Option<u64>,
    ) -> Result<u64> {
        let limit = match value.phase.as_str() {
            "active" => {
                crate::upload::validate_append(
                    value,
                    self.range.as_deref(),
                    length,
                    state.config.max_blob_bytes,
                )?;
                if value.parts >= 4096 {
                    0
                } else {
                    self.limit.min(state.config.max_blob_bytes - value.bytes)
                }
            }
            "finalizing" if self.closing && self.digest.is_some() => 0,
            "complete" if self.closing && self.digest.is_some() && self.digest == value.digest => 0,
            _ => return Err(Error::unknown()),
        };
        if length.is_some_and(|length| length > limit) {
            return Err(if value.phase == "active" {
                Error::new(
                    413,
                    "SIZE_INVALID",
                    "upload exceeds configured blob/part limit",
                )
            } else {
                Error::unknown()
            });
        }
        Ok(limit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{server::test_state, upload};

    #[test]
    fn admission_uses_one_read_per_check_and_enforces_both_limits() {
        let mut state = test_state();
        state.objects = Arc::new(contracts::test_support::MemObjects::new());
        state.config.max_uploads = 1;
        state.config.max_spool_bytes = 64;
        let state = Arc::new(state);
        let repo = "team/admission";
        let owner = "writer";
        let id = upload::create(&state, repo, owner).unwrap().binding.id;
        let mut plan = Plan {
            range: None,
            digest: None,
            length: Some(64),
            limit: 64,
            closing: false,
        };
        plan.check(&state, repo, &id, owner).unwrap();
        // A second snapshot could already see another stream's new revision.
        assert_eq!(state.tables.quota_reads.load(Ordering::Relaxed), 2);
        assert_eq!(
            upload::create(&state, repo, owner).err().unwrap().status,
            429
        );
        // The first byte takes a two-byte grant. Its unspent byte must
        // remain available to a body that exactly fills the spool.
        let (value, rev) = upload::get(&state, repo, &id, owner).unwrap();
        upload::append_inline(&state, &id, value, rev, b"x", false).unwrap();
        plan.length = Some(63);
        let (_, charged, _) = plan.check(&state, repo, &id, owner).unwrap();
        assert_eq!(charged, 1);
        state.try_reserve_inflight(1, 64).unwrap();
        assert_eq!(
            plan.check(&state, repo, &id, owner).err().unwrap().status,
            429
        );
        plan.length = Some(62);
        plan.check(&state, repo, &id, owner).unwrap();
        state.release_inflight(1);
        upload::cancel(&state, repo, &id, owner).unwrap();
        assert_eq!(state.durable_spool_counters().unwrap(), (0, 0));
    }
}
