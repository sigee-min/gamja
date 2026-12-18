#![allow(clippy::unwrap_used, clippy::expect_used)]

pub mod oidc;
pub use oidc::{
    MockOidcIdp, MockOidcIdpBuilder, OidcSigningKey, ec_keypair, ed25519_keypair, sign_ec,
    sign_eddsa, sign_rs256,
};

#[cfg(test)]
pub(crate) use internal::{CountingMemTable, loopback_cfg, mem_tables, signed_sts_headers};

#[cfg(test)]
mod internal {
    use crate::{
        Config,
        sigv4::{SigV4Credentials, sha256_hex, sign_v4},
    };
    use contracts::{
        table::PlatformTableClient,
        test_support::{HookedTable, MemTable},
    };
    use http::{HeaderMap, HeaderValue};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    #[derive(Default)]
    pub(crate) struct CountingMemTable {
        pub inner: Arc<MemTable>,
        pub get_calls: AtomicUsize,
        pub batch_get_calls: AtomicUsize,
        pub query_calls: AtomicUsize,
        pub scan_calls: AtomicUsize,
        pub last_query_projection: parking_lot::Mutex<Option<String>>,
        pub get_item_keys: parking_lot::Mutex<Vec<String>>,
    }

    impl CountingMemTable {
        pub fn table_port(self: &Arc<Self>) -> HookedTable {
            let s_get = Arc::clone(self);
            let s_query = Arc::clone(self);
            let s_bg = Arc::clone(self);
            let s_snap = Arc::clone(self);
            HookedTable::new(self.inner.clone())
                .on_get(move |port, req| {
                    s_get.get_calls.fetch_add(1, Ordering::AcqRel);
                    s_get.get_item_keys.lock().push(format!("{:?}", req.key));
                    port.get_item(req)
                })
                .on_query(move |port, req| {
                    s_query.query_calls.fetch_add(1, Ordering::AcqRel);
                    *s_query.last_query_projection.lock() = req.projection_expr.clone();
                    port.query(req)
                })
                .on_batch_get(move |port, req| {
                    s_bg.batch_get_calls.fetch_add(1, Ordering::AcqRel);
                    port.batch_get(req)
                })
                .on_batch_get_snapshot(move |port, entry| {
                    s_snap.batch_get_calls.fetch_add(1, Ordering::AcqRel);
                    port.batch_get_snapshot(entry)
                })
        }

        pub fn into_client(self: &Arc<Self>) -> PlatformTableClient {
            self.table_port().platform_client(Arc::clone(&self.inner))
        }

        pub fn read_calls(&self) -> usize {
            self.get_calls.load(Ordering::Acquire) + self.batch_get_calls.load(Ordering::Acquire)
        }

        pub fn get_calls(&self) -> usize {
            self.get_calls.load(Ordering::Acquire)
        }

        pub fn reset_read_counts(&self) {
            self.get_calls.store(0, Ordering::Release);
            self.batch_get_calls.store(0, Ordering::Release);
            self.get_item_keys.lock().clear();
        }

        pub fn get_calls_matching(&self, needle: &str) -> usize {
            self.get_item_keys
                .lock()
                .iter()
                .filter(|key| key.contains(needle))
                .count()
        }

        pub fn last_query_projection(&self) -> Option<String> {
            self.last_query_projection.lock().clone()
        }
    }

    pub(crate) fn mem_tables() -> PlatformTableClient {
        PlatformTableClient::from_unified(Arc::new(MemTable::new()))
    }

    pub(crate) fn loopback_cfg() -> Config {
        let mut cfg = Config::new("http://127.0.0.1:39001").unwrap();
        cfg.network.allow_insecure_loopback = true;
        cfg
    }

    pub(crate) fn signed_sts_headers(
        ak: &str,
        sk: &str,
        token: Option<&str>,
        body: &[u8],
    ) -> HeaderMap {
        let amz_date = model::time::format_amz_date_utc(model::time::now_secs());
        let payload_hash = sha256_hex(body);
        let mut pairs = vec![
            ("host", "127.0.0.1:8000"),
            (
                contracts::headers::amz::CONTENT_SHA256,
                payload_hash.as_str(),
            ),
            (contracts::headers::amz::DATE, amz_date.as_str()),
        ];
        if let Some(tok) = token {
            pairs.push((contracts::headers::amz::SECURITY_TOKEN, tok));
        }
        let auth = sign_v4(
            SigV4Credentials {
                access_key: ak,
                secret_key: sk,
                region: "us-east-1",
                service: "sts",
            },
            "POST",
            "/sts",
            "",
            &pairs,
            &amz_date,
            &payload_hash,
        );
        let mut map = HeaderMap::new();
        for (k, v) in pairs {
            map.insert(
                http::header::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        map.insert("authorization", HeaderValue::from_str(&auth).unwrap());
        map
    }
}
