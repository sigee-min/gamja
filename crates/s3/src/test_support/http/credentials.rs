use super::*;
use crate::PersistentState;
use model::time::now_secs;
use std::sync::{
    Mutex,
    atomic::{AtomicBool, Ordering},
};
pub const TOKEN: &str = "issued+/=session-token";
pub const RENEWED: &str = "renewed-access";
pub const RENEWED_SECRET: &str = "renewed-secret";
pub const RENEWED_TOKEN: &str = "renewed-token";

#[derive(Default)]
pub struct Provider {
    pub expired: AtomicBool,
    pub revoked: AtomicBool,
    pub denied: Mutex<Option<String>>,
}

#[async_trait::async_trait]
impl crate::CredentialProvider for Provider {
    async fn lookup(&self, access: &str) -> Result<Option<crate::SigningCredential>> {
        if self.revoked.load(Ordering::SeqCst) {
            return Ok(None);
        }
        let (sk, tok) = match access {
            ACCESS => (SECRET, TOKEN),
            RENEWED => (RENEWED_SECRET, RENEWED_TOKEN),
            _ => return Ok(None),
        };
        let exp = if self.expired.load(Ordering::SeqCst) {
            1
        } else {
            now_secs() + 60
        };
        Ok(Some(crate::SigningCredential {
            secret_key: sk.into(),
            session_token: Some(tok.into()),
            expires_at: Some(exp),
            principal: "oidc:stable-test-principal".into(),
        }))
    }
    async fn authorize(&self, ak: &str, tok: Option<&str>, act: &str, res: &str) -> Result<bool> {
        let want = match ak {
            ACCESS => TOKEN,
            RENEWED => RENEWED_TOKEN,
            _ => return Ok(false),
        };
        if tok != Some(want)
            || self.revoked.load(Ordering::SeqCst)
            || self.expired.load(Ordering::SeqCst)
            || self.denied.lock().unwrap().as_deref() == Some(act)
        {
            return Ok(false);
        }
        let s3 = contracts::authz::parse_s3_arn(res).ok();
        let in_b = s3.as_ref().is_some_and(|s3| s3.bucket == "test-bucket");
        let priv_get = act == "s3:GetObject"
            && s3
                .as_ref()
                .and_then(|s3| s3.key.as_deref())
                .is_some_and(|k| k.starts_with("private/"));
        Ok((act == "s3:ListAllMyBuckets" && res == "*") || (in_b && !priv_get))
    }
}

pub async fn start(
    store: Arc<dyn ObjectService>,
    _path: &Path,
    prov: Arc<Provider>,
    pers: PersistentState,
) -> Running {
    let mut cfg = Config::new(
        pers,
        StaticDirectory::new([
            ("test-bucket", DatasetId(1)),
            ("hidden-bucket", DatasetId(2)),
        ]),
    );
    cfg.security.credential_provider = Some(prov);
    (cfg.limits.max_object_bytes, cfg.limits.max_spool_bytes) = (8 << 20, 64 << 20);
    cfg.limits.request_timeout = Duration::from_secs(10);
    Running::serve_config(store, cfg).await
}
