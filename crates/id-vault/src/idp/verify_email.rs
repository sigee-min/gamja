//! Rate-limited 6-digit OTP + magic-link email verification (`15m` TTL, `<= 5` tries).

use crate::{
    audit::{AuditInput, AuditLog},
    idp::{
        directory::{DirectoryService, PK_USER_PREFIX, check_row, meta_key},
        domain::{canonicalize_email, is_email_allowed},
        mail::{MailMessage, MailSender, load_email_settings, send_with_settings},
    },
    tables::{VaultStore, encode_json_item, set_ttl},
};
use contracts::table::{AttributeValue, TransactWriteAction, TransactWriteReq};
use model::{
    Error, Result,
    cache::{DEFAULT_SHARDS, TtlCache},
    crypto::ct_eq_32,
    time::{now_ms, now_secs},
};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::{
    hash::{BuildHasher, RandomState},
    sync::Arc,
    time::{Duration, Instant},
};

const VERIFICATION_TTL_SECS: u64 = 15 * 60;
const MAX_VERIFY_ATTEMPTS: u32 = 5;
const MAX_INVALID_ATTEMPT_CAS_RETRIES: usize = 8;
const RATE_LIMIT_CAP: usize = 4096;
const RATE_LIMIT_WINDOW: Duration = Duration::from_secs(60);
const MAX_SENDS_PER_WINDOW: u32 = 5;
const PK_EMAIL_VER_PREFIX: &str = "EMAIL_VERIFY#";
const SK_META: &str = "META";

#[derive(Clone, Debug, Serialize, Deserialize)]
struct StoredEmailVerification {
    tenant: String,
    user_id: String,
    target_email: String,
    otp_salted_hash: [u8; 32],
    magic_salted_hash: [u8; 32],
    salt: [u8; 16],
    attempts: u32,
    expires_at_sec: u64,
    consumed: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SendVerificationReq {
    pub tenant: String,
    pub user_id: String,
    #[serde(default)]
    pub email: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct SendVerificationResp {
    pub sent_to: String,
    pub expires_in_secs: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub debug_otp: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct VerifyEmailReq {
    pub tenant: String,
    pub user_id: String,
    #[serde(default)]
    pub otp: Option<String>,
    #[serde(default)]
    pub magic_token: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct VerifyEmailResp {
    pub verified: bool,
    pub email: String,
    pub email_verified_at_ms: u64,
}

fn salted_hash(salt: &[u8; 16], secret: &str) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"gamja-id-email-verify-v1");
    h.update(salt);
    h.update(secret.as_bytes());
    *h.finalize().as_bytes()
}

struct SendLimits {
    hash: RandomState,
    shards: [Mutex<TtlCache<String, u32>>; DEFAULT_SHARDS],
}

impl SendLimits {
    fn new() -> Self {
        Self {
            hash: RandomState::new(),
            shards: std::array::from_fn(|_| {
                Mutex::new(TtlCache::new(
                    RATE_LIMIT_CAP / DEFAULT_SHARDS,
                    RATE_LIMIT_WINDOW,
                ))
            }),
        }
    }

    fn admit(&self, key: &str, now: impl FnOnce() -> Instant) -> Result<()> {
        let index = self.hash.hash_one(key) as usize % self.shards.len();
        let mut shard = self.shards[index].lock();
        // Sample monotonic time after locking. Only accepted sends refresh the window.
        let now = now();
        let count = shard.get_at(key, now).copied().unwrap_or(0);
        if count >= MAX_SENDS_PER_WINDOW {
            return Err(Error::ResourceExhausted(
                "email verification rate limit exceeded".into(),
            ));
        }
        shard.insert_with_ttl_at(key.to_owned(), count + 1, RATE_LIMIT_WINDOW, now);
        Ok(())
    }
}

pub struct EmailVerifier {
    store: VaultStore,
    dir: DirectoryService,
    audit: Arc<AuditLog>,
    issuer: String,
    rate_limits: SendLimits,
    override_sender: Option<Arc<dyn MailSender>>,
}

impl EmailVerifier {
    pub fn new(
        store: VaultStore,
        dir: DirectoryService,
        audit: Arc<AuditLog>,
        issuer: String,
        override_sender: Option<Arc<dyn MailSender>>,
    ) -> Self {
        Self {
            store,
            dir,
            audit,
            issuer,
            rate_limits: SendLimits::new(),
            override_sender,
        }
    }

    fn check_rate_limit(&self, key: &str) -> Result<()> {
        self.rate_limits.admit(key, Instant::now)
    }

    pub async fn send_verification(
        &self,
        keys: &crate::crypto::KeyHierarchy,
        req: &SendVerificationReq,
        source_ip: std::net::IpAddr,
    ) -> Result<SendVerificationResp> {
        let (user, user_raw) = self.dir.user_snapshot(&req.tenant, &req.user_id)?;
        let raw_email = req.email.as_deref().unwrap_or(&user.email);
        let (target_email, _) = canonicalize_email(raw_email)?;

        // Gate 1: Enforce tenant allowed_email_domains BEFORE consuming mail quota.
        let tenant = self.dir.get_or_default_tenant(&req.tenant)?;
        if !is_email_allowed(&target_email, &tenant.email_policy.allowed_email_domains)? {
            return Err(Error::Unauthorized);
        }

        self.check_rate_limit(&format!("addr:{}:{target_email}", req.tenant))?;
        self.check_rate_limit(&format!("ip:{source_ip}"))?;

        let mut rand_bytes = [0u8; 32];
        getrandom::fill(&mut rand_bytes).map_err(|_| Error::backend_message("CSPRNG failure"))?;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&rand_bytes[..16]);
        let otp_num = u32::from_be_bytes([
            rand_bytes[16],
            rand_bytes[17],
            rand_bytes[18],
            rand_bytes[19],
        ]) % 1_000_000;
        let otp = format!("{otp_num:06}");
        let magic_token = model::hex::encode(&rand_bytes[20..]);
        let exp = now_secs().saturating_add(VERIFICATION_TTL_SECS);

        let rec = StoredEmailVerification {
            tenant: req.tenant.clone(),
            user_id: req.user_id.clone(),
            target_email: target_email.clone(),
            otp_salted_hash: salted_hash(&salt, &otp),
            magic_salted_hash: salted_hash(&salt, &magic_token),
            salt,
            attempts: 0,
            expires_at_sec: exp,
            consumed: false,
        };
        let pk = format!("{PK_EMAIL_VER_PREFIX}{}#{}", req.tenant, req.user_id);
        // Reserve a generation without replacing the last delivered proof. A
        // newer reservation supersedes this one even while SMTP is in flight.
        let pending = format!("EMAIL_PENDING#{}#{}", req.tenant, req.user_id);
        let table = self.store.ids.idp_tokens;
        let candidate = encode_json_item(&pending, SK_META, &rec, |item| set_ttl(item, Some(exp)))?;
        let Some(AttributeValue::S(payload)) = candidate.get("payload") else {
            return Err(Error::corruption("missing verification payload"));
        };
        let generation = auth::scim::user_row_condition(Some(payload));
        let user_pk = format!("{PK_USER_PREFIX}{}#{}", req.tenant, req.user_id);
        self.store.table.transact_write(&TransactWriteReq {
            client_request_token: None,
            items: vec![
                check_row(self.store.ids.idp_directory, user_pk, &user_raw).into(),
                TransactWriteAction::Put {
                    table_id: table,
                    item: candidate,
                    condition: None,
                }
                .into(),
            ],
        })?;

        let settings = load_email_settings(&self.store, &req.tenant)?;
        let from = settings
            .as_ref()
            .map(|s| s.from_address.clone())
            .unwrap_or_else(|| "noreply@gamja.local".to_owned());
        let link = format!(
            "{}/verify-email?tenant={}&user_id={}&magic_token={}",
            self.issuer.trim_end_matches('/'),
            model::encoding::uri_encode(req.tenant.as_bytes()),
            model::encoding::uri_encode(req.user_id.as_bytes()),
            model::encoding::uri_encode(magic_token.as_bytes()),
        );
        let msg = MailMessage {
            from,
            to: target_email.clone(),
            subject: "Verify your Gamja email address".to_owned(),
            text_body: format!(
                "Verification code: {otp}\nMagic link: {link}\nExpires in 15 minutes."
            ),
        };

        if let Some(cfg) = settings {
            send_with_settings(keys, &cfg, &msg, self.override_sender.as_ref()).await?;
        } else if let Some(sender) = &self.override_sender {
            sender.send(&msg).await?;
        } else {
            return Err(Error::InvalidArgument(
                "email delivery settings not configured".into(),
            ));
        }

        self.dir
            .update_email(&req.tenant, &req.user_id, |mut email, current| {
                if exp <= now_secs() || current != user_raw {
                    return Err(Error::Conflict(
                        "email changed during verification request".into(),
                    ));
                }
                email.issue(&target_email, salt);
                Ok(vec![
                    TransactWriteAction::Delete {
                        table_id: table,
                        key: meta_key(pending.clone()),
                        condition: Some(generation.clone()),
                    },
                    rec.write(table, &pk, None)?,
                ])
            })?;

        self.audit.record(AuditInput {
            tenant: &req.tenant,
            actor: &req.user_id,
            action: "idp:SendEmailVerification",
            target: &target_email,
            outcome: "ok",
        })?;

        Ok(SendVerificationResp {
            sent_to: target_email,
            expires_in_secs: VERIFICATION_TTL_SECS,
            debug_otp: None,
        })
    }

    pub fn verify_code(&self, req: &VerifyEmailReq) -> Result<VerifyEmailResp> {
        let pk = format!("{PK_EMAIL_VER_PREFIX}{}#{}", req.tenant, req.user_id);
        let (mut rec, raw_prev): (StoredEmailVerification, String) = self
            .store
            .get_json_with_raw(self.store.ids.idp_tokens, &pk, SK_META)?
            .ok_or(Error::Unauthorized)?;
        if rec.consumed
            || rec.expires_at_sec <= now_secs()
            || rec.attempts >= MAX_VERIFY_ATTEMPTS
            || rec.tenant != req.tenant
            || rec.user_id != req.user_id
        {
            return Err(Error::Unauthorized);
        }

        // Gate 2: Re-check domain allowlist at verification redemption.
        let tenant = self.dir.get_or_default_tenant(&req.tenant)?;
        if !is_email_allowed(
            &rec.target_email,
            &tenant.email_policy.allowed_email_domains,
        )? {
            return Err(Error::Unauthorized);
        }

        let matched = if let Some(otp) = &req.otp {
            ct_eq_32(&rec.otp_salted_hash, &salted_hash(&rec.salt, otp.trim()))
        } else if let Some(tok) = &req.magic_token {
            ct_eq_32(&rec.magic_salted_hash, &salted_hash(&rec.salt, tok.trim()))
        } else {
            return Err(Error::InvalidArgument("otp or magic_token required".into()));
        };

        if !matched {
            self.record_invalid_attempt(&pk, rec, raw_prev);
            return Err(Error::Unauthorized);
        }

        rec.consumed = true;
        let verified_at = now_ms();
        let updated = self
            .dir
            .update_email(&req.tenant, &req.user_id, |mut email, _| {
                if rec.expires_at_sec <= now_secs() {
                    return Err(Error::Unauthorized);
                }
                email.confirm(&rec.target_email, rec.salt, verified_at)?;
                Ok(vec![rec.write(
                    self.store.ids.idp_tokens,
                    &pk,
                    Some(exact_unconsumed_condition(&raw_prev)),
                )?])
            })
            .map_err(|e| match e {
                Error::Conflict(_) => Error::Unauthorized,
                other => other,
            })?;

        self.audit.record(AuditInput {
            tenant: &req.tenant,
            actor: &req.user_id,
            action: "idp:VerifyEmail",
            target: &updated.email,
            outcome: "ok",
        })?;

        Ok(VerifyEmailResp {
            verified: true,
            email: updated.email,
            email_verified_at_ms: verified_at,
        })
    }

    /// Atomically increment invalid-attempt accounting for the exact same challenge under a
    /// bounded CAS retry loop, stopping if the challenge is consumed, expired, replaced, or
    /// already at `MAX_VERIFY_ATTEMPTS`.
    fn record_invalid_attempt(
        &self,
        pk: &str,
        initial_rec: StoredEmailVerification,
        initial_raw: String,
    ) {
        let orig_salt = initial_rec.salt;
        let orig_otp_hash = initial_rec.otp_salted_hash;
        let orig_magic_hash = initial_rec.magic_salted_hash;
        let mut rec = initial_rec;
        let mut raw_prev = initial_raw;

        for round in 0..MAX_INVALID_ATTEMPT_CAS_RETRIES {
            if round > 0 {
                let Ok(Some((cur, cur_raw))) =
                    self.store.get_json_with_raw::<StoredEmailVerification>(
                        self.store.ids.idp_tokens,
                        pk,
                        SK_META,
                    )
                else {
                    return;
                };
                if cur.consumed
                    || cur.attempts >= MAX_VERIFY_ATTEMPTS
                    || cur.expires_at_sec <= now_secs()
                    || cur.salt != orig_salt
                    || cur.otp_salted_hash != orig_otp_hash
                    || cur.magic_salted_hash != orig_magic_hash
                {
                    return;
                }
                rec = cur;
                raw_prev = cur_raw;
            }

            rec.attempts = rec.attempts.saturating_add(1);
            if rec.attempts >= MAX_VERIFY_ATTEMPTS {
                rec.consumed = true;
            }
            let exp = Some(rec.expires_at_sec);
            let is_consumed = rec.consumed;
            let cond = exact_unconsumed_condition(&raw_prev);
            match self.store.put_json_if(
                self.store.ids.idp_tokens,
                pk,
                SK_META,
                &rec,
                cond,
                |item| {
                    set_ttl(item, exp);
                    item.insert(
                        "consumed".to_owned(),
                        contracts::table::AttributeValue::Bool(is_consumed),
                    );
                },
            ) {
                Ok(()) => return,
                Err(Error::Conflict(_)) => continue,
                Err(_) => return,
            }
        }
    }
}

impl StoredEmailVerification {
    fn write(
        &self,
        table_id: contracts::table::TableId,
        pk: &str,
        condition: Option<contracts::table::ConditionExpr>,
    ) -> Result<TransactWriteAction> {
        let item = encode_json_item(pk, SK_META, self, |item| {
            set_ttl(item, Some(self.expires_at_sec));
            item.insert("consumed".into(), AttributeValue::Bool(self.consumed));
        })?;
        Ok(TransactWriteAction::Put {
            table_id,
            item,
            condition,
        })
    }
}

fn exact_unconsumed_condition(prev_payload: &str) -> contracts::table::ConditionExpr {
    let mut expr_attr_values = std::collections::BTreeMap::new();
    expr_attr_values.insert(
        ":false".to_owned(),
        contracts::table::AttributeValue::Bool(false),
    );
    expr_attr_values.insert(
        ":prev".to_owned(),
        contracts::table::AttributeValue::S(prev_payload.to_owned()),
    );
    contracts::table::ConditionExpr {
        expression: "attribute_exists(pk) AND consumed = :false AND payload = :prev".to_owned(),
        expr_attr_names: std::collections::BTreeMap::new(),
        expr_attr_values,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;

    const BUCKETS: [&str; 2] = ["addr:tenant:user@example.org", "ip:192.0.2.1"];

    #[test]
    fn only_one_caller_gets_the_last_send_per_bucket() {
        let limits = SendLimits::new();
        let now = Instant::now();
        for key in BUCKETS {
            for _ in 1..MAX_SENDS_PER_WINDOW {
                limits.admit(key, || now).unwrap();
            }
            const CALLERS: usize = 8;
            let start = Barrier::new(CALLERS);
            std::thread::scope(|scope| {
                let callers = (0..CALLERS)
                    .map(|_| {
                        scope.spawn(|| {
                            start.wait();
                            limits.admit(key, || now)
                        })
                    })
                    .collect::<Vec<_>>();
                let mut admitted = 0;
                for caller in callers {
                    match caller.join().unwrap() {
                        Ok(()) => admitted += 1,
                        Err(Error::ResourceExhausted(_)) => {}
                        Err(err) => panic!("unexpected admission error {err}"),
                    }
                }
                assert_eq!(admitted, 1, "{key}");
            });
        }
    }

    #[test]
    fn only_accepted_sends_extend_each_bucket_window() {
        let limits = SendLimits::new();
        let first = Instant::now();
        let last = first + Duration::from_secs(1);
        let expiry = last + RATE_LIMIT_WINDOW;
        for key in BUCKETS {
            limits.admit(key, || first).unwrap();
            for _ in 1..MAX_SENDS_PER_WINDOW {
                limits.admit(key, || last).unwrap();
            }
            assert!(matches!(
                limits.admit(key, || expiry - Duration::from_nanos(1)),
                Err(Error::ResourceExhausted(_))
            ));
            for _ in 0..MAX_SENDS_PER_WINDOW {
                limits.admit(key, || expiry).unwrap();
            }
            assert!(matches!(
                limits.admit(key, || expiry),
                Err(Error::ResourceExhausted(_))
            ));
        }
    }
}
