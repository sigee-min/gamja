//! Canonical branch ownership identity (`BranchOwner`) and process-wide `GJBR01`/`GJBR02`
//! branch frame format latch (`BranchFrameFormatSource`).

use crate::authz::Principal;
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    fmt,
    str::FromStr,
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    },
};

/// Maximum UTF-8 byte length of a validated [`BranchOwner`] canonical principal string.
pub const MAX_BRANCH_OWNER_BYTES: usize = 512;

/// A qualified owner has two bounded identity tokens, an IAM namespace,
/// a subject discriminator and a version. Legacy frames keep their old bound.
pub const MAX_QUALIFIED_OWNER_BYTES: usize = MAX_BRANCH_OWNER_BYTES * 2 + 63 + 24;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum SubjectKind {
    Subject,
    Session,
    User,
    LocalAdmin,
    Legacy,
}

/// Legacy evidence is retained for inspection and can never match a caller.
/// A legacy subject cannot contain spaces, including the version delimiter.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BranchOwner {
    issuer: String,
    account_id: String,
    subject_kind: SubjectKind,
    subject_id: String,
}

impl BranchOwner {
    fn qualified(issuer: &str, account: &str, kind: SubjectKind, id: &str) -> Result<Self> {
        Self::validate_str(issuer)?;
        crate::authz::validate_namespace(account)?;
        Self::validate_str(id)?;
        Ok(Self {
            issuer: issuer.into(),
            account_id: account.into(),
            subject_kind: kind,
            subject_id: id.into(),
        })
    }

    /// Only the checked local administrator session has this identity.
    pub fn local_admin() -> Self {
        Self {
            issuer: "local".into(),
            account_id: "root".into(),
            subject_kind: SubjectKind::LocalAdmin,
            subject_id: "admin".into(),
        }
    }

    /// Decode only when the containing record explicitly denotes legacy data.
    pub fn legacy(raw: &str) -> Result<Self> {
        Self::validate_str(raw)?;
        Ok(Self {
            issuer: String::new(),
            account_id: String::new(),
            subject_kind: SubjectKind::Legacy,
            subject_id: raw.into(),
        })
    }

    pub fn is_qualified(&self) -> bool {
        self.subject_kind != SubjectKind::Legacy
    }
    pub fn subject_id(&self) -> &str {
        &self.subject_id
    }
    pub fn account_id(&self) -> &str {
        &self.account_id
    }
    pub fn owns(&self, actor: &Self) -> bool {
        self.is_qualified() && self == actor
    }

    pub fn parse(input: impl AsRef<str>) -> Result<Self> {
        let invalid = || Error::InvalidArgument("invalid qualified branch owner".into());
        let mut fields = input.as_ref().split(' ');
        let (Some("v1"), Some(issuer), Some(account), Some(kind), Some(id), None) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ) else {
            return Err(invalid());
        };
        let kind = match kind {
            "sub" => SubjectKind::Subject,
            "session" => SubjectKind::Session,
            "user" => SubjectKind::User,
            "admin" if (issuer, account, id) == ("local", "root", "admin") => {
                SubjectKind::LocalAdmin
            }
            _ => return Err(invalid()),
        };
        Self::qualified(issuer, account, kind, id)
    }

    pub fn encode(&self) -> String {
        let kind = match self.subject_kind {
            SubjectKind::Subject => "sub",
            SubjectKind::Session => "session",
            SubjectKind::User => "user",
            SubjectKind::LocalAdmin => "admin",
            SubjectKind::Legacy => return format!("legacy {}", self.subject_id),
        };
        format!(
            "v1 {} {} {kind} {}",
            self.issuer, self.account_id, self.subject_id
        )
    }

    /// Validate a candidate canonical branch owner string without allocating.
    pub fn validate_str(s: &str) -> Result<()> {
        if s.is_empty() {
            return Err(Error::InvalidArgument(
                "branch owner must not be empty".into(),
            ));
        }
        if s.len() > MAX_BRANCH_OWNER_BYTES {
            return Err(Error::InvalidArgument(
                format!("branch owner exceeds {MAX_BRANCH_OWNER_BYTES} bytes").into(),
            ));
        }
        if s.eq_ignore_ascii_case("anonymous") {
            return Err(Error::InvalidArgument(
                "branch owner must not be anonymous".into(),
            ));
        }
        if s.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(Error::InvalidArgument(
                "branch owner must not contain control or whitespace characters".into(),
            ));
        }
        Ok(())
    }
}

impl Serialize for BranchOwner {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.encode())
    }
}

impl<'de> Deserialize<'de> for BranchOwner {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        match raw.strip_prefix("legacy ") {
            Some(id) => Self::legacy(id),
            None => Self::parse(&raw),
        }
        .map_err(serde::de::Error::custom)
    }
}

impl TryFrom<&Principal> for BranchOwner {
    type Error = Error;
    fn try_from(principal: &Principal) -> Result<Self> {
        if !principal.is_authenticated() {
            return Err(Error::Unauthorized);
        }
        let issuer = principal.issuer().ok_or(Error::Unauthorized)?;
        let (kind, id) = if let Some(sub) = principal.sub() {
            (SubjectKind::Subject, sub)
        } else if let Some(name) = principal.role_session_name() {
            (SubjectKind::Session, name)
        } else {
            (SubjectKind::User, principal.userid())
        };
        Self::qualified(issuer, principal.namespace(), kind, id)
    }
}

impl FromStr for BranchOwner {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

impl fmt::Display for BranchOwner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.encode())
    }
}

/// Active on-disk encoding format for `BranchRef` catalog frames.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BranchFrameFormat {
    /// Legacy `GJBR01` frame (no `owner` field).
    Gjbr01,
    /// `GJBR02` frame carrying optional [`BranchOwner`].
    Gjbr02,
}

impl BranchFrameFormat {
    const TAG_GJBR01: u8 = 1;
    const TAG_GJBR02: u8 = 2;
    const QUALIFIED: u8 = 3;

    const fn from_tag(tag: u8) -> Self {
        match tag {
            Self::TAG_GJBR02 | Self::QUALIFIED => Self::Gjbr02,
            _ => Self::Gjbr01,
        }
    }
}

/// Process-wide monotonic one-way latch governing `BranchRef` encoding (`GJBR01` -> `GJBR02`).
///
/// Intentionally does NOT implement `Default`: every process creates exactly one instance at
/// its entry point (latched to `GJBR02` in single-node/standalone modes, or starting at `GJBR01`
/// in cluster mode) and passes clones of that handle down its owner chain.
#[derive(Clone, Debug)]
pub struct BranchFrameFormatSource {
    format: Arc<AtomicU8>,
    writer: Arc<std::sync::OnceLock<std::sync::Weak<dyn crate::table::decision::BranchWriterPort>>>,
}

impl BranchFrameFormatSource {
    /// Construct a process latch starting at `GJBR01` (pre-activation cluster mode).
    pub fn new_gjbr01() -> Self {
        Self {
            writer: Arc::default(),
            format: Arc::new(AtomicU8::new(BranchFrameFormat::TAG_GJBR01)),
        }
    }

    /// Construct a process latch with qualified `GJBR02` owners enabled (single-node / standalone mode).
    pub fn new_gjbr02() -> Self {
        Self {
            writer: Arc::default(),
            format: Arc::new(AtomicU8::new(BranchFrameFormat::QUALIFIED)),
        }
    }

    /// All handles derived from this mount, including pre-activation handles,
    /// share one authority. A stopped Agent cannot turn back into a standalone store.
    pub fn mount_writer(
        &self,
        port: Arc<dyn crate::table::decision::BranchWriterPort>,
    ) -> Result<()> {
        self.writer
            .set(Arc::downgrade(&port))
            .map_err(|_| Error::conflict("branch writer already mounted"))
    }

    pub fn mounted_writer(
        &self,
    ) -> Result<Option<Arc<dyn crate::table::decision::BranchWriterPort>>> {
        self.writer
            .get()
            .map(|weak| {
                weak.upgrade()
                    .ok_or_else(|| Error::conflict("branch authority stopped"))
            })
            .transpose()
    }

    pub fn check_admission(
        &self,
        hold: Option<&crate::table::decision::BranchReservation>,
    ) -> Result<()> {
        if hold.is_none() && self.qualified_owners() && self.writer.get().is_some() {
            return Err(Error::conflict("branch reservation required"));
        }
        Ok(())
    }

    /// Read the active frame format at write time.
    #[inline]
    pub fn current(&self) -> BranchFrameFormat {
        BranchFrameFormat::from_tag(self.format.load(Ordering::Acquire))
    }

    /// Returns `true` once the latch has been raised to `GJBR02`.
    #[inline]
    pub fn is_gjbr02(&self) -> bool {
        self.current() == BranchFrameFormat::Gjbr02
    }

    /// Both formats use GJBR02, but only upgraded readers understand owner tag 2.
    pub fn qualified_owners(&self) -> bool {
        self.format.load(Ordering::Acquire) == BranchFrameFormat::QUALIFIED
    }

    /// SQL templates may remain ownerless even on a pre-V2 fleet.
    pub fn write_format(&self, owner: Option<&BranchOwner>) -> Result<BranchFrameFormat> {
        if owner.is_some_and(BranchOwner::is_qualified) && !self.qualified_owners() {
            return Err(Error::FeatureNotActive);
        }
        Ok(self.current())
    }

    /// New Pool branches require V2 even when ownerless.
    pub fn create_format(&self, owner: Option<&BranchOwner>) -> Result<BranchFrameFormat> {
        if !self.is_gjbr02() {
            return Err(Error::FeatureNotActive);
        }
        self.write_format(owner)
    }

    /// Missing or suppressed watch updates cannot undo an observed activation.
    pub fn observe_features(&self, features: &[String]) {
        if features
            .iter()
            .any(|name| name == crate::controller::BRANCH_FRAME_V2)
        {
            if features
                .iter()
                .any(|name| name == crate::controller::BRANCH_QUALIFIED_OWNER_V1)
            {
                self.format
                    .store(BranchFrameFormat::QUALIFIED, Ordering::Release);
            } else {
                self.latch_gjbr02();
            }
        }
    }

    /// Monotonically raise the latch from `GJBR01` to `GJBR02` (one-way, never lowered).
    #[inline]
    pub fn latch_gjbr02(&self) {
        self.format
            .fetch_max(BranchFrameFormat::TAG_GJBR02, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authz::{AuthMethod, AuthenticatedPrincipalSpec, PrincipalKind};
    use std::collections::BTreeMap;

    #[test]
    fn owner_round_trips_as_a_plain_string_in_json_and_rpc() -> Result<()> {
        use crate::rpc_wire::{decode_rpc_wire, encode_rpc_wire};
        use model::binary::Magic;
        let raw = r#"v1 https://issuer.test root sub team/감자"alice"#;
        let owner = BranchOwner::parse(raw)?;
        let json = serde_json::to_vec(&owner).unwrap();
        assert_eq!(json, serde_json::to_vec(raw).unwrap());
        assert_eq!(serde_json::from_slice::<BranchOwner>(&json).unwrap(), owner);
        let wire = encode_rpc_wire(Magic::BranchRpcWire, &owner)?;
        assert_eq!(wire, encode_rpc_wire(Magic::BranchRpcWire, &raw)?);
        assert_eq!(
            decode_rpc_wire::<BranchOwner>(Magic::BranchRpcWire, &wire)?,
            owner
        );
        Ok(())
    }

    #[test]
    fn branch_owner_validation() -> Result<()> {
        for raw in ["alice", "arn:gamja:iam::root:user/alice"] {
            assert!(BranchOwner::parse(raw).is_err());
            let legacy = BranchOwner::legacy(raw)?;
            assert_eq!(legacy.subject_id(), raw);
            assert!(!legacy.owns(&legacy));
        }
        let max_valid = "u".repeat(MAX_BRANCH_OWNER_BYTES);
        assert!(BranchOwner::legacy(&max_valid).is_ok());
        assert!(BranchOwner::parse(format!("v1 https://issuer.test root sub {max_valid}")).is_ok());

        let too_long = "u".repeat(MAX_BRANCH_OWNER_BYTES + 1);
        for bad in [
            "",
            " ",
            " alice",
            "alice ",
            "ali ce",
            "alice\nbob",
            "alice\0bob",
            "anonymous",
            "ANONYMOUS",
            too_long.as_str(),
        ] {
            assert!(
                BranchOwner::parse(bad).is_err(),
                "expected rejection for {bad:?}"
            );
            let json = serde_json::to_string(bad).unwrap();
            assert!(serde_json::from_str::<BranchOwner>(&json).is_err());
        }

        Ok(())
    }

    fn role_spec() -> AuthenticatedPrincipalSpec {
        AuthenticatedPrincipalSpec {
            kind: PrincipalKind::RoleSession,
            arn: "arn:gamja:sts::root:assumed-role/dev/sess-1".into(),
            namespace: "root".into(),
            userid: "uid-fallback".into(),
            role_name: Some("dev".into()),
            role_session_name: Some("sess-1".into()),
            source_identity: None,
            issuer: Some("https://idp.example".into()),
            sub: Some("sub-alice".into()),
            aud: vec![],
            tags: BTreeMap::new(),
            transitive_tag_keys: vec![],
            claims: BTreeMap::new(),
            auth_method: AuthMethod::OidcBearer,
            expires_at: None,
            revocation_epoch: None,
            scim_active: true,
            access_key_id: None,
            service_account_id: None,
            peer_node_id: None,
        }
    }

    #[test]
    fn principal_owner_preserves_first_present_identity() -> Result<()> {
        let max = "é".repeat(MAX_BRANCH_OWNER_BYTES / 2);
        for (sub, session, expected) in [
            (Some(max.as_str()), Some("session"), max.as_str()),
            (Some("Sub"), None, "Sub"),
            (None, Some("Session"), "Session"),
            (None, None, "uid-fallback"),
        ] {
            let principal = Principal::authenticated(AuthenticatedPrincipalSpec {
                sub: sub.map(str::to_owned),
                role_session_name: session.map(str::to_owned),
                ..role_spec()
            })?;
            let owner = BranchOwner::try_from(&principal)?;
            assert_eq!(owner.subject_id(), expected);
            let json = serde_json::to_vec(&owner).unwrap();
            assert_eq!(json, serde_json::to_vec(&owner.encode()).unwrap());
            assert_eq!(serde_json::from_slice::<BranchOwner>(&json).unwrap(), owner);
            #[cfg(feature = "block")]
            {
                use crate::branch_rpc::{
                    BranchRpcReq, decode_branch_rpc_req, encode_branch_rpc_req,
                };
                let req = BranchRpcReq::AdoptLegacyOwner {
                    branch_id: crate::branch::BranchId::parse("feature")?,
                    owner,
                };
                assert_eq!(decode_branch_rpc_req(&encode_branch_rpc_req(&req)?)?, req);
            }
        }
        Ok(())
    }

    #[test]
    fn owner_equality_includes_issuer_account_and_subject_kind() -> Result<()> {
        let owner = BranchOwner::try_from(&Principal::authenticated(role_spec())?)?;
        let raw = "v1 https://idp.example root sub sub-alice";
        assert_eq!(owner.encode(), raw);
        assert!(owner.owns(&BranchOwner::parse(raw)?));
        for other in [
            "v1 https://other.example root sub sub-alice",
            "v1 https://idp.example other sub sub-alice",
            "v1 https://idp.example root session sub-alice",
            "v1 https://idp.example root user sub-alice",
            "v1 https://idp.example root sub Sub-Alice",
        ] {
            let other = BranchOwner::parse(other)?;
            assert!(!owner.owns(&other));
            assert!(!other.owns(&owner));
        }
        assert!(!owner.owns(&BranchOwner::legacy("sub-alice")?));
        assert!(BranchOwner::legacy(raw).is_err());
        let missing = Principal::authenticated(AuthenticatedPrincipalSpec {
            issuer: None,
            ..role_spec()
        })?;
        assert!(BranchOwner::try_from(&missing).is_err());
        Ok(())
    }

    #[test]
    fn invalid_present_claim_never_falls_back() -> Result<()> {
        assert!(BranchOwner::try_from(&Principal::anonymous()).is_err());
        let oversized = format!("{}x", "é".repeat(MAX_BRANCH_OWNER_BYTES / 2));
        for bad in [
            "anonymous",
            "AnOnYmOuS",
            "",
            " alice",
            "alice ",
            "ali ce",
            "a\0b",
            "a\nb",
            &oversized,
        ] {
            for (sub, session) in [
                (Some(bad), Some("valid")),
                (Some(bad), None),
                (None, Some(bad)),
            ] {
                let principal = Principal::authenticated(AuthenticatedPrincipalSpec {
                    sub: sub.map(str::to_owned),
                    role_session_name: session.map(str::to_owned),
                    ..role_spec()
                })?;
                assert!(BranchOwner::try_from(&principal).is_err(), "{bad:?}");
            }
            let json = serde_json::to_vec(bad).unwrap();
            assert!(serde_json::from_slice::<BranchOwner>(&json).is_err());
            #[cfg(feature = "block")]
            {
                let raw =
                    serde_json::json!({"AdoptLegacyOwner":{"branch_id":"feature","owner":bad}});
                let wire =
                    crate::rpc_wire::encode_rpc_wire(model::binary::Magic::BranchRpcWire, &raw)?;
                assert!(matches!(
                    crate::branch_rpc::decode_branch_rpc_req(&wire),
                    Err(Error::Corruption(_))
                ));
            }
        }
        for bad in ["AnOnYmOuS", " alice", "alice ", "ali ce"] {
            let principal = Principal::authenticated(AuthenticatedPrincipalSpec {
                sub: None,
                role_session_name: None,
                userid: bad.into(),
                ..role_spec()
            })?;
            assert!(BranchOwner::try_from(&principal).is_err());
        }
        Ok(())
    }

    #[test]
    fn frame_format_source_latches_monotonically_across_clones() {
        let src = BranchFrameFormatSource::new_gjbr01();
        let peer = src.clone();
        assert_eq!(src.current(), BranchFrameFormat::Gjbr01);
        assert!(!peer.is_gjbr02());
        src.latch_gjbr02();
        assert_eq!(peer.current(), BranchFrameFormat::Gjbr02);
        assert!(peer.is_gjbr02());
        assert_eq!(
            BranchFrameFormatSource::new_gjbr02().current(),
            BranchFrameFormat::Gjbr02
        );
    }
}
