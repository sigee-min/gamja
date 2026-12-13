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

/// Owned canonical branch owner identity stored inside `GJBR02` [`crate::branch::BranchRef`]
/// frames and carried across `BranchRpc` wire messages.
///
/// Holds the exact canonical principal string (`sub` -> `role_session_name` -> `userid`) used
/// by Console and IAM authorization. Validates non-empty, bounded length, and canonical token
/// form on construction and deserialization.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(try_from = "String")]
pub struct BranchOwner(String);

impl Serialize for BranchOwner {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl BranchOwner {
    /// Parse and validate a canonical branch owner string.
    pub fn parse(input: impl AsRef<str>) -> Result<Self> {
        let s = input.as_ref();
        Self::validate_str(s)?;
        Ok(Self(s.to_owned()))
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

    /// Borrow the canonical owner principal string.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Consume this wrapper and return the owned canonical owner principal string.
    pub fn into_inner(self) -> String {
        self.0
    }
}

impl TryFrom<&Principal> for BranchOwner {
    type Error = Error;

    fn try_from(principal: &Principal) -> Result<Self> {
        if !principal.is_authenticated() {
            return Err(Error::Unauthorized);
        }
        // Only absence permits fallback. A malformed claim cannot select another owner.
        Self::parse(
            principal
                .sub()
                .or_else(|| principal.role_session_name())
                .unwrap_or_else(|| principal.userid()),
        )
    }
}

impl TryFrom<String> for BranchOwner {
    type Error = Error;

    fn try_from(value: String) -> Result<Self> {
        Self::validate_str(&value)?;
        Ok(Self(value))
    }
}

impl From<BranchOwner> for String {
    fn from(owner: BranchOwner) -> Self {
        owner.0
    }
}

impl FromStr for BranchOwner {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

impl AsRef<str> for BranchOwner {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for BranchOwner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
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

    const fn from_tag(tag: u8) -> Self {
        match tag {
            Self::TAG_GJBR02 => Self::Gjbr02,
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
}

impl BranchFrameFormatSource {
    /// Construct a process latch starting at `GJBR01` (pre-activation cluster mode).
    pub fn new_gjbr01() -> Self {
        Self {
            format: Arc::new(AtomicU8::new(BranchFrameFormat::TAG_GJBR01)),
        }
    }

    /// Construct a process latch already latched at `GJBR02` (single-node / standalone mode).
    pub fn new_gjbr02() -> Self {
        Self {
            format: Arc::new(AtomicU8::new(BranchFrameFormat::TAG_GJBR02)),
        }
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

    /// Missing or suppressed watch updates cannot undo an observed activation.
    pub fn observe_features(&self, features: &[String]) {
        if features
            .iter()
            .any(|name| name == crate::controller::BRANCH_FRAME_V2)
        {
            self.latch_gjbr02();
        }
    }

    /// Monotonically raise the latch from `GJBR01` to `GJBR02` (one-way, never lowered).
    #[inline]
    pub fn latch_gjbr02(&self) {
        self.format
            .store(BranchFrameFormat::TAG_GJBR02, Ordering::Release);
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
        let raw = r#"team/감자"alice"#;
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
        assert_eq!(BranchOwner::parse("alice")?.as_str(), "alice");
        assert_eq!(
            BranchOwner::parse("arn:gamja:iam::root:user/alice")?.as_str(),
            "arn:gamja:iam::root:user/alice"
        );
        let max_valid = "u".repeat(MAX_BRANCH_OWNER_BYTES);
        assert!(BranchOwner::parse(&max_valid).is_ok());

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
            assert_eq!(owner.as_str(), expected);
            let json = serde_json::to_vec(&owner).unwrap();
            assert_eq!(json, serde_json::to_vec(expected).unwrap());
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
