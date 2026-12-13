//! Canonical request identifier SSOT (`RequestId(Ulid)`) shared across edge, gateways, authz,
//! structured log spans, and protocol responses (#1489).
//!
//! Encoded and parsed strictly as 26-character uppercase Crockford Base32 (`0-9`, `A-H`, `J`,
//! `K`, `M`, `N`, `P-T`, `V-Z`) with a 48-bit Unix millisecond timestamp prefix and 80 bits of
//! randomness.

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use std::{fmt, str::FromStr};

/// Fixed length of a canonical Crockford Base32 ULID representation.
pub const ULID_STR_LEN: usize = 26;

const CROCKFORD_ENCODE: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

const CROCKFORD_DECODE: [u8; 128] = {
    let mut table = [0xFFu8; 128];
    let mut idx = 0usize;
    while idx < 32 {
        table[CROCKFORD_ENCODE[idx] as usize] = idx as u8;
        idx += 1;
    }
    table
};

/// Minting or strict parsing error for [`Ulid`] / [`RequestId`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestIdError {
    /// Input byte length was not 26.
    InvalidLength(usize),
    /// First character exceeded `'7'`, overflowing the 128-bit ULID range.
    Overflow,
    /// Input contained a byte outside the canonical uppercase Crockford Base32 alphabet.
    InvalidChar(usize),
    /// The operating system could not supply random bytes.
    EntropyUnavailable,
}

impl fmt::Display for RequestIdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength(len) => {
                write!(
                    f,
                    "invalid request id length {len}: expected {ULID_STR_LEN}"
                )
            }
            Self::Overflow => {
                f.write_str("invalid request id: leading character overflows 128 bits")
            }
            Self::EntropyUnavailable => f.write_str("request ID entropy unavailable"),
            Self::InvalidChar(pos) => {
                write!(f, "invalid request id character at byte offset {pos}")
            }
        }
    }
}

impl std::error::Error for RequestIdError {}

/// Universally Unique Lexicographically Sortable Identifier (48-bit ms timestamp + 80-bit random).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ulid(u128);

impl Ulid {
    /// Mint a fresh ULID using the canonical wall clock (`model::time::now_ms`) and OS CSPRNG.
    pub fn try_new() -> Result<Self, RequestIdError> {
        Self::mint(model::time::now_ms(), getrandom::fill)
    }

    pub(crate) fn mint(
        timestamp_ms: u64,
        fill: impl FnOnce(&mut [u8]) -> Result<(), getrandom::Error>,
    ) -> Result<Self, RequestIdError> {
        let mut rand = [0u8; 10];
        // Never issue a process-local substitute: a distinct process could mint the same ID.
        fill(&mut rand).map_err(|_| RequestIdError::EntropyUnavailable)?;
        Ok(Self::from_entropy(timestamp_ms, rand))
    }

    pub(crate) const fn from_entropy(timestamp_ms: u64, entropy: [u8; 10]) -> Self {
        let [a, b, c, d, e, f, g, h, i, j] = entropy;
        Self::from_parts(
            timestamp_ms,
            u16::from_be_bytes([a, b]),
            u64::from_be_bytes([c, d, e, f, g, h, i, j]),
        )
    }

    /// Construct a ULID from explicit 48-bit millisecond timestamp and 80-bit random payload.
    pub const fn from_parts(timestamp_ms: u64, random_hi: u16, random_lo: u64) -> Self {
        let ts = (timestamp_ms & 0x0000_FFFF_FFFF_FFFF) as u128;
        let hi = (random_hi as u128) << 64;
        let lo = random_lo as u128;
        Self((ts << 80) | hi | lo)
    }

    /// Construct from raw 128-bit representation.
    pub const fn from_u128(value: u128) -> Self {
        Self(value)
    }

    /// Return the raw 128-bit representation.
    pub const fn to_u128(self) -> u128 {
        self.0
    }

    /// Return the embedded 48-bit Unix millisecond timestamp.
    pub const fn timestamp_ms(self) -> u64 {
        (self.0 >> 80) as u64
    }

    /// Encode into a stack-allocated 26-byte canonical uppercase Crockford Base32 ASCII array.
    pub const fn to_ascii_bytes(self) -> [u8; ULID_STR_LEN] {
        let mut buf = [0u8; ULID_STR_LEN];
        let mut i = 0usize;
        while i < ULID_STR_LEN {
            let shift = (ULID_STR_LEN - 1 - i) * 5;
            buf[i] = CROCKFORD_ENCODE[((self.0 >> shift) & 0x1F) as usize];
            i += 1;
        }
        buf
    }

    /// Strictly parse a 26-character uppercase Crockford Base32 ULID.
    pub fn parse_strict(input: &str) -> Result<Self, RequestIdError> {
        let bytes = input.as_bytes();
        if bytes.len() != ULID_STR_LEN {
            return Err(RequestIdError::InvalidLength(bytes.len()));
        }
        let mut acc = 0u128;
        for (idx, &b) in bytes.iter().enumerate() {
            if b >= 128 {
                return Err(RequestIdError::InvalidChar(idx));
            }
            let val = CROCKFORD_DECODE[b as usize];
            if val == 0xFF {
                return Err(RequestIdError::InvalidChar(idx));
            }
            if idx == 0 && val > 7 {
                return Err(RequestIdError::Overflow);
            }
            acc = (acc << 5) | u128::from(val);
        }
        Ok(Self(acc))
    }
}

impl fmt::Display for Ulid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let buf = self.to_ascii_bytes();
        let s = std::str::from_utf8(&buf).map_err(|_| fmt::Error)?;
        f.write_str(s)
    }
}

impl fmt::Debug for Ulid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Ulid(\"{self}\")")
    }
}

impl FromStr for Ulid {
    type Err = RequestIdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_strict(s)
    }
}

impl Serialize for Ulid {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let buf = self.to_ascii_bytes();
        let s = std::str::from_utf8(&buf).map_err(serde::ser::Error::custom)?;
        serializer.serialize_str(s)
    }
}

impl<'de> Deserialize<'de> for Ulid {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = <&str>::deserialize(deserializer)?;
        Self::parse_strict(raw).map_err(de::Error::custom)
    }
}

/// Canonical end-to-end request identifier minted at edge (or gateway in direct mode) and
/// propagated into `AuthzRequest`, structured log spans, and protocol responses.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RequestId(pub Ulid);

impl RequestId {
    /// Mint a fresh [`RequestId`].
    pub fn try_new() -> Result<Self, RequestIdError> {
        Ulid::try_new().map(Self)
    }

    /// Wrap an existing [`Ulid`].
    pub const fn from_ulid(ulid: Ulid) -> Self {
        Self(ulid)
    }

    /// Return the underlying [`Ulid`].
    pub const fn ulid(self) -> Ulid {
        self.0
    }

    /// Encode into a stack-allocated 26-byte canonical uppercase Crockford Base32 ASCII array.
    pub const fn to_ascii_bytes(self) -> [u8; ULID_STR_LEN] {
        self.0.to_ascii_bytes()
    }

    /// Strictly parse a 26-character uppercase Crockford Base32 [`RequestId`].
    pub fn parse_strict(input: &str) -> Result<Self, RequestIdError> {
        Ulid::parse_strict(input).map(Self)
    }
}

impl From<Ulid> for RequestId {
    fn from(ulid: Ulid) -> Self {
        Self(ulid)
    }
}

impl fmt::Display for RequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl fmt::Debug for RequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RequestId(\"{}\")", self.0)
    }
}

impl FromStr for RequestId {
    type Err = RequestIdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_strict(s)
    }
}

impl Serialize for RequestId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for RequestId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ulid::deserialize(deserializer).map(Self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ulid_display_and_strict_parse_roundtrip_boundaries() {
        let min = RequestId::from_ulid(Ulid::from_u128(0));
        assert_eq!(min.to_string(), "00000000000000000000000000");
        assert_eq!(min.to_string().parse::<RequestId>(), Ok(min));

        let max = RequestId::from_ulid(Ulid::from_u128(u128::MAX));
        assert_eq!(max.to_string(), "7ZZZZZZZZZZZZZZZZZZZZZZZZZ");
        assert_eq!(max.to_string().parse::<RequestId>(), Ok(max));

        let known = RequestId::from_ulid(Ulid::from_parts(
            1_700_000_000_000,
            0xABCD,
            0x0123_4567_89AB_CDEF,
        ));
        let rendered = known.to_string();
        assert_eq!(rendered.len(), ULID_STR_LEN);
        assert_eq!(rendered.parse::<RequestId>(), Ok(known));
        assert_eq!(known.ulid().timestamp_ms(), 1_700_000_000_000);
    }

    #[test]
    fn strict_parse_rejects_invalid_length_overflow_lowercase_and_ambiguous_chars() {
        assert_eq!(
            "".parse::<RequestId>(),
            Err(RequestIdError::InvalidLength(0))
        );
        assert_eq!(
            "01ARZ3NDEKTSV4RRFFQ69G5FA".parse::<RequestId>(),
            Err(RequestIdError::InvalidLength(25))
        );
        assert_eq!(
            "01ARZ3NDEKTSV4RRFFQ69G5FAVV".parse::<RequestId>(),
            Err(RequestIdError::InvalidLength(27))
        );
        // Leading char > '7' overflows 128 bits.
        assert_eq!(
            "80000000000000000000000000".parse::<RequestId>(),
            Err(RequestIdError::Overflow)
        );
        // Lowercase is rejected under strict parsing.
        assert_eq!(
            "01arz3ndektsv4rrffq69g5fav".parse::<RequestId>(),
            Err(RequestIdError::InvalidChar(2))
        );
        // Excluded Crockford chars I, L, O, U are rejected.
        for bad in [
            "01ARZ3NDEKTSV4RRFFQ69G5FAI",
            "01ARZ3NDEKTSV4RRFFQ69G5FAL",
            "01ARZ3NDEKTSV4RRFFQ69G5FAO",
            "01ARZ3NDEKTSV4RRFFQ69G5FAU",
        ] {
            assert_eq!(
                bad.parse::<RequestId>(),
                Err(RequestIdError::InvalidChar(25))
            );
        }
    }

    #[test]
    fn entropy_failure_never_issues_an_id_even_with_partial_bytes() {
        let minted = Ulid::mint(1_700_000_000_000, |bytes| {
            bytes[..5].fill(0xAB);
            Err(getrandom::Error::UNSUPPORTED)
        });
        assert_eq!(minted, Err(RequestIdError::EntropyUnavailable));
    }

    #[test]
    fn minted_request_ids_are_valid_and_distinct() {
        let a = RequestId::try_new().unwrap();
        let b = RequestId::try_new().unwrap();
        assert_ne!(a, b);
        assert_eq!(a.to_string().len(), ULID_STR_LEN);
        assert_eq!(a.to_string().parse::<RequestId>(), Ok(a));
        let json = serde_json::to_string(&a).unwrap();
        let decoded: RequestId = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, a);
    }
}
