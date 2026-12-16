//! Bound JSON at the shared Console and stack RPC request boundary.
use super::{AsOfPoint, MAX_STACK_MEMBERS, MemberService, MemberSpec};
use serde::{
    Deserialize, Deserializer,
    de::{Error, SeqAccess, Visitor},
};
use serde_json::value::RawValue;
use std::{borrow::Cow, fmt};

fn bounded<'de, D: Deserializer<'de>, const MAX: usize>(d: D) -> Result<Cow<'de, str>, D::Error> {
    #[derive(Deserialize)]
    struct Text<'a>(#[serde(borrow)] Cow<'a, str>);

    // A string visitor alone runs after serde_json has grown its escape buffer.
    // Borrow the token first. Even a fully escaped ASCII byte needs at most
    // six wire bytes (\uXXXX), plus the two quotes for the entire token.
    let raw = <&RawValue>::deserialize(d)?.get();
    let invalid = || D::Error::custom("invalid or oversized stack request string");
    if !raw.starts_with('"') || raw.len() > 6 * MAX + 2 {
        return Err(invalid());
    }
    let Text(value) = serde_json::from_str(raw).map_err(|_| invalid())?;
    if value.len() > MAX {
        return Err(invalid());
    }
    Ok(value)
}

pub(super) fn string<'de, D: Deserializer<'de>, const MAX: usize>(
    d: D,
) -> Result<String, D::Error> {
    bounded::<_, MAX>(d).map(Cow::into_owned)
}

pub(super) fn opt_string<'de, D: Deserializer<'de>, const MAX: usize>(
    d: D,
) -> Result<Option<String>, D::Error> {
    #[derive(Deserialize)]
    struct Text<'a>(#[serde(borrow)] Cow<'a, str>);

    let raw = <&RawValue>::deserialize(d)?.get();
    if raw == "null" {
        return Ok(None);
    }
    let invalid = || D::Error::custom("invalid or oversized stack request string");
    if !raw.starts_with('"') || raw.len() > 6 * MAX + 2 {
        return Err(invalid());
    }
    let Text(value) = serde_json::from_str(raw).map_err(|_| invalid())?;
    if value.len() > MAX {
        return Err(invalid());
    }
    Ok(Some(value.into_owned()))
}

pub(super) fn service<'de, D: Deserializer<'de>>(d: D) -> Result<MemberService, D::Error> {
    let name = bounded::<_, { MemberService::Vector.as_str().len() }>(d)?;
    MemberService::parse(&name).map_err(|_| D::Error::custom("invalid stack member service"))
}

// All payload-bearing selectors use u64. Decode the scalar immediately even
// when it precedes the tag, so serde never buffers an untyped collection.
pub(super) fn as_of<'de, D: Deserializer<'de>>(d: D) -> Result<AsOfPoint, D::Error> {
    #[derive(Deserialize)]
    struct Selector<'a> {
        #[serde(borrow, deserialize_with = "bounded::<_, { \"timestamp_ms\".len() }>")]
        kind: Cow<'a, str>,
        #[serde(default)]
        value: Option<u64>,
    }
    let selector = Selector::deserialize(d)?;
    match (selector.kind.as_ref(), selector.value) {
        ("latest", None) => Ok(AsOfPoint::Latest),
        ("generation", Some(g)) => Ok(AsOfPoint::Generation(g)),
        ("timestamp_ms", Some(ms)) => Ok(AsOfPoint::TimestampMs(ms)),
        _ => Err(D::Error::custom("invalid stack as_of selector")),
    }
}

pub(super) fn members<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<MemberSpec>, D::Error> {
    struct Members;
    impl<'de> Visitor<'de> for Members {
        type Value = Vec<MemberSpec>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "at most {MAX_STACK_MEMBERS} stack members")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut members = Vec::new();
            while members.len() < MAX_STACK_MEMBERS {
                let Some(member) = seq.next_element()? else {
                    return Ok(members);
                };
                members.push(member);
            }
            // Reject on entry, before reading even the first field of member 65.
            seq.next_element::<ExcessMember>()?;
            Ok(members)
        }
    }
    d.deserialize_seq(Members)
}

struct ExcessMember;
impl<'de> Deserialize<'de> for ExcessMember {
    fn deserialize<D: Deserializer<'de>>(_: D) -> Result<Self, D::Error> {
        Err(D::Error::custom("too many stack members"))
    }
}
