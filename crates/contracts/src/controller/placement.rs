//! Typed constraints shared by controller admission, Raft apply and replica planners.

#[cold]
pub(crate) fn unknown_err(prefix: &str, q: &str, value: &str, names: &[&str]) -> model::Error {
    let mut s = String::with_capacity(prefix.len() + value.len() + names.len() * 8 + 16);
    s.extend([prefix, " ", q, value, q, " (expected "]);
    let (last, head) = names.split_last().unwrap_or((&"", &[]));
    head.iter().for_each(|n| s.extend([*n, ", "]));
    s.extend([if head.is_empty() { "" } else { "or " }, last, ")"]);
    model::Error::InvalidArgument(s.into())
}

macro_rules! placement_enum {
    ($(#[$meta:meta])* pub enum $name:ident ($norm:expr, $prefix:literal, $quote:literal) {
        $($(#[$vmeta:meta])* $variant:ident => $text:literal $(| $alias:literal)*,)+
    }) => {
        $(#[$meta])*
        #[derive(
            Clone, Copy, Debug, Default, ::serde::Deserialize, ::serde::Serialize, PartialEq, Eq, PartialOrd, Ord, Hash,
        )]
        pub enum $name {
            $($(#[$vmeta])* #[serde(rename = $text)] $variant,)+
        }
        impl $name {
            /// Canonical lowercase wire representation.
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $text,)+ }
            }
            /// Parse a value case-insensitively; fails closed on unknown or empty values.
            pub fn parse_str(value: &str) -> ::model::Result<Self> {
                let key = ($norm)(value);
                $(if key.eq_ignore_ascii_case($text) $(|| key.eq_ignore_ascii_case($alias))* {
                    return Ok(Self::$variant);
                })+
                Err($crate::controller::unknown_err($prefix, $quote, value, &[$($text, $($alias,)*)+]))
            }
        }
        impl ::std::str::FromStr for $name {
            type Err = ::model::Error;
            fn from_str(s: &str) -> ::model::Result<Self> { Self::parse_str(s) }
        }
    };
}
pub(crate) use placement_enum;

placement_enum! {
    /// Preferred failure-domain spread granularity for multi-member placement.
    pub enum FailureDomain(str::trim, "unsupported placement policy failure_domain", "'") {
        Zone => "zone",
        #[default] Rack => "rack",
        Node => "node" | "host",
        Device => "device",
    }
}

placement_enum! {
    /// Physical storage medium class for tier-aware placement.
    pub enum MediaClass(std::convert::identity, "unknown media_class", "`") {
        Nvme => "nvme",
        #[default] Ssd => "ssd",
        Hdd => "hdd",
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct PlacementConstraints<'a> {
    pub failure_domain: Option<FailureDomain>,
    pub required_zone: Option<&'a str>,
    pub preferred_media_class: Option<MediaClass>,
}

#[cfg(test)]
mod tests {
    use super::{FailureDomain as D, MediaClass as M};
    use crate::ops::StorageTier as T;
    use std::str::FromStr;
    #[test]
    fn placement_vocabulary_oracle() {
        assert_eq!((D::default(), M::default()), (D::Rack, M::Ssd));
        let ds = [D::Zone, D::Rack, D::Node, D::Device];
        let ms = [M::Nvme, M::Ssd, M::Hdd];
        for (i, s) in "zone,rack,node,device".split(',').enumerate() {
            let (v, up, j) = (ds[i], s.to_ascii_uppercase(), format!("\"{s}\""));
            assert_eq!((v as usize, v.as_str()), (i, s));
            assert!(D::parse_str(s).ok() == Some(v) && D::from_str(&up).ok() == Some(v));
            assert_eq!(serde_json::to_string(&v).ok(), Some(j.clone()));
            assert_eq!(serde_json::from_str::<D>(&j).ok(), Some(v));
            assert!(serde_json::from_str::<D>(&format!("\"{up}\"")).is_err());
        }
        assert_eq!(D::parse_str("host").ok(), Some(D::Node));
        assert_eq!(D::from_str(" HOST ").ok(), Some(D::Node));
        assert!(serde_json::from_str::<D>("\"host\"").is_err());
        let dp = "unsupported placement policy failure_domain";
        for b in ["", "   ", "  bad ", "nödé", "ｚｏｎｅ"] {
            let m = format!("{dp} '{b}' (expected zone, rack, node, host, or device)");
            assert!(matches!(D::parse_str(b), Err(model::Error::InvalidArgument(s)) if s == m));
            assert!(serde_json::from_str::<D>(&format!("\"{b}\"")).is_err());
        }
        for (i, s) in "nvme,ssd,hdd".split(',').enumerate() {
            let (v, up, j) = (ms[i], s.to_ascii_uppercase(), format!("\"{s}\""));
            assert_eq!((v as usize, v.as_str()), (i, s));
            assert!(M::parse_str(s).ok() == Some(v) && M::from_str(&up).ok() == Some(v));
            assert_eq!(serde_json::to_string(&v).ok(), Some(j.clone()));
            assert_eq!(serde_json::from_str::<M>(&j).ok(), Some(v));
            assert!(serde_json::from_str::<M>(&format!("\"{up}\"")).is_err());
        }
        assert!(ds.windows(2).all(|w| w[0] < w[1]) && ms.windows(2).all(|w| w[0] < w[1]));
        for b in ["", " ssd", "ssd ", "unknown", "ｓｓｄ"] {
            let m = format!("unknown media_class `{b}` (expected nvme, ssd, or hdd)");
            assert!(matches!(M::parse_str(b), Err(model::Error::InvalidArgument(s)) if s == m));
            assert!(serde_json::from_str::<M>(&format!("\"{b}\"")).is_err());
        }
        let ts = [T::Hot, T::Hybrid, T::Cold];
        assert_eq!(T::default(), T::Hybrid);
        for (i, s) in "hot,hybrid,cold".split(',').enumerate() {
            let (v, up, j) = (ts[i], s.to_ascii_uppercase(), format!("\"{s}\""));
            assert_eq!((v as usize, v.as_str()), (i, s));
            assert!(T::parse_str(s).ok() == Some(v) && T::from_str(&up).ok() == Some(v));
            assert_eq!(serde_json::to_string(&v).ok(), Some(j.clone()));
            assert_eq!(serde_json::from_str::<T>(&j).ok(), Some(v));
            assert!(serde_json::from_str::<T>(&format!("\"{up}\"")).is_err());
        }
        assert!(ts.windows(2).all(|w| w[0] < w[1]));
        for b in ["", " hybrid", "hybrid ", "unknown", "ｈｙｂｒｉｄ"] {
            let m = format!("unknown storage tier `{b}` (expected hot, hybrid, or cold)");
            assert!(matches!(T::parse_str(b), Err(model::Error::InvalidArgument(s)) if s == m));
            assert!(serde_json::from_str::<T>(&format!("\"{b}\"")).is_err());
        }
    }
}
