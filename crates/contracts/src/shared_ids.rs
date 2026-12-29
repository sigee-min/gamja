//! Shared cross-domain 16-byte hex identifier primitives used by both `control` (`replication`)
//! and `table` (`partition` / `codec`) without coupling the two domain features.

macro_rules! define_hex_id {
    ($(#[$meta:meta])* $name:ident, $err:literal) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(pub [u8; 16]);

        impl $name {
            pub const fn as_bytes(&self) -> &[u8; 16] {
                &self.0
            }

            pub fn validate(self) -> model::Result<()> {
                if self.0 == [0; 16] {
                    return Err(model::Error::InvalidArgument(std::borrow::Cow::Borrowed($err)));
                }
                Ok(())
            }

            pub fn to_hex(self) -> String {
                model::hex::encode(&self.0)
            }

            pub fn from_hex(input: &str) -> model::Result<Self> {
                let bytes = model::hex::decode_array_lower::<16>(input, $err)?;
                let id = Self(bytes);
                id.validate()?;
                Ok(id)
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(&self.to_hex())
            }
        }

        impl std::str::FromStr for $name {
            type Err = model::Error;

            fn from_str(s: &str) -> model::Result<Self> {
                Self::from_hex(s)
            }
        }

        impl serde::Serialize for $name {
            fn serialize<S: serde::Serializer>(
                &self,
                serializer: S,
            ) -> std::result::Result<S::Ok, S::Error> {
                if serializer.is_human_readable() {
                    serializer.serialize_str(&self.to_hex())
                } else {
                    self.0.serialize(serializer)
                }
            }
        }

        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(
                deserializer: D,
            ) -> std::result::Result<Self, D::Error> {
                if deserializer.is_human_readable() {
                    let text = String::deserialize(deserializer)?;
                    Self::from_hex(&text).map_err(serde::de::Error::custom)
                } else {
                    Ok(Self(<[u8; 16]>::deserialize(deserializer)?))
                }
            }
        }
    };
}

pub(crate) use define_hex_id;

#[cfg(any(feature = "control", feature = "table"))]
define_hex_id!(
    /// Persistent identity of one Tier 1 Quorum replication group.
    ReplicaGroupId,
    "replica group ID must be 32 lowercase hex digits and nonzero"
);
