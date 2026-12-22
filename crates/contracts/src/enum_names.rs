macro_rules! wire_enum {
    ($(#[$meta:meta])* $vis:vis enum $name:ident {
        $($(#[$vmeta:meta])* $var:ident => $text:literal,)+
    }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, ::serde::Serialize, ::serde::Deserialize)]
        $vis enum $name { $($(#[$vmeta])* #[serde(rename = $text)] $var,)+ }
        impl $name {
            /// Canonical string representation matching the Serde name.
            #[inline]
            #[must_use]
            pub const fn as_str(self) -> &'static str { match self { $(Self::$var => $text,)+ } }
        }
        impl ::std::fmt::Display for $name {
            fn fmt(&self, f: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result {
                f.write_str(self.as_str())
            }
        }
    };
    ($(#[$meta:meta])* $vis:vis enum $name:ident ($err:ident, $msg:literal) {
        $($(#[$vmeta:meta])* $var:ident => $text:literal,)+
    }) => {
        $crate::enum_names::wire_enum! {
            $(#[$meta])* $vis enum $name { $($(#[$vmeta])* $var => $text,)+ }
        }
        impl $name {
            /// Parses a canonical string representation (case-sensitive).
            pub fn parse(raw: &str) -> $crate::branch_stack::StackBranchResult<Self> {
                match raw {
                    $($text => Ok(Self::$var),)+
                    _ => Err($crate::branch_stack::StackBranchError::$err(format!(
                        concat!($msg, " '{0}'"),
                        raw
                    ))),
                }
            }
        }
    };
    ($(#[$meta:meta])* $vis:vis enum $name:ident ($norm:expr, $prefix:literal, $quote:literal) {
        $($(#[$vmeta:meta])* $var:ident => $text:literal $(| $alias:literal)*,)+
    }) => {
        $crate::enum_names::wire_enum! {
            $(#[$meta])* #[derive(Default, PartialOrd, Ord)]
            $vis enum $name { $($(#[$vmeta])* $var => $text,)+ }
        }
        impl $name {
            /// Parse a value case-insensitively; fails closed on unknown or empty values.
            pub fn parse_str(value: &str) -> ::model::Result<Self> {
                let key = ($norm)(value);
                $(if key.eq_ignore_ascii_case($text) $(|| key.eq_ignore_ascii_case($alias))* {
                    return Ok(Self::$var);
                })+
                let names = &[$($text, $($alias,)*)+];
                Err($crate::controller::unknown_err($prefix, $quote, value, names))
            }
        }
        impl ::std::str::FromStr for $name {
            type Err = ::model::Error;
            fn from_str(s: &str) -> ::model::Result<Self> { Self::parse_str(s) }
        }
    };
}
pub(crate) use wire_enum;
