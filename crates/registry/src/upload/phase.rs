use super::*;

/// Persisted spelling participates in the content revision. Only a JSON
/// string is valid (serde enums also accept externally tagged objects).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum UploadPhase {
    Active,
    Finalizing,
    Complete,
    Canceled,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Terminal {
    Published,
    Private,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Close {
    Begin,
    Resume,
    Replay,
}

impl UploadPhase {
    pub(super) fn decode<'de, D: serde::Deserializer<'de>>(
        input: D,
    ) -> std::result::Result<Self, D::Error> {
        let name = <&str>::deserialize(input)?;
        Self::deserialize(serde::de::value::StrDeserializer::new(name))
    }

    pub(crate) fn append(self, closing: bool) -> Result<Self> {
        match self {
            Self::Active => Ok(if closing { Self::Finalizing } else { self }),
            Self::Finalizing | Self::Complete | Self::Canceled => Err(Error::unknown()),
        }
    }

    pub(crate) fn reset(self) -> Result<Self> {
        match self {
            Self::Finalizing => Ok(Self::Active),
            Self::Active | Self::Complete | Self::Canceled => Err(Error::unknown()),
        }
    }

    pub(crate) fn publish(self) -> Result<Self> {
        match self {
            Self::Finalizing => Ok(Self::Complete),
            Self::Active | Self::Complete | Self::Canceled => Err(Error::unknown()),
        }
    }

    pub(crate) fn terminal(self) -> Option<Terminal> {
        match self {
            Self::Active | Self::Finalizing => None,
            Self::Complete => Some(Terminal::Published),
            Self::Canceled => Some(Terminal::Private),
        }
    }

    /// A terminal winner is immutable. Retirement may drain either winner.
    pub(crate) fn cancel(self) -> Self {
        match self.terminal() {
            None => Self::Canceled,
            Some(_) => self,
        }
    }
}

impl Upload {
    pub(crate) fn close(&self, digest: &str) -> Result<Close> {
        match self.phase {
            UploadPhase::Active => Ok(Close::Begin),
            UploadPhase::Finalizing => Ok(Close::Resume),
            UploadPhase::Complete if self.digest.as_deref() == Some(digest) => Ok(Close::Replay),
            UploadPhase::Complete | UploadPhase::Canceled => Err(Error::unknown()),
        }
    }

    pub(crate) fn replay(&self, digest: &str) -> Result<()> {
        match self.close(digest)? {
            Close::Replay => Ok(()),
            Close::Begin | Close::Resume => Err(Error::unknown()),
        }
    }
}
