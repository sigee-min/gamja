//! Compact inline byte storage keeping small keys and values out of the heap allocator.

/// Compact inline byte storage that keeps small keys/values out of the heap allocator
/// while preserving a `Vec<u8>` fallback up to `INLINE` bytes.
#[derive(Clone, Debug)]
pub(crate) enum InlineBytes<const N: usize> {
    Inline { len: u8, bytes: [u8; N] },
    Heap(Vec<u8>),
}

impl<const N: usize> InlineBytes<N> {
    #[inline]
    pub(crate) fn from_slice(src: &[u8]) -> Self {
        if src.len() <= N
            && let Ok(len) = u8::try_from(src.len())
        {
            let mut bytes = [0u8; N];
            bytes[..src.len()].copy_from_slice(src);
            Self::Inline { len, bytes }
        } else {
            Self::Heap(src.to_vec())
        }
    }

    #[inline]
    pub(crate) fn from_vec(v: Vec<u8>) -> Self {
        if v.len() <= N && v.len() <= usize::from(u8::MAX) {
            Self::from_slice(&v)
        } else {
            Self::Heap(v)
        }
    }

    #[inline]
    pub(crate) fn as_slice(&self) -> &[u8] {
        match self {
            Self::Inline { len, bytes } => &bytes[..usize::from(*len)],
            Self::Heap(bytes) => bytes.as_slice(),
        }
    }

    #[inline]
    pub(crate) fn into_vec(self) -> Vec<u8> {
        match self {
            Self::Inline { len, bytes } => bytes[..usize::from(len)].to_vec(),
            Self::Heap(bytes) => bytes,
        }
    }

    #[inline]
    pub(crate) fn len(&self) -> usize {
        match self {
            Self::Inline { len, .. } => usize::from(*len),
            Self::Heap(bytes) => bytes.len(),
        }
    }
}

impl<const N: usize> PartialEq for InlineBytes<N> {
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl<const N: usize> Eq for InlineBytes<N> {}

impl<const N: usize> AsRef<[u8]> for InlineBytes<N> {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl<const N: usize> std::ops::Deref for InlineBytes<N> {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl<const N: usize> From<&[u8]> for InlineBytes<N> {
    fn from(value: &[u8]) -> Self {
        Self::from_slice(value)
    }
}

impl<const N: usize> From<Vec<u8>> for InlineBytes<N> {
    fn from(value: Vec<u8>) -> Self {
        Self::from_vec(value)
    }
}

