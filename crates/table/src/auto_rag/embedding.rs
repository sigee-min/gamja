//! Frozen deterministic-v1 feature hashing. Changes to normalization, feature
//! boundaries, hashing or arithmetic require a new provider version.
use super::{Embedder, approx_token_count};
use contracts::embedding::{DeterministicVersion, EmbeddingProviderKind, EmbeddingProviderSpec};
use model::{Error, Result};
use std::borrow::Cow;
use unicode_normalization::{IsNormalized, UnicodeNormalization, is_nfkc_quick};

struct Scratch {
    bins: Vec<i64>,
    nfkc: String,
    lower: String,
}

impl Scratch {
    fn new(dims: usize) -> Self {
        Self {
            bins: vec![0i64; dims],
            nfkc: String::new(),
            lower: String::new(),
        }
    }
}

fn needs_lowercase(c: char) -> bool {
    if c.is_ascii() {
        return c.is_ascii_uppercase();
    }
    let mut l = c.to_lowercase();
    l.next() != Some(c) || l.next().is_some()
}

/// Exact equivalent of `input.nfkc().collect::<String>().to_lowercase()`, reusing scratch buffers
/// when normalization or lowercasing modifies the input. Only U+03A3 (`Σ`) has locale-independent
/// contextual lowercasing in Unicode SpecialCasing, so inputs containing it after NFKC delegate
/// directly to `str::to_lowercase` without holding the previous `lower` buffer live.
fn normalize<'a>(input: &'a str, nfkc: &'a mut String, lower: &'a mut String) -> Cow<'a, str> {
    if input.is_ascii() {
        if !input.bytes().any(|b| b.is_ascii_uppercase()) {
            return Cow::Borrowed(input);
        }
        lower.clear();
        lower.reserve(input.len());
        lower.push_str(input);
        lower.make_ascii_lowercase();
        return Cow::Borrowed(lower);
    }
    let normalized = if is_nfkc_quick(input.chars()) == IsNormalized::Yes {
        input
    } else {
        nfkc.clear();
        nfkc.reserve(input.len());
        nfkc.extend(input.nfkc());
        nfkc.as_str()
    };
    if normalized.contains('Σ') {
        return Cow::Owned(normalized.to_lowercase());
    }
    let Some((i, _)) = normalized.char_indices().find(|&(_, c)| needs_lowercase(c)) else {
        return Cow::Borrowed(normalized);
    };
    lower.clear();
    lower.reserve(normalized.len());
    lower.push_str(&normalized[..i]);
    for c in normalized[i..].chars() {
        lower.extend(c.to_lowercase());
    }
    Cow::Borrowed(lower)
}

pub struct DeterministicV1 {
    spec: EmbeddingProviderSpec,
    seed: u64,
}
impl DeterministicV1 {
    pub fn from_spec(spec: EmbeddingProviderSpec) -> Result<Self> {
        let EmbeddingProviderKind::Deterministic {
            version: DeterministicVersion::V1,
            seed,
        } = spec.kind
        else {
            return Err(Error::InvalidArgument("expected deterministic-v1".into()));
        };
        spec.validate("local")?;
        Ok(Self { spec, seed })
    }

    fn vector(&self, input: &str, scratch: &mut Scratch, reset_bins: bool) -> Vec<f32> {
        if reset_bins {
            scratch.bins.fill(0);
        }
        let text = normalize(input, &mut scratch.nfkc, &mut scratch.lower);
        let bins = &mut scratch.bins;
        // Domain-separated word and Unicode scalar trigram features. Explicit
        // little-endian decoding and modulo before narrowing also cover 32-bit.
        let mut add = |tag: u8, bytes: &[u8]| {
            let mut hash = blake3::Hasher::new();
            hash.update(&self.seed.to_le_bytes())
                .update(&[tag])
                .update(bytes);
            let mut prefix = [0; 8];
            prefix.copy_from_slice(&hash.finalize().as_bytes()[..8]);
            let h = u64::from_le_bytes(prefix);
            let index = ((h >> 1) % bins.len() as u64) as usize;
            bins[index] += if h & 1 == 0 { 1 } else { -1 };
        };
        for token in text
            .split(|c: char| !c.is_alphanumeric())
            .filter(|t| !t.is_empty())
        {
            add(0, token.as_bytes());
        }
        for ((start, _), (end, c)) in text.char_indices().zip(text.char_indices().skip(2)) {
            add(1, &text.as_bytes()[start..end + c.len_utf8()]);
        }
        let norm = bins
            .iter()
            .map(|&v| (v as f64) * (v as f64))
            .sum::<f64>()
            .sqrt()
            .max(1.);
        bins.iter().map(|&v| (v as f64 / norm) as f32).collect()
    }
}
impl Embedder for DeterministicV1 {
    fn spec(&self) -> &EmbeddingProviderSpec {
        &self.spec
    }
    fn embed(&self, inputs: &[&str]) -> Result<Vec<Vec<f32>>> {
        if inputs
            .iter()
            .any(|s| approx_token_count(s) > self.spec.max_input_tokens)
        {
            return Err(Error::InvalidArgument(
                "embedding input exceeds provider token limit".into(),
            ));
        }
        if inputs.is_empty() {
            return Ok(Vec::new());
        }
        let mut scratch = Scratch::new(self.spec.dims);
        Ok(inputs
            .iter()
            .enumerate()
            .map(|(i, s)| self.vector(s, &mut scratch, i > 0))
            .collect())
    }
}
