//! Frozen deterministic-v1 feature hashing. Changes to normalization, feature
//! boundaries, hashing or arithmetic require a new provider version.
use super::{Embedder, approx_token_count};
use contracts::embedding::{DeterministicVersion, EmbeddingProviderKind, EmbeddingProviderSpec};
use model::{Error, Result};
use unicode_normalization::UnicodeNormalization;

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
        Ok(Self {
            spec,
            seed,
        })
    }

    fn vector(&self, input: &str) -> Vec<f32> {
        let text = input.nfkc().collect::<String>().to_lowercase();
        let mut bins = vec![0i64; self.spec.dims];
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
        bins.into_iter().map(|v| (v as f64 / norm) as f32).collect()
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
        Ok(inputs.iter().map(|s| self.vector(s)).collect())
    }
}

