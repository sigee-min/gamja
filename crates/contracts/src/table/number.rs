//! Canonical finite decimal parser, comparison, and order-preserving key byte encoding.

use model::{Error, Result};
use std::cmp::Ordering;

/// Maximum string length for a decimal number literal (`N` or `Ns`).
pub const MAX_NUMBER_STR_BYTES: usize = 128;

/// Maximum decimal exponent magnitude supported by canonical number encoding.
pub const MAX_NUMBER_EXPONENT: i32 = 100_000;

/// Compare two decimal number strings numerically without floating-point loss.
pub fn cmp_number_str(a: &str, b: &str) -> Result<Ordering> {
    Ok(CanonicalNumber::parse(a)?.cmp(&CanonicalNumber::parse(b)?))
}

/// Encode a decimal number string into an order-preserving, prefix-free byte representation.
pub fn encode_canonical_number(raw: &str, out: &mut Vec<u8>) -> Result<()> {
    CanonicalNumber::parse(raw)?.encode_order_bytes(out);
    Ok(())
}

/// Normalized finite base-10 scientific representation `sign * 0.<digits> * 10^exponent`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CanonicalNumber {
    negative: bool,
    exponent: i32,
    digits: Vec<u8>,
}

impl CanonicalNumber {
    /// Normalize a decimal literal for comparison and hashing.
    pub fn parse(raw: &str) -> Result<Self> {
        if raw.is_empty() || raw.len() > MAX_NUMBER_STR_BYTES || !raw.is_ascii() {
            return Err(Error::InvalidArgument(
                "number must be 1..=128 ASCII characters".into(),
            ));
        }
        let bytes = raw.as_bytes();
        let mut idx = 0usize;
        let negative = match bytes[0] {
            b'-' => {
                idx += 1;
                true
            }
            b'+' => {
                idx += 1;
                false
            }
            _ => false,
        };
        let rest = &raw[idx..];
        let (mantissa, exp_part) = match rest.find(['e', 'E']) {
            Some(pos) => (&rest[..pos], Some(&rest[pos + 1..])),
            None => (rest, None),
        };
        if mantissa.is_empty() {
            return Err(Error::InvalidArgument("invalid decimal mantissa".into()));
        }
        let (int_part, frac_part) = match mantissa.find('.') {
            Some(pos) => (&mantissa[..pos], Some(&mantissa[pos + 1..])),
            None => (mantissa, None),
        };
        if int_part.is_empty() && frac_part.is_none_or(str::is_empty) {
            return Err(Error::InvalidArgument(
                "decimal mantissa lacks digits".into(),
            ));
        }
        if !int_part.bytes().all(|b| b.is_ascii_digit())
            || frac_part.is_some_and(|f| !f.bytes().all(|b| b.is_ascii_digit()))
        {
            return Err(Error::InvalidArgument(
                "decimal mantissa contains non-digits".into(),
            ));
        }
        let explicit_exp: i32 = match exp_part {
            Some(exp) => exp
                .parse::<i32>()
                .map_err(|_| Error::InvalidArgument("invalid decimal exponent".into()))?,
            None => 0,
        };

        let mut all_digits = Vec::with_capacity(int_part.len() + frac_part.map_or(0, str::len));
        all_digits.extend_from_slice(int_part.as_bytes());
        if let Some(frac) = frac_part {
            all_digits.extend_from_slice(frac.as_bytes());
        }
        Self::normalize(negative, all_digits, int_part.len(), explicit_exp)
    }

    /// Construct an exact result from unsigned base-ten digits times ten to the scale.
    pub fn from_scaled_digits(negative: bool, mut digits: Vec<u8>, scale: i32) -> Result<Self> {
        if digits.iter().any(|&d| d > 9) {
            return Err(Error::InvalidArgument("invalid decimal digit".into()));
        }
        for digit in &mut digits {
            *digit += b'0';
        }
        let len = digits.len();
        Self::normalize(negative, digits, len, scale)
    }

    fn normalize(
        negative: bool,
        mut digits: Vec<u8>,
        point: usize,
        explicit_exp: i32,
    ) -> Result<Self> {
        let Some(first) = digits.iter().position(|&b| b != b'0') else {
            return Ok(Self {
                negative: false,
                exponent: 0,
                digits: Vec::new(),
            });
        };
        digits.drain(..first);
        while digits.last() == Some(&b'0') {
            digits.pop();
        }
        let shift = i32::try_from(point)
            .and_then(|p| Ok(p - i32::try_from(first)?))
            .map_err(|_| Error::InvalidArgument("decimal position out of bounds".into()))?;
        let exponent = explicit_exp
            .checked_add(shift)
            .filter(|e| (-MAX_NUMBER_EXPONENT..=MAX_NUMBER_EXPONENT).contains(e))
            .ok_or(Error::InvalidArgument(
                "decimal exponent out of bounds".into(),
            ))?;
        if digits.len() + usize::from(negative) > MAX_NUMBER_STR_BYTES {
            return Err(Self::too_long());
        }
        Ok(Self {
            negative,
            exponent,
            digits,
        })
    }

    fn too_long() -> Error {
        Error::InvalidArgument("arithmetic result exceeds max number string length".into())
    }

    fn scale(&self) -> i32 {
        self.exponent - self.digits.len() as i32
    }

    /// Sign, unsigned base-ten digits and exponent of the least significant digit.
    /// The checked scientific exponent and 128-byte precision bound keep the scale in i32.
    pub fn into_scaled_digits(mut self) -> (bool, Vec<u8>, i32) {
        let scale = self.scale();
        for digit in &mut self.digits {
            *digit -= b'0';
        }
        (self.negative, self.digits, scale)
    }

    /// Render within the literal budget, preserving ordinary update expression formatting.
    pub fn render(&self) -> Result<String> {
        if self.is_zero() {
            return Ok("0".into());
        }
        let sign = if self.negative { "-" } else { "" };
        let digits = std::str::from_utf8(&self.digits)
            .map_err(|_| Error::InvalidArgument("invalid decimal digits".into()))?;
        let scale = self.scale();
        let room = MAX_NUMBER_STR_BYTES - sign.len() - digits.len();
        if (0..=16).contains(&scale) && scale as usize <= room {
            return Ok(format!("{sign}{digits}{}", "0".repeat(scale as usize)));
        }
        if scale < 0 && self.exponent > 0 && room >= 1 {
            let (whole, fraction) = digits.split_at(self.exponent as usize);
            return Ok(format!("{sign}{whole}.{fraction}"));
        }
        // Outside the digits, moving the point toward the exponent minimizes
        // the suffix. An interior point costs a dot and cannot beat the nearer
        // endpoint. Extra padding costs at least as much as it saves in exponent
        // digits unless it removes the suffix entirely (plain notation).
        let suffix_len = |power: i32| {
            2 + usize::from(power < 0) + power.unsigned_abs().checked_ilog10().unwrap_or(0) as usize
        };
        let integer_cost = suffix_len(scale);
        if self.exponent <= 0 {
            let padding = (-self.exponent) as usize;
            if scale >= -32 && padding + 2 <= room {
                return Ok(format!("{sign}0.{}{digits}", "0".repeat(padding)));
            }
            if padding < room && integer_cost > room {
                return Ok(format!("{sign}.{}{digits}", "0".repeat(padding)));
            }
            if self.exponent < 0 && integer_cost > room {
                let shifted_cost = 1 + suffix_len(self.exponent);
                if shifted_cost <= room {
                    return Ok(format!("{sign}.{digits}e{}", self.exponent));
                }
            }
        }
        if integer_cost > room {
            return Err(Self::too_long());
        }
        Ok(format!("{sign}{digits}e{scale}"))
    }

    /// Decode one prefix-free number, preserving the remainder of a composite key.
    pub fn decode_order_bytes(input: &[u8]) -> Result<(String, &[u8])> {
        let (&tag, payload) = input
            .split_first()
            .ok_or_else(|| Error::corruption("missing encoded number sign"))?;
        let mask = match tag {
            0x01 => 0xff,
            0x02 => return Ok(("0".into(), payload)),
            0x03 => 0,
            _ => return Err(Error::corruption("invalid encoded number sign")),
        };
        let negative = mask != 0;
        let (bits, rest) = payload
            .split_first_chunk::<4>()
            .ok_or_else(|| Error::corruption("truncated encoded number exponent"))?;
        let exponent = (u32::from_be_bytes(bits.map(|b| b ^ mask)) ^ 0x8000_0000) as i32;
        if !(-MAX_NUMBER_EXPONENT..=MAX_NUMBER_EXPONENT).contains(&exponent) {
            return Err(Error::corruption("encoded number exponent out of bounds"));
        }

        let limit = MAX_NUMBER_STR_BYTES - usize::from(negative);
        let len = rest
            .iter()
            .take(limit + 1)
            .position(|&b| b == mask)
            .ok_or_else(|| Error::corruption("missing or out-of-bounds number terminator"))?;
        let digits: Vec<_> = rest[..len].iter().map(|b| b ^ mask).collect();
        if digits.is_empty()
            || digits.first() == Some(&b'0')
            || digits.last() == Some(&b'0')
            || !digits.iter().all(u8::is_ascii_digit)
        {
            return Err(Error::corruption("noncanonical encoded number digits"));
        }
        let number = Self {
            negative,
            exponent,
            digits,
        };
        let literal = number
            .render()
            .map_err(|_| Error::corruption("encoded number exceeds literal budget"))?;
        Ok((literal, &rest[len + 1..]))
    }

    fn is_zero(&self) -> bool {
        self.digits.is_empty()
    }

    pub(crate) fn encode_order_bytes(&self, out: &mut Vec<u8>) {
        if self.is_zero() {
            out.push(0x02);
            return;
        }
        if self.negative {
            out.push(0x01);
            let exp_bits = ((self.exponent as u32) ^ 0x8000_0000).to_be_bytes();
            for byte in exp_bits {
                out.push(byte ^ 0xFF);
            }
            for &digit in &self.digits {
                out.push(digit ^ 0xFF);
            }
            out.push(0xFF);
        } else {
            out.push(0x03);
            let exp_bits = ((self.exponent as u32) ^ 0x8000_0000).to_be_bytes();
            out.extend_from_slice(&exp_bits);
            out.extend_from_slice(&self.digits);
            out.push(0x00);
        }
    }
}

impl Ord for CanonicalNumber {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self.is_zero(), other.is_zero()) {
            (true, true) => return Ordering::Equal,
            (true, false) => {
                return if other.negative {
                    Ordering::Greater
                } else {
                    Ordering::Less
                };
            }
            (false, true) => {
                return if self.negative {
                    Ordering::Less
                } else {
                    Ordering::Greater
                };
            }
            (false, false) => {}
        }
        match (self.negative, other.negative) {
            (true, false) => return Ordering::Less,
            (false, true) => return Ordering::Greater,
            _ => {}
        }
        let mag_ord = self
            .exponent
            .cmp(&other.exponent)
            .then_with(|| self.digits.cmp(&other.digits));
        if self.negative {
            mag_ord.reverse()
        } else {
            mag_ord
        }
    }
}

impl PartialOrd for CanonicalNumber {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
