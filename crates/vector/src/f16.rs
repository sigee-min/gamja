//! Pure-Rust IEEE-754 binary16 (`f16`) <-> `f32` conversions.

#![forbid(unsafe_code)]

/// Converts an `f32` to IEEE-754 binary16 (`u16` bit pattern) using round-to-nearest-even.
#[inline]
pub fn f32_to_f16(value: f32) -> u16 {
    let bits = value.to_bits();
    let sign = ((bits >> 16) & 0x8000) as u16;
    let exp = ((bits >> 23) & 0xFF) as i32;
    let mant = bits & 0x007F_FFFF;

    if exp == 0xFF {
        if mant == 0 {
            return sign | 0x7C00; // Inf
        }
        // Preserve quiet/signaling NaN payload non-zero.
        let nan_mant = ((mant >> 13) as u16) | 0x0200;
        return sign | 0x7C00 | nan_mant;
    }

    let unbiased_exp = exp - 127;
    if unbiased_exp > 15 {
        return sign | 0x7C00; // Overflow to Inf
    }

    if unbiased_exp >= -14 {
        // Normal f16 number.
        let f16_exp = (unbiased_exp + 15) as u32;
        let round_bit = 0x1000u32;
        let rounded_mant = mant + round_bit - 1 + ((mant >> 13) & 1);
        if rounded_mant >= 0x0080_0000 {
            let next_exp = f16_exp + 1;
            if next_exp >= 31 {
                return sign | 0x7C00;
            }
            return sign | ((next_exp as u16) << 10);
        }
        return sign | ((f16_exp as u16) << 10) | ((rounded_mant >> 13) as u16);
    }

    if unbiased_exp < -25 {
        return sign; // Underflow to signed zero
    }

    // Subnormal f16 number (including rounding up to smallest normal 0x0400).
    let full_mant = mant | 0x0080_0000;
    let shift = (-14 - unbiased_exp) as u32 + 13; // 14..=24
    let half = 1u32 << (shift - 1);
    let mask = (1u32 << shift) - 1;
    let rem = full_mant & mask;
    let mut sub_mant = full_mant >> shift;
    if rem > half || (rem == half && (sub_mant & 1) == 1) {
        sub_mant += 1;
    }
    if sub_mant >= 1024 {
        return sign | 0x0400; // Rounded up to smallest normal
    }
    sign | (sub_mant as u16)
}

/// Converts an IEEE-754 binary16 (`u16` bit pattern) to `f32`.
#[inline]
pub fn f16_to_f32(bits: u16) -> f32 {
    let sign = ((bits & 0x8000) as u32) << 16;
    let exp = (bits >> 10) & 0x1F;
    let mant = bits & 0x03FF;

    if exp == 0 {
        if mant == 0 {
            return f32::from_bits(sign);
        }
        // Subnormal: normalize mantissa into f32 normal range.
        let shift = (mant as u32).leading_zeros() - 22; // 0..=9
        let norm_mant = ((mant as u32) << (shift + 1)) & 0x03FF;
        let f32_exp = (127 - 15 - shift) << 23;
        return f32::from_bits(sign | f32_exp | (norm_mant << 13));
    }

    if exp == 0x1F {
        if mant == 0 {
            return f32::from_bits(sign | 0x7F80_0000);
        }
        return f32::from_bits(sign | 0x7FC0_0000 | ((mant as u32) << 13));
    }

    let f32_exp = ((exp as u32) + (127 - 15)) << 23;
    f32::from_bits(sign | f32_exp | ((mant as u32) << 13))
}

/// Encodes `src` into little-endian `f16` bytes (`dst.len() == src.len() * 2`).
pub fn encode_f16_le(src: &[f32], dst: &mut [u8]) {
    assert_eq!(
        dst.len(),
        src.len() * 2,
        "encode_f16_le buffer size mismatch"
    );
    let (chunks, _) = dst.as_chunks_mut::<2>();
    for (&val, out) in src.iter().zip(chunks.iter_mut()) {
        *out = f32_to_f16(val).to_le_bytes();
    }
}

/// Decodes little-endian `f16` bytes into `dst` (`src.len() == dst.len() * 2`).
pub fn decode_f16_le(src: &[u8], dst: &mut [f32]) {
    assert_eq!(
        src.len(),
        dst.len() * 2,
        "decode_f16_le buffer size mismatch"
    );
    let (chunks, _) = src.as_chunks::<2>();
    for (chunk, out) in chunks.iter().zip(dst.iter_mut()) {
        let bits = u16::from_le_bytes(*chunk);
        *out = f16_to_f32(bits);
    }
}
