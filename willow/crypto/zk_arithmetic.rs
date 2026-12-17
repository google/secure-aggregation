// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

/// Computes `((prodand_1 * prodand_2) / q, (prodand_1 * prodand_2) % q)` over the integers
/// without overflowing the intermediate multiplication.
///
/// Requires `q < 2^125`, `prodand_1 < q`, and `prodand_2 < q`.
pub fn multiply_and_divide(prodand_1: u128, prodand_2: u128, q: u128) -> (u128, u128) {
    assert!(q < (1u128 << 125));
    assert!(prodand_1 < q);
    assert!(prodand_2 < q);
    if q < 1u128 << 63 {
        let product = prodand_1 * prodand_2;
        let quotient = product / q;
        let remainder = product - (quotient * q);
        return (quotient, remainder);
    }
    let q = q as i128;
    let prodand_1 = prodand_1 as i128;
    let prodand_2 = prodand_2 as i128;
    let m = 1i128 << 63;
    // Break the prodands and q into higher and lower order bits.
    let d = q >> 63;
    let e = q & (m - 1);
    let hi_1 = prodand_1 >> 63;
    let lo_1 = prodand_1 & (m - 1);
    let hi_2 = prodand_2 >> 63;
    let lo_2 = prodand_2 & (m - 1);
    // Get the coefficients of the product in powers of m.
    let a = hi_1 * hi_2;
    let b = hi_1 * lo_2 + lo_1 * hi_2;
    let c = lo_1 * lo_2;
    // result is congruent to a*m*m + b*m + c mod q.
    let quot1 = a / d;
    let alpha = a - (quot1 * d);
    let beta = b - (quot1 * e);
    // result is congruent to alpha*m*m + beta*m + c mod q, and alpha unlike a is < 2^63.
    let gamma = alpha * m + beta;
    // result is congruent to gamma*m + c mod q.
    let quot2 = gamma / d;
    let delta = gamma - (quot2 * d);
    let epsilon = c - (quot2 * e);
    // result is congruent to delta*m + epsilon mod q and delta is < 2^63.
    let mut remainder = delta * m + epsilon;
    let quot3 = remainder / q;
    remainder -= quot3 * q;
    let mut quotient = quot1 * m + quot2 + quot3;

    // Fix the sign before conversion to u128 as integer division truncates towards zero.
    if remainder < 0 {
        remainder += q;
        quotient -= 1;
    }
    (quotient as u128, remainder as u128)
}

pub fn mod_mult(prodand_1: u128, prodand_2: u128, q: u128) -> u128 {
    multiply_and_divide(prodand_1, prodand_2, q).1
}

/// Computes `(upper, lower)` such that `prodand_1 * prodand_2 = upper * q + lower` with
/// `lower` in `[0, q)`, without overflowing the intermediate multiplication.
///
/// Requires `q < 2^125`, `abs(prodand_1) < q`, and `prodand_2 < q` (enforced by
/// `multiply_and_divide`).
pub fn multiply_and_divide_signed(prodand_1: i128, prodand_2: u128, q: u128) -> (i128, u128) {
    if prodand_1 >= 0 {
        let (upper, lower) = multiply_and_divide(prodand_1 as u128, prodand_2, q);
        (upper as i128, lower)
    } else {
        let (upper, lower) = multiply_and_divide(prodand_1.unsigned_abs(), prodand_2, q);
        if lower == 0 {
            (-(upper as i128), 0)
        } else {
            (-(upper as i128) - 1, q - lower)
        }
    }
}

/// Returns `ceil(log2(x))` for `x > 0` (and `0` for `x == 0`).
pub fn ceil_log_2(x: u128) -> u32 {
    if x <= 1 {
        0
    } else {
        u128::BITS - (x - 1).leading_zeros()
    }
}

/// Converts a slice of `u128` values in `[0, q)` to `i128` values in `[-q/2, q/2]` by subtracting
/// `q` from elements strictly greater than `q / 2`.
///
/// Requires `0 < q <= i128::MAX as u128` and every `v[i] < q`.
pub fn i128_vec_from_u128_vec(v: &[u128], q: u128) -> Vec<i128> {
    assert!(q > 0 && q <= i128::MAX as u128);
    let n = v.len();
    let signed_q = q as i128;
    let half_q = signed_q / 2;
    let mut result = vec![0i128; n];
    for i in 0..n {
        assert!(v[i] < q);
        result[i] = v[i] as i128;
        if result[i] > half_q {
            result[i] -= signed_q;
        }
    }
    result
}

fn trim_trailing_zeros(mut limbs: &[u64]) -> &[u64] {
    while let Some((&0, rest)) = limbs.split_last() {
        limbs = rest;
    }
    limbs
}

/// Multiplies a little-endian base-2^64 unsigned integer `a` by `b`.
///
/// Returns a canonical representation with no trailing zero limbs (zero is represented as `[]`).
pub fn big_mul_u64(a: &[u64], b: u64) -> Vec<u64> {
    let a = trim_trailing_zeros(a);
    if b == 0 || a.is_empty() {
        return Vec::new();
    }
    let b = b as u128;
    let mut out = Vec::with_capacity(a.len() + 1);
    let mut carry = 0u128;
    for &limb in a {
        let prod = (limb as u128) * b + carry;
        out.push(prod as u64);
        carry = prod >> 64;
    }
    if carry > 0 {
        out.push(carry as u64);
    }
    out
}

/// Returns `2^exp` as a canonical little-endian base-2^64 unsigned integer.
pub fn big_pow2(exp: u32) -> Vec<u64> {
    let word = (exp / 64) as usize;
    let bit = exp % 64;
    let mut out = vec![0u64; word + 1];
    out[word] = 1u64 << bit;
    out
}

/// Compares two little-endian base-2^64 unsigned integers (ignoring any trailing zero limbs),
/// returning `true` iff `a >= b`.
pub fn big_ge(a: &[u64], b: &[u64]) -> bool {
    let a = trim_trailing_zeros(a);
    let b = trim_trailing_zeros(b);
    if a.len() != b.len() {
        return a.len() > b.len();
    }
    for (&x, &y) in a.iter().zip(b.iter()).rev() {
        if x != y {
            return x > y;
        }
    }
    true
}

/// Reduces a 256-bit little-endian unsigned integer modulo `q`.
///
/// Requires `0 < q < 2^125` (per `mod_mult`).
pub fn reduce_u256_le_mod_q(bytes: &[u8; 32], q: u128) -> u128 {
    assert!(q > 0);
    let mut lo_bytes = [0u8; 16];
    lo_bytes.copy_from_slice(&bytes[..16]);
    let mut hi_bytes = [0u8; 16];
    hi_bytes.copy_from_slice(&bytes[16..]);
    let lo = u128::from_le_bytes(lo_bytes);
    let hi = u128::from_le_bytes(hi_bytes);
    let lo_mod_q = lo % q;
    let hi_mod_q = hi % q;
    let two_pow_128_mod_q = ((u128::MAX % q) + 1) % q;
    let hi_term = mod_mult(hi_mod_q, two_pow_128_mod_q, q);
    if lo_mod_q >= q - hi_term {
        lo_mod_q - (q - hi_term)
    } else {
        lo_mod_q + hi_term
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use googletest::{gtest, verify_eq};

    #[gtest]
    fn test_multiply_and_divide_small() -> googletest::Result<()> {
        let q = 1000_000_009;
        let a = 1000_000_001;
        let b = 1000_000_007;
        let (quot, rem) = multiply_and_divide(a, b, q);
        verify_eq!(rem, 16)?;
        verify_eq!(quot, 999_999_999)?;
        Ok(())
    }

    #[gtest]
    fn test_multiply_and_divide_large() -> googletest::Result<()> {
        let q = 161803398874989484820458683;
        let a = 31415926535897932384626433;
        let b = 27182818284590452353602874;
        let (quot, rem) = multiply_and_divide(a, b, q);
        verify_eq!(rem, 10914181099362234268679427)?;
        verify_eq!(quot, 5277846004502927374273205)?;

        // Near the 2^125 upper bound, including large `gamma = alpha * m + beta`.
        let max_q = (1u128 << 125) - 1;
        let p1 = ((1u128 << 62) - 5) * (1u128 << 63) + ((1u128 << 63) - 1);
        let p2 = max_q - 1;
        let (quot, rem) = multiply_and_divide(p1, p2, max_q);
        verify_eq!(quot, 42535295865117307896028337781551923198)?;
        verify_eq!(rem, 36893488147419103232)?;

        let high_gamma_q = ((1u128 << 62) - 1) << 63;
        let (quot, rem) = multiply_and_divide(p1, p1, high_gamma_q);
        verify_eq!(quot, 42535295865117307868358221670987595792)?;
        verify_eq!(rem, 221360928884514619393)?;
        Ok(())
    }

    #[gtest]
    fn test_multiply_and_divide_signed() -> googletest::Result<()> {
        let q1 = 5038389;
        let q2 = 32114114030296089647;
        let q = q1 * q2;
        let a = 31415926535897932384626433;
        let b = 27182818284590452353602874;
        let (quot, rem) = multiply_and_divide_signed(a, b, q);
        verify_eq!(rem, 10914181099362234268679427)?;
        verify_eq!(quot, 5277846004502927374273205)?;
        let (quot, rem) = multiply_and_divide_signed(-a, b, q);
        verify_eq!(rem, 150889217775627250551779256)?;
        verify_eq!(quot, -5277846004502927374273206)?;
        let (quot, rem) = multiply_and_divide_signed(-(12345 * q1 as i128), q2, q);
        verify_eq!(rem, 0)?;
        verify_eq!(quot, -12345)?;
        Ok(())
    }

    #[gtest]
    fn test_ceil_log_2() -> googletest::Result<()> {
        verify_eq!(ceil_log_2(0), 0)?;
        verify_eq!(ceil_log_2(1), 0)?;
        verify_eq!(ceil_log_2(2), 1)?;
        verify_eq!(ceil_log_2(3), 2)?;
        verify_eq!(ceil_log_2(4), 2)?;
        verify_eq!(ceil_log_2(5), 3)?;
        verify_eq!(ceil_log_2(1u128 << 127), 127)?;
        verify_eq!(ceil_log_2((1u128 << 127) + 1), 128)?;
        verify_eq!(ceil_log_2(u128::MAX), 128)?;
        Ok(())
    }

    #[gtest]
    fn test_i128_vec_from_u128_vec() -> googletest::Result<()> {
        let q = 1000_000_009;
        let unsigned_vector = [1, 1000_000_007, 3, 1000_000_005];
        let expected_signed_vector = [1, -2, 3, -4];
        let resultant_signed_vector = i128_vec_from_u128_vec(&unsigned_vector, q);
        verify_eq!(resultant_signed_vector, expected_signed_vector)?;

        let max_q = i128::MAX as u128;
        let half_q = max_q / 2;
        verify_eq!(
            i128_vec_from_u128_vec(&[0, half_q, half_q + 1, max_q - 1], max_q),
            vec![0, half_q as i128, -(half_q as i128), -1]
        )?;
        Ok(())
    }

    #[gtest]
    #[should_panic]
    fn test_i128_vec_from_u128_vec_rejects_zero_q() {
        let _ = i128_vec_from_u128_vec(&[], 0);
    }

    #[gtest]
    #[should_panic]
    fn test_i128_vec_from_u128_vec_rejects_q_above_i128_max() {
        let _ = i128_vec_from_u128_vec(&[0], (i128::MAX as u128) + 1);
    }

    #[gtest]
    #[should_panic]
    fn test_i128_vec_from_u128_vec_rejects_value_at_least_q() {
        let _ = i128_vec_from_u128_vec(&[1000_000_009], 1000_000_009);
    }

    #[gtest]
    fn test_big_mul_u64() -> googletest::Result<()> {
        verify_eq!(big_mul_u64(&[], 7), Vec::<u64>::new())?;
        verify_eq!(big_mul_u64(&[0], 1), Vec::<u64>::new())?;
        verify_eq!(big_mul_u64(&[0, 0], 7), Vec::<u64>::new())?;
        verify_eq!(big_mul_u64(&[1, 2], 0), Vec::<u64>::new())?;
        verify_eq!(big_mul_u64(&[1, 0], 1), vec![1])?;
        verify_eq!(big_mul_u64(&[0, 1, 0], 2), vec![0, 2])?;
        verify_eq!(big_mul_u64(&[u64::MAX], 2), vec![u64::MAX - 1, 1])?;
        verify_eq!(big_mul_u64(&[u64::MAX, u64::MAX], u64::MAX), vec![1, u64::MAX, u64::MAX - 1])?;
        Ok(())
    }

    #[gtest]
    fn test_big_pow2() -> googletest::Result<()> {
        verify_eq!(big_pow2(0), vec![1])?;
        verify_eq!(big_pow2(63), vec![1u64 << 63])?;
        verify_eq!(big_pow2(64), vec![0, 1])?;
        verify_eq!(big_pow2(128), vec![0, 0, 1])?;
        Ok(())
    }

    #[gtest]
    fn test_big_ge() -> googletest::Result<()> {
        verify_eq!(big_ge(&[], &[]), true)?;
        verify_eq!(big_ge(&[0], &[]), true)?;
        verify_eq!(big_ge(&[], &[0, 0]), true)?;
        verify_eq!(big_ge(&[5, 1], &[5, 1]), true)?;
        verify_eq!(big_ge(&[5, 1, 0], &[5, 1]), true)?;
        verify_eq!(big_ge(&[1, 0], &[2]), false)?;
        verify_eq!(big_ge(&[2], &[1, 0]), true)?;
        verify_eq!(big_ge(&[0, 1], &[u64::MAX]), true)?;
        verify_eq!(big_ge(&[u64::MAX], &[0, 1]), false)?;
        verify_eq!(big_ge(&[0, 2], &[u64::MAX, 1]), true)?;
        verify_eq!(big_ge(&[u64::MAX, 1], &[0, 2]), false)?;
        verify_eq!(big_ge(&[2, 1], &[1, 1]), true)?;
        verify_eq!(big_ge(&[1, 1], &[2, 1]), false)?;
        Ok(())
    }

    #[gtest]
    fn test_reduce_u256_le_mod_q() -> googletest::Result<()> {
        let mut just_hi_one = [0u8; 32];
        just_hi_one[16] = 1;
        let all_ff = [0xffu8; 32];
        let mut seq = [0u8; 32];
        for (i, byte) in seq.iter_mut().enumerate() {
            *byte = i as u8;
        }

        verify_eq!(reduce_u256_le_mod_q(&all_ff, 1), 0)?;
        verify_eq!(reduce_u256_le_mod_q(&all_ff, 2), 1)?;
        verify_eq!(reduce_u256_le_mod_q(&just_hi_one, 2), 0)?;
        verify_eq!(reduce_u256_le_mod_q(&just_hi_one, 3), 1)?;

        let small_q = 1000_000_009u128;
        verify_eq!(reduce_u256_le_mod_q(&just_hi_one, small_q), 569032337)?;
        verify_eq!(reduce_u256_le_mod_q(&all_ff, small_q), 637501395)?;
        verify_eq!(reduce_u256_le_mod_q(&seq, small_q), 769762575)?;

        let prod_q = 281474976546817u128 * 281474975662081u128;
        verify_eq!(reduce_u256_le_mod_q(&just_hi_one, prod_q), 39611668810384024226579152878)?;
        verify_eq!(reduce_u256_le_mod_q(&all_ff, prod_q), 3773226978674161073940340165)?;
        verify_eq!(reduce_u256_le_mod_q(&seq, prod_q), 59083223513930674072648016947)?;

        let big_q = (1u128 << 125) - 1;
        verify_eq!(reduce_u256_le_mod_q(&just_hi_one, big_q), 8)?;
        verify_eq!(reduce_u256_le_mod_q(&all_ff, big_q), 63)?;
        verify_eq!(reduce_u256_le_mod_q(&seq, big_q), 10628427331279139089490408730394790280)?;

        // Exercises the carry-wrapping branch `lo_mod_q >= q - hi_term` near q = 2^125 - 1.
        let mut both_max = [0u8; 32];
        both_max[..16].copy_from_slice(&(big_q - 1).to_le_bytes());
        both_max[16..].copy_from_slice(&(big_q - 1).to_le_bytes());
        verify_eq!(reduce_u256_le_mod_q(&both_max, big_q), 42535295865117307932921825928971026422)?;
        // Exercises the exact equality boundary `lo_mod_q == q - hi_term` (where 2^128 % big_q = 8).
        let mut exact_multiple = [0u8; 32];
        exact_multiple[..16].copy_from_slice(&(big_q - 8).to_le_bytes());
        exact_multiple[16] = 1;
        verify_eq!(reduce_u256_le_mod_q(&exact_multiple, big_q), 0)?;
        Ok(())
    }
}
