// Copyright 2025 Google LLC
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

use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use rand::RngExt;
use shell_types::{
    get_main_prime_moduli, write_rns_polynomial_to_buffer_128, RnsContextRef, RnsPolynomial,
};
use zk_arithmetic::{
    big_ge, big_mul_u64, big_pow2, ceil_log_2, i128_vec_from_u128_vec, mod_mult,
    multiply_and_divide_signed, reduce_u256_le_mod_q,
};
use zk_linear_innerproduct::{LinearInnerProductProof, LinearInnerProductProverVerifier};
use zk_traits::{
    LinearInnerProductProofStatement, LinearInnerProductProofWitness, RlweRelationProofStatement,
    RlweRelationProofWitness, Transcript, ZeroKnowledgeProver, ZeroKnowledgeVerifier,
};

const MAX_RHOS: usize = 32;

fn unpack_rns_polynomial(
    context: &RnsContextRef,
    rns_polynomial: &RnsPolynomial,
    n: usize,
) -> Result<Vec<u128>, status::StatusError> {
    let mut buf = vec![0 as u64; 2 * n];
    write_rns_polynomial_to_buffer_128(context, rns_polynomial, &mut buf)?;
    let mut coeffs = vec![0 as u128; n];
    for i in 0..n {
        coeffs[i] = ((buf[2 * i + 1] as u128) << 64) + (buf[2 * i] as u128);
    }
    Ok(coeffs)
}

fn scalar_vec_from_u128_vec(v: &[u128], q: u128) -> Vec<Scalar> {
    let half_q = q / 2;
    let scalar_q = Scalar::from(q);
    let n = v.len();
    let mut result = vec![Scalar::from(0 as u64); n];
    for i in 0..n {
        if v[i] > half_q {
            result[i] = Scalar::from(v[i]) - scalar_q;
        } else {
            result[i] = Scalar::from(v[i]);
        }
    }
    result
}

// Returns the smallest number of evaluation points `k <= max_samples` needed so that a nonzero
// polynomial of degree at most `2n - 1` over Z_q (whose smallest prime factor is `min_q_factor`)
// vanishes at all `k` independent uniform points in Z_q with probability at most 2^{-lambda},
// i.e., `min_q_factor^k >= 2^lambda * (2n - 1)^k`.
// Returns `None` if `n == 0`, `min_q_factor <= 2n - 1`, or more than `max_samples` are required.
fn calculate_samples_required(
    n: usize,
    min_q_factor: u64,
    lambda: u32,
    max_samples: usize,
) -> Option<usize> {
    let degree = u64::try_from(n).ok()?.checked_mul(2)?.checked_sub(1)?;
    if min_q_factor <= degree {
        return None;
    }
    if lambda == 0 {
        return Some(0);
    }
    let mut lhs = vec![1u64];
    let mut rhs = big_pow2(lambda);
    for k in 1..=max_samples {
        lhs = big_mul_u64(&lhs, min_q_factor);
        rhs = big_mul_u64(&rhs, degree);
        if big_ge(&lhs, &rhs) {
            return Some(k);
        }
    }
    None
}

// Samples `samples_required` evaluation points `rho` in `[0, q)` from `transcript` using 256-bit
// wide reduction so modulo bias is negligible (< 2^{-131} per sample for q < 2^125).
fn sample_rhos(transcript: &mut impl Transcript, q: u128, samples_required: usize) -> Vec<u128> {
    let mut rho_vec = vec![0u128; MAX_RHOS];
    let mut buf = [0u8; 32];
    for j in 0..samples_required {
        transcript.challenge_bytes(b"rho", &mut buf);
        rho_vec[j] = reduce_u256_le_mod_q(&buf, q);
    }
    rho_vec
}

struct ValidatedStatementParams {
    q: u128,
    samples_required: usize,
}

// Computes `(q, min_q_factor)` from the RNS context's main moduli `qs`, assuming every entry
// in `qs` is prime. Rejects empty `qs`, entries `<= 1`, duplicate moduli (which break CRT unpacking
// in SHELL), or products overflowing `u128`.
fn derive_modulus_from_qs(qs: &[u64]) -> Result<(u128, u64), status::StatusError> {
    let Some(&first) = qs.first() else {
        return Err(status::failed_precondition("RNS context must have at least one modulus."));
    };
    let mut q = 1u128;
    let mut min_q_factor = first;
    for (i, &qi) in qs.iter().enumerate() {
        if qi <= 1 {
            return Err(status::failed_precondition("RNS moduli must be greater than 1."));
        }
        if qs[..i].contains(&qi) {
            return Err(status::failed_precondition("RNS moduli must be distinct."));
        }
        q = q
            .checked_mul(qi as u128)
            .ok_or_else(|| status::failed_precondition("Product of RNS moduli overflows u128."))?;
        min_q_factor = min_q_factor.min(qi);
    }
    Ok((q, min_q_factor))
}

fn check_statement_can_be_handled(
    statement: &RlweRelationProofStatement,
    n: usize,
) -> Result<ValidatedStatementParams, status::StatusError> {
    if n == 0 {
        return Err(status::failed_precondition("n must be positive."));
    }
    // Check that the n of the statement matches that used at construction.
    if n != statement.n {
        return Err(status::failed_precondition(
            "n in statement does not match n specified at construction.",
        ));
    }
    let qs = get_main_prime_moduli(&statement.context)?;
    let (q, min_q_factor) = derive_modulus_from_qs(&qs)?;
    if q >= (1u128 << 125) {
        return Err(status::failed_precondition("Product of RNS moduli must be less than 2^125."));
    }
    let bound_e = statement.bound_e;
    let bound_r = statement.bound_r;
    let q_plus_bounds = q
        .checked_add(bound_e)
        .and_then(|sum| sum.checked_add(bound_r))
        .filter(|&sum| sum <= (1u128 << 127))
        .ok_or_else(|| {
            status::failed_precondition("q + bound_e + bound_r exceeds 2^127 and would overflow.")
        })?;

    // Check that the proof won't overflow.
    let log_q = ceil_log_2(q);
    let log_q_plus_bounds = ceil_log_2(q_plus_bounds);
    let log_bound_w = log_q_plus_bounds + ceil_log_2(n as u128);
    let log_gap = ceil_log_2(2500 * (usize::isqrt(n) as u128 + 1));
    if log_bound_w + log_gap + log_q > 251 {
        return Err(status::failed_precondition(
            "q^2*n^(3/2)*2500 exceeds (or almost exceeds) 2^251 so the proof would overflow.",
        ));
    }
    let samples_required = calculate_samples_required(n, min_q_factor, 128, MAX_RHOS).ok_or_else(
        || {
            status::failed_precondition(
                "Too many samples required to prove the relation. n is too close to min_q_factor, if we can't use a larger modulus or smaller n. We could change the constant MAX_RHOS to be larger.",
            )
        },
    )?;
    Ok(ValidatedStatementParams { q, samples_required })
}

fn evaluate_public_polynomials(
    rho_vec: &[u128],
    a: &[u128],
    c: &[u128],
    n: usize,
    q: u128,
    samples_required: usize,
) -> (Vec<u128>, Vec<u128>, Vec<u128>) {
    let mut arho_vec = vec![0u128; MAX_RHOS];
    let mut crho_vec = vec![0u128; MAX_RHOS];
    let mut prho_vec = vec![0u128; MAX_RHOS];
    for j in 0..samples_required {
        let rho = rho_vec[j];
        // To avoid overflow we must reduce after every set number of additions.
        let gap_between_reductions = 1u128 << (128 - ceil_log_2(q));
        let final_i_mod_gap = (n as u128 - 1) % gap_between_reductions;
        let mut rho_pow = 1u128;
        for i in 0..n {
            arho_vec[j] += mod_mult(a[i], rho_pow, q);
            crho_vec[j] += mod_mult(c[i], rho_pow, q);
            if (i as u128) % gap_between_reductions == final_i_mod_gap {
                arho_vec[j] %= q;
                crho_vec[j] %= q;
            }
            rho_pow = mod_mult(rho_pow, rho, q);
        }
        prho_vec[j] = rho_pow + 1;
    }
    (arho_vec, crho_vec, prho_vec)
}

// Computes the public vector and expected result for the inner product required for the part of the
// RLWE relation proof that is modulo P (i.e. not the range proof part which is added separately).
fn create_public_vec(
    rho_vec: &[u128],
    arho_vec: &[u128],
    crho_vec: &[u128],
    prho_vec: &[u128],
    tau: Scalar,
    q: u128,
    n: usize,
    samples_required: usize,
) -> (Vec<Scalar>, Scalar) {
    let mut tau_pow = Scalar::from(1u128);
    let mut public_vec = vec![Scalar::from(0 as u64); 3 * n + MAX_RHOS + 3 * 128];
    for j in 0..samples_required {
        let rho = rho_vec[j];
        let mut rho_pow = 1u128;
        for i in 0..n {
            public_vec[i] += Scalar::from(mod_mult(arho_vec[j], rho_pow, q)) * tau_pow;
            public_vec[i + n] += Scalar::from(rho_pow) * tau_pow;
            public_vec[i + n + n] += Scalar::from(mod_mult(prho_vec[j], rho_pow, q)) * tau_pow;
            rho_pow = mod_mult(rho_pow, rho, q);
        }
        public_vec[3 * n + j] = -Scalar::from(q) * tau_pow;
        tau_pow = tau_pow * tau;
    }

    // Compute the contribution of the above to the result of the inner product relation
    let mut result = Scalar::from(0 as u64);
    tau_pow = Scalar::from(1u128);
    for j in 0..samples_required {
        result += Scalar::from(crho_vec[j]) * tau_pow;
        tau_pow = tau_pow * tau;
    }

    (public_vec, result)
}

// Updates the public vector and result of the inner product relation with the products required by
// the range proofs. Thus combining them into a single inner product statement.
#[allow(non_snake_case)]
fn update_public_vec_for_range_proof(
    public_vec: &mut Vec<Scalar>,
    result: &mut Scalar,
    R_r: &[Scalar],
    R_e: &[Scalar],
    R_vw: &[Scalar],
    z_r: &[Scalar],
    z_e: &[Scalar],
    z_vw: &[Scalar],
    psi_r: &[Scalar],
    psi_e: &[Scalar],
    psi_vw: &[Scalar],
    n: usize,
    range_comm_offset: usize,
    samples_required: usize,
    transcript: &mut impl Transcript,
) -> () {
    // These range proofs require proving inner products with the same private vector.
    // We can combine the range proof public vectors with the previous ones by adding them
    // multiplied by powers of a 'verifier chosen' challenge phi.
    let mut buf = [0u8; 64];
    transcript.challenge_bytes(b"phi", &mut buf);
    let phi = Scalar::from_bytes_mod_order_wide(&buf);
    let phi2 = phi * phi;
    let phi3 = phi2 * phi;
    for i in 0..n {
        public_vec[i] += R_r[i] * phi;
        public_vec[i + n] += R_e[i] * phi2;
    }
    for i in 0..(n + samples_required) {
        public_vec[i + n + n] += R_vw[i] * phi3;
    }

    // The range proofs equation also involves length 128 innerproducts involving the relevant
    // psi these are included in the last 3*128 entries of the inner product vectors.
    for i in 0..128 {
        public_vec[i + range_comm_offset] = phi * Scalar::from(psi_r[i]);
        public_vec[i + range_comm_offset + 128] = phi2 * Scalar::from(psi_e[i]);
        public_vec[i + range_comm_offset + 256] = phi3 * Scalar::from(psi_vw[i]);
        // Add contributions of the range proofs to the overall inner product result.
        *result += z_r[i] * public_vec[i + range_comm_offset];
        *result += z_e[i] * public_vec[i + range_comm_offset + 128];
        *result += z_vw[i] * public_vec[i + range_comm_offset + 256];
    }
}

// Independent non-zero challenge scalars used to combine the five round commitments.
#[derive(Clone, Copy)]
struct RoundCombinationScalars {
    beta_rev: Scalar,
    beta_wrho: Scalar,
    beta_y_r: Scalar,
    beta_y_e: Scalar,
    beta_y_vw: Scalar,
}

// Samples a non-zero scalar challenge from `transcript` using 512-bit wide reduction.
fn sample_nonzero_challenge_scalar(
    transcript: &mut impl Transcript,
    label: &'static [u8],
) -> Result<Scalar, status::StatusError> {
    const MAX_ATTEMPTS: usize = 64;
    let mut buf = [0u8; 64];
    for _ in 0..MAX_ATTEMPTS {
        transcript.challenge_bytes(label, &mut buf);
        let scalar = Scalar::from_bytes_mod_order_wide(&buf);
        if scalar != Scalar::ZERO {
            return Ok(scalar);
        }
    }
    Err(status::internal("Failed to sample a non-zero challenge scalar from transcript."))
}

fn sample_round_combination_scalars(
    transcript: &mut impl Transcript,
) -> Result<RoundCombinationScalars, status::StatusError> {
    Ok(RoundCombinationScalars {
        beta_rev: sample_nonzero_challenge_scalar(transcript, b"beta_rev")?,
        beta_wrho: sample_nonzero_challenge_scalar(transcript, b"beta_wrho")?,
        beta_y_r: sample_nonzero_challenge_scalar(transcript, b"beta_y_r")?,
        beta_y_e: sample_nonzero_challenge_scalar(transcript, b"beta_y_e")?,
        beta_y_vw: sample_nonzero_challenge_scalar(transcript, b"beta_y_vw")?,
    })
}

// Scales each round's slice of `public_vec` by the inverse of its combination scalar so that
// the inner product with the correspondingly scaled witness slices is preserved.
fn scale_public_vec_for_round_combination(
    public_vec: &mut [Scalar],
    n: usize,
    range_comm_offset: usize,
    betas: &RoundCombinationScalars,
) {
    debug_assert_eq!(range_comm_offset, 3 * n + MAX_RHOS);
    debug_assert_eq!(public_vec.len(), range_comm_offset + 384);

    let inv_rev = betas.beta_rev.invert();
    let inv_wrho = betas.beta_wrho.invert();
    let inv_y_r = betas.beta_y_r.invert();
    let inv_y_e = betas.beta_y_e.invert();
    let inv_y_vw = betas.beta_y_vw.invert();

    for entry in &mut public_vec[0..3 * n] {
        *entry *= inv_rev;
    }
    for entry in &mut public_vec[3 * n..range_comm_offset] {
        *entry *= inv_wrho;
    }
    for entry in &mut public_vec[range_comm_offset..range_comm_offset + 128] {
        *entry *= inv_y_r;
    }
    for entry in &mut public_vec[range_comm_offset + 128..range_comm_offset + 256] {
        *entry *= inv_y_e;
    }
    for entry in &mut public_vec[range_comm_offset + 256..range_comm_offset + 384] {
        *entry *= inv_y_vw;
    }
}

fn combine_round_commitments(
    comm_rev: RistrettoPoint,
    comm_wrho: RistrettoPoint,
    comm_y_r: RistrettoPoint,
    comm_y_e: RistrettoPoint,
    comm_y_vw: RistrettoPoint,
    betas: &RoundCombinationScalars,
) -> RistrettoPoint {
    betas.beta_rev * comm_rev
        + betas.beta_wrho * comm_wrho
        + betas.beta_y_r * comm_y_r
        + betas.beta_y_e * comm_y_e
        + betas.beta_y_vw * comm_y_vw
}

// Generates a binary challenge matrix of n * 128 bits from the given transcript.
pub fn generate_challenge_matrix(
    transcript: &mut impl Transcript,
    label: &'static [u8],
    n: usize,
) -> Vec<u128> {
    let num_bytes = n * 16;
    let mut buf = vec![0u8; num_bytes];
    transcript.challenge_bytes(label, &mut buf);

    let mut result = Vec::<u128>::with_capacity(n);
    for i in 0..n {
        let buf_i = &buf[i * 16..(i + 1) * 16];
        result.push(u128::from_le_bytes(buf_i.try_into().unwrap()));
    }
    result
}

// Applies a challenge matrix R1-R2 to a vector v and checks if the result satisfies the conditions
// for not needing to be rejected. An internal error is returned in the event of rejection otherwise
// the resulting vector z is returned.
//
// To understand the rejection conditions see the comment for generate_range_product.
#[allow(non_snake_case)]
pub fn try_matrices_and_compute_z(
    v: &[i128],
    R1: &[u128],
    R2: &[u128],
    y: &[i128],
    half_loose_bound: i128,
) -> Result<Vec<i128>, status::StatusError> {
    let n = v.len();
    if n != R1.len() || n != R2.len() {
        return Err(status::failed_precondition("R1, R2, and v must have the same length"));
    }
    let mut z = vec![0 as i128; 128];
    for j in 0..128 {
        let mut u = 0i128;
        for i in 0..n {
            if R1[i] & (1u128 << j) != 0 {
                u += v[i];
            }
            if R2[i] & (1u128 << j) != 0 {
                u -= v[i];
            }
        }
        z[j] = u + y[j];
        if u.abs() > half_loose_bound / 128 || z[j].abs() > half_loose_bound {
            return Err(status::internal("Sample Rejected"));
        }
    }
    Ok(z)
}

// Linearly combines the 128 vector challenges of a challenge matrix into a single vector challenge
// uses powers of a scalar challenge psi
#[allow(non_snake_case)]
pub fn flatten_challenge_matrix(
    transcript: &mut impl Transcript,
    R1: Vec<u128>,
    R2: Vec<u128>,
    challenge_label: &'static [u8],
) -> Result<(Vec<Scalar>, Vec<Scalar>), status::StatusError> {
    let n = R1.len();
    if n != R2.len() {
        return Err(status::failed_precondition("R1 and R2 have different lengths"));
    }

    let mut Rplus = vec![0u128; n];
    let mut Rminus = vec![0u128; n];
    let mut Rscalar = vec![Scalar::from(0u64); n];

    let mut psi = [0u128; 128];
    let mut psi_scalar = vec![Scalar::from(0 as u64); 128];
    let mut buf = [0u8; 16];
    for j in 0..128 {
        transcript.challenge_bytes(challenge_label, &mut buf);
        // We only take challenges up to 2^121 so that the sum of 128 of them will fit in a u128.
        psi[j] = u128::from_le_bytes(buf) >> 7;
        psi_scalar[j] = Scalar::from(psi[j]);
    }
    for i in 0..n {
        for j in 0..128 {
            if R1[i] & (1u128 << j) != 0 {
                Rplus[i] += psi[j];
            }
            if R2[i] & (1u128 << j) != 0 {
                Rminus[i] += psi[j];
            }
        }
        Rscalar[i] = Scalar::from(Rplus[i]) - Scalar::from(Rminus[i]);
    }

    Ok((Rscalar, psi_scalar))
}

// Check that loose_bound = bound*2500*sqrt(v.len()+1) fits within an i128.
fn check_loose_bound_will_not_overflow(bound: u128, n: usize) -> Result<(), status::StatusError> {
    let log_loose_bound =
        (bound as f64).log2() + (2500 as f64).log2() + ((u128::isqrt(n as u128) + 1) as f64).log2();
    // We need the log of the loose bound to be less than 127 to fit in an i128, we allow a 0.01 gap
    // to account for machine precision errors.
    if log_loose_bound > 126.99 {
        return Err(status::failed_precondition(
            "The bound requested is too large, the product would overflow",
        ));
    }
    Ok(())
}

// Struct to hold the results of the generate_range_product function.
#[allow(non_snake_case)]
struct RangeProductMetadata {
    R: Vec<Scalar>,
    comm_y: RistrettoPoint,
    y: Vec<Scalar>,
    delta_y: Scalar,
    psi: Vec<Scalar>,
    z: Vec<Scalar>,
}

/// Domain-separated transcript labels for one approximate range proof instance
/// (for `r`, `e`, or `v || w`).
struct RangeProofLabels {
    comm_y: &'static [u8],
    range_matrix: &'static [u8],
    z: &'static [u8],
    psi: &'static [u8],
}

const RANGE_LABELS_R: RangeProofLabels = RangeProofLabels {
    comm_y: b"comm_y_r",
    range_matrix: b"range_matrix_r",
    z: b"z_r",
    psi: b"psi_r",
};

const RANGE_LABELS_E: RangeProofLabels = RangeProofLabels {
    comm_y: b"comm_y_e",
    range_matrix: b"range_matrix_e",
    z: b"z_e",
    psi: b"psi_e",
};

const RANGE_LABELS_VW: RangeProofLabels = RangeProofLabels {
    comm_y: b"comm_y_vw",
    range_matrix: b"range_matrix_vw",
    z: b"z_vw",
    psi: b"psi_vw",
};

fn append_scalar_slice(transcript: &mut impl Transcript, label: &'static [u8], scalars: &[Scalar]) {
    let mut bytes = Vec::with_capacity(scalars.len() * 32);
    for s in scalars {
        bytes.extend_from_slice(s.as_bytes());
    }
    transcript.append_message(label, &bytes);
}

fn append_u128_slice(transcript: &mut impl Transcript, label: &'static [u8], values: &[u128]) {
    let mut bytes = Vec::with_capacity(values.len() * std::mem::size_of::<u128>());
    for &value in values {
        bytes.extend_from_slice(&value.to_le_bytes());
    }
    transcript.append_message(label, &bytes);
}

fn append_statement(
    transcript: &mut impl Transcript,
    statement: &RlweRelationProofStatement,
    q: u128,
    a: &[u128],
    c: &[u128],
) {
    transcript.append_message(b"statement_n", &(statement.n as u64).to_le_bytes());
    transcript.append_message(b"statement_q", &q.to_le_bytes());
    transcript.append_message(b"statement_bound_e", &statement.bound_e.to_le_bytes());
    transcript.append_message(b"statement_bound_r", &statement.bound_r.to_le_bytes());
    transcript.append_message(b"statement_flip_a", &[u8::from(statement.flip_a)]);
    append_u128_slice(transcript, b"statement_a", a);
    append_u128_slice(transcript, b"statement_c", c);
}

// Return the inner product that needs to be checked for the range proof, the commitment to y that
// the verifier will need to verify it and the blinding information required for the proof.
//
// The proof uses the approximate proofs of smallness from https://eprint.iacr.org/2021/1397.pdf.
//
// Let gamma = 2500*sqrt(v.len()).
// The prover first samples a mask y whose entries are uniform in [+- bound*gamma*(1+1/lambda)/2]
// and after commiting to it receives a ternary challenge matrix R from the verifier.
// It then computes vR and z = vR+y. If ||vR|| < bound*gamma/(2*lambda) and
// ||z|| < bound*gamma/lambda, then z can be revealed to the verifier without leaking
// anything about v. If those bounds don't hold then the prover must start again with a different y.
//
// If ||v|| > bound*gamma then the probability of ||z|| < bound*gamma/lambda is negligible.
// Thus the prover need only reveal z to the verifier along with a proof that z = vR+y.
// This function returns z and the required inner product statement to prove that z = vR+y.
#[allow(non_snake_case)]
fn generate_range_product(
    v: &[i128],
    bound: u128,
    prover: &LinearInnerProductProverVerifier,
    start: usize,
    transcript: &mut (impl Transcript + Clone),
    labels: &RangeProofLabels,
) -> Result<RangeProductMetadata, status::StatusError> {
    // Check that computing loose bound does not result in an overflow.
    check_loose_bound_will_not_overflow(bound, v.len())?;

    let mut rng = rand::rng();
    let loose_bound = bound * 2500 * (u128::isqrt(v.len() as u128) + 1);
    let half_loose_bound = (loose_bound / 2) as i128;
    let max_y = half_loose_bound + (half_loose_bound + 127) / 128;
    let possible_y = max_y * 2 + 1;
    // Backup the transcript to restore it in case rejection sampling fails.
    // This way the verifier only needs to check the attempt that ultimately works.
    let transcript_backup = transcript.clone();
    let mut y: Vec<i128>;
    let mut scalar_y = vec![Scalar::from(0 as u64); 128];
    let mut delta_y: Scalar;
    let mut comm_y: RistrettoPoint;
    let mut R1: Vec<u128>;
    let mut R2: Vec<u128>;
    let z: Vec<i128>;
    let mut attempts = 0;
    loop {
        attempts += 1;
        y = (0..128).map(|_| rng.random_range(0..possible_y) as i128).collect();
        for i in 0..128 {
            scalar_y[i] = Scalar::from(y[i] as u128);
            y[i] -= max_y;
            scalar_y[i] -= Scalar::from(max_y as u128);
        }
        delta_y = Scalar::random(&mut rng);
        comm_y = prover.commit_partial(&scalar_y, delta_y, start, start + 128)?;
        transcript.append_message(labels.comm_y, &comm_y.compress().to_bytes());
        // We generate two challenge matrices with uniform 1/0 entries, by adding one and
        // subtracting the other we get a challenge matrix with the correct distribution.
        R1 = generate_challenge_matrix(transcript, labels.range_matrix, v.len());
        R2 = generate_challenge_matrix(transcript, labels.range_matrix, v.len());
        let z_or_error = try_matrices_and_compute_z(v, &R1, &R2, &y, half_loose_bound);
        if z_or_error.is_ok() {
            z = z_or_error.unwrap();
            break;
        }
        if attempts > 1000 {
            for x in v {
                if x.abs() > bound as i128 {
                    return Err(status::failed_precondition(
                        "Provided vector doesn't satisfy the given bound.",
                    ));
                }
            }
            return Err(status::internal(
                "Rejection sampling failed too many times. This should never happen by chance and is likely a bug.",
            ));
        }
        // Restore the backup transcript to try again.
        *transcript = transcript_backup.clone();
    }

    // Adding half_loose_bound makes sure the conversion to u128 is valid.
    let scalar_z: Vec<Scalar> = z
        .into_iter()
        .map(|z| {
            Scalar::from((z + half_loose_bound) as u128) - Scalar::from(half_loose_bound as u128)
        })
        .collect();
    append_scalar_slice(transcript, labels.z, &scalar_z);

    // Flatten the matrix R for the inner product relation, combining the 128 rows.
    let (R, psi) = flatten_challenge_matrix(transcript, R1, R2, labels.psi)?;

    Ok(RangeProductMetadata { R, comm_y, y: scalar_y, delta_y, psi, z: scalar_z })
}

// Verifies the z bound and returns the linear combination of the 128 rows of the range proof
// projection matrix R and a vector psi of the coefficients used in that linear combination.
#[allow(non_snake_case)]
fn generate_range_product_for_verification_and_verify_z_bound(
    n: usize,
    bound: u128,
    comm_y: RistrettoPoint,
    z: &[Scalar; 128],
    transcript: &mut impl Transcript,
    labels: &RangeProofLabels,
) -> Result<(Vec<Scalar>, Vec<Scalar>), status::StatusError> {
    // Check that computing loose bound does not result in an overflow.
    check_loose_bound_will_not_overflow(bound, n)?;

    // Check that the z vector has all entries less than or equal to half_loose_bound.
    let loose_bound = bound * 2500 * (u128::isqrt(n as u128) + 1);
    let half_loose_bound = Scalar::from(loose_bound / 2);
    // Shift so requirement becomes they are between 0 and loose bound.
    let shifted_z: Vec<Scalar> = z.into_iter().map(|x| x + half_loose_bound).collect();
    for i in 0..128 {
        // Convert Scalar to integer as bytes (guaranteed to be 32 little endian bytes).
        let z_bytes = shifted_z[i].as_bytes();
        // Check that the integer is less than the loose bound.
        if z_bytes[16..32] != [0x00; 16]
            || u128::from_le_bytes(z_bytes[0..16].try_into().unwrap()) > loose_bound
        {
            return Err(status::permission_denied(
                "Provided z doesn't satisfy the required uniform bound.",
            ));
        }
    }

    transcript.append_message(labels.comm_y, &comm_y.compress().to_bytes());
    // We generate two challenge matrices with uniform 1/0 entries, by adding one and
    // subtracting the other we get a challenge matrix with the correct distribution.
    let R1 = generate_challenge_matrix(transcript, labels.range_matrix, n);
    let R2 = generate_challenge_matrix(transcript, labels.range_matrix, n);
    append_scalar_slice(transcript, labels.z, z);
    // Flatten the matrix R for the inner product relation, combining the 128 rows.
    flatten_challenge_matrix(transcript, R1, R2, labels.psi)
}

// To prove that there exists small degree n polynomials r and e such that
// -ar+e = c in the ring Z_q[X]/(X^n+1)
// it suffices to prove that there exists small degree n polynomials r,e and v such that
// -ar+e+vp = c mod q where p = X^n + 1.
//
// We will prove this by first committing to r,e and v and selecting a random challenge rho in Z_q and
// checking that -a(rho) *r(rho) + e(rho) + v(rho)*p(rho) + q*wrho = c mod P
// for some integer wrho, with P the modulus of the ristretto group.
// And then proving that r,e,v and wrho are small so there is no wrap around mod P.
#[derive(Clone)]
pub struct RlweRelationProof {
    pub comm_rev: CompressedRistretto,  // commitments to polynomials
    pub comm_wrho: CompressedRistretto, // commitments to the integer wrho
    // commitments to the blinding factors for the range proofs.
    pub comm_y_r: CompressedRistretto,
    pub comm_y_e: CompressedRistretto,
    pub comm_y_vw: CompressedRistretto,
    // Final message of the range proofs.
    pub z_r: Vec<Scalar>,
    pub z_e: Vec<Scalar>,
    pub z_vw: Vec<Scalar>,
    // Proof of the polynomial relation mod P as an inner product proof.
    pub lip_proof: LinearInnerProductProof,
}

pub struct RlweRelationProverVerifier {
    lip: LinearInnerProductProverVerifier,
    n: usize,
}

impl RlweRelationProverVerifier {
    // The seed is public information and must match the seed used to create the verifier that will
    // verify the proof. The size n is the degree if the RLWE polynomials.
    pub fn new(seed: &[u8], n: usize) -> Self {
        Self { lip: LinearInnerProductProverVerifier::new(seed, 3 * (n + 128) + MAX_RHOS), n: n }
    }
}

impl<'a> ZeroKnowledgeProver<RlweRelationProofStatement<'a>, RlweRelationProofWitness<'a>>
    for RlweRelationProverVerifier
{
    type Proof = RlweRelationProof;

    // See comment above RlweRelationProof for more details.
    #[allow(non_snake_case)]
    fn prove(
        &self,
        statement: &RlweRelationProofStatement,
        witness: &RlweRelationProofWitness,
        transcript: &mut (impl Transcript + Clone),
    ) -> Result<Self::Proof, status::StatusError> {
        let ValidatedStatementParams { q, samples_required } =
            check_statement_can_be_handled(statement, self.n)?;

        let n = self.n;
        let bound_e = statement.bound_e;
        let bound_r = statement.bound_r;

        let context = &statement.context;
        // Unpack the polynomials.
        let mut a = unpack_rns_polynomial(context, &statement.a, n)?;
        let c = unpack_rns_polynomial(context, &statement.c, n)?;
        let r = unpack_rns_polynomial(context, &witness.r, n)?;
        let e = unpack_rns_polynomial(context, &witness.e, n)?;
        let v = unpack_rns_polynomial(context, &witness.v, n)?;
        append_statement(transcript, statement, q, &a, &c);
        if statement.flip_a {
            for i in 0..n {
                if a[i] != 0 {
                    a[i] = q - a[i];
                }
            }
        }

        let mut rng = rand::rng();

        let range_comm_offset = 3 * n + MAX_RHOS;

        // Add commit messages for r, e, and v to transcript
        let comm_rev: RistrettoPoint;
        let delta_rev: Scalar;
        let scalar_r = scalar_vec_from_u128_vec(&r, q);
        let scalar_e = scalar_vec_from_u128_vec(&e, q);
        let scalar_v = scalar_vec_from_u128_vec(&v, q);
        {
            let delta_r = Scalar::random(&mut rng);
            let delta_e = Scalar::random(&mut rng);
            let delta_v = Scalar::random(&mut rng);
            let comm_r = self.lip.commit_partial(&scalar_r, delta_r, 0, n)?;
            let comm_e = self.lip.commit_partial(&scalar_e, delta_e, n, 2 * n)?;
            let comm_v = self.lip.commit_partial(&scalar_v, delta_v, 2 * n, 3 * n)?;
            comm_rev = comm_r + comm_e + comm_v;
            delta_rev = delta_r + delta_e + delta_v;
            transcript.append_message(b"witness commitment", &comm_rev.compress().to_bytes());
        }

        // Select points rho at which to test that ar+e+vp = c mod q, where p(X) = X^n + 1.
        let rho_vec = sample_rhos(transcript, q, samples_required);

        let (arho_vec, crho_vec, prho_vec) =
            evaluate_public_polynomials(&rho_vec, &a, &c, n, q, samples_required);

        // Convert r, e, and v to signed vectors mapping values > half_q to (-half_q, -1] modulo q.
        let signed_r = i128_vec_from_u128_vec(&r, q);
        let signed_e = i128_vec_from_u128_vec(&e, q);
        let signed_v = i128_vec_from_u128_vec(&v, q);

        // We must compute the number of wrap arounds that the relation arho*rrho + erho + vrho*prho
        // does. We store this in wrho_vec.
        let mut wrho_vec = vec![0i128; MAX_RHOS];
        for j in 0..samples_required {
            let rho = rho_vec[j];
            // Evaluate the private polynomials at rho.
            // Unlike the other polynomials we are evaluating (a*r) and (v*p) can exceed 2^128 (for large q) so we
            // split the polynomials in this section into upper and lower parts to avoid overflow.
            // We use base q as this will  be convenient in the following calculations and we don't
            // mind the smaller part exceeding q so long as it doesn't overflow the 128bit type.
            //
            // We make the upper part signed so we can represent negative numbers.
            let mut arrho_upper = 0i128;
            let mut arrho_lower = 0u128;
            let mut vprho_upper = 0i128;
            let mut vprho_lower = 0u128;
            let mut erho_upper = 0i128;
            let mut erho_lower = 0u128;
            let mut rho_pow = 1u128;
            for i in 0..n {
                let (upper, lower) =
                    multiply_and_divide_signed(signed_r[i], mod_mult(rho_pow, arho_vec[j], q), q);
                arrho_upper += upper;
                arrho_lower += lower;
                let (upper, lower) = multiply_and_divide_signed(signed_e[i], rho_pow, q);
                erho_upper += upper;
                erho_lower += lower;
                let (upper, lower) =
                    multiply_and_divide_signed(signed_v[i], mod_mult(rho_pow, prho_vec[j], q), q);
                vprho_upper += upper;
                vprho_lower += lower;
                rho_pow = mod_mult(rho_pow, rho, q);
            }

            // Compute wrho = (arho*rrho + erho + vrho*prho - crho)/q i.e. the number of times
            // arho*rrho + erho + vrho*prho wraps around the modulus q. We can then express the
            // relation arho*rrho + erho + vrho*prho = crho mod q, as arho*rrho + erho + vrho*prho
            // = crho + q*wrho over the integers.
            if (arrho_lower + erho_lower + vprho_lower) % q != crho_vec[j] {
                return Err(status::failed_precondition(
                    "The provided witness does not satisfy the relation.",
                ));
            }
            wrho_vec[j] = arrho_upper
                + vprho_upper
                + erho_upper
                + ((arrho_lower + erho_lower + vprho_lower - crho_vec[j]) / q) as i128;
        }

        let delta_w = Scalar::random(&mut rng);
        let bound_w = q * (n as u128);
        let mut scalar_wrho_vec = vec![Scalar::from(0 as u64); MAX_RHOS];
        for j in 0..samples_required {
            scalar_wrho_vec[j] =
                Scalar::from((wrho_vec[j] + (bound_w as i128)) as u128) - Scalar::from(bound_w);
        }
        let comm_wrho =
            self.lip.commit_partial(&scalar_wrho_vec, delta_w, 3 * n, 3 * n + MAX_RHOS)?;
        transcript.append_message(b"w(rho) commitment", &comm_wrho.compress().to_bytes());

        // We will use powers of tau to linearly combine the required polynomial evaluations into
        // one vector.
        let mut buf = [0u8; 16];
        transcript.challenge_bytes(b"tau", &mut buf);
        let tau = Scalar::from(u128::from_le_bytes(buf));

        // We wish to check that a(rho)*r(rho) + e(rho) + v(rho)*p(rho) - q*wrho = c(rho)  for some
        // integer wrho. We can write
        // r(rho) = (vector of coefficients of r) inner product (vector of powers of rho)
        // where the powers of rho are public but the coefficients are private.
        // a(rho) is publically known so we can write
        // a(rho)*r(rho) =
        // (vector of coefficients of r) inner product (a(rho) * (vector of powers of rho))
        // where the first inner prodand is private and the second is public.
        // We can do similarly for v(rho)*p(rho) and e(rho) is just a private vector times the
        // powers of rho.
        // The concatenation of these public vectors we now write into the public_vec for the inner
        // product proof. Followed by the public half of -q*wrho i.e. just the scalar -q (with the relevant tau powers).
        // The expected result of the inner product is also computed here.
        let (mut public_vec, mut result) = create_public_vec(
            &rho_vec,
            &arho_vec,
            &crho_vec,
            &prho_vec,
            tau,
            q,
            n,
            samples_required,
        );

        // Combine v and w into one vector which we can bound with a single range proof.
        let mut signed_vw = signed_v.clone();
        signed_vw.extend(&wrho_vec);

        // Get inner products to prove for range proofs. We then need to check
        // <R_r,r> + <psi_r^128,y_r> = <psi_r^128,z_r> mod P etc.
        // This is explained in more detail in the comment above generate_range_product.
        let range_product_r = generate_range_product(
            &signed_r,
            bound_r,
            &self.lip,
            range_comm_offset,
            transcript,
            &RANGE_LABELS_R,
        )?;
        let range_product_e = generate_range_product(
            &signed_e,
            bound_e,
            &self.lip,
            range_comm_offset + 128,
            transcript,
            &RANGE_LABELS_E,
        )?;
        let range_product_vw = generate_range_product(
            &signed_vw,
            q * (n as u128),
            &self.lip,
            range_comm_offset + 256,
            transcript,
            &RANGE_LABELS_VW,
        )?;

        // We can combine the product proofs required for the range proofs into the existing
        // inner product to be proven.
        update_public_vec_for_range_proof(
            &mut public_vec,
            &mut result,
            &range_product_r.R,
            &range_product_e.R,
            &range_product_vw.R,
            &range_product_r.z,
            &range_product_e.z,
            &range_product_vw.z,
            &range_product_r.psi,
            &range_product_e.psi,
            &range_product_vw.psi,
            n,
            range_comm_offset,
            samples_required,
            transcript,
        );

        let round_combination_scalars = sample_round_combination_scalars(transcript)?;
        scale_public_vec_for_round_combination(
            &mut public_vec,
            n,
            range_comm_offset,
            &round_combination_scalars,
        );

        // Combine private vector parts together, scaled by each round's combination scalar.
        let mut private_vec = vec![Scalar::from(0 as u64); range_comm_offset + 384];
        for i in 0..n {
            private_vec[i] = round_combination_scalars.beta_rev * scalar_r[i];
            private_vec[i + n] = round_combination_scalars.beta_rev * scalar_e[i];
            private_vec[i + n + n] = round_combination_scalars.beta_rev * scalar_v[i];
        }
        for i in 0..MAX_RHOS {
            private_vec[i + n + n + n] = round_combination_scalars.beta_wrho * scalar_wrho_vec[i];
        }
        for i in 0..128 {
            private_vec[i + range_comm_offset] =
                round_combination_scalars.beta_y_r * range_product_r.y[i];
            private_vec[i + range_comm_offset + 128] =
                round_combination_scalars.beta_y_e * range_product_e.y[i];
            private_vec[i + range_comm_offset + 256] =
                round_combination_scalars.beta_y_vw * range_product_vw.y[i];
        }

        let private_vec_comm = combine_round_commitments(
            comm_rev,
            comm_wrho,
            range_product_r.comm_y,
            range_product_e.comm_y,
            range_product_vw.comm_y,
            &round_combination_scalars,
        );
        let blinding_factor = round_combination_scalars.beta_rev * delta_rev
            + round_combination_scalars.beta_wrho * delta_w
            + round_combination_scalars.beta_y_r * range_product_r.delta_y
            + round_combination_scalars.beta_y_e * range_product_e.delta_y
            + round_combination_scalars.beta_y_vw * range_product_vw.delta_y;

        // Set up linear product statement and prove it
        let lip_statement = LinearInnerProductProofStatement {
            n: range_comm_offset + 3 * 128,
            b: public_vec,
            c: result,
            comm_a: private_vec_comm.compress(),
        };
        let lip_witness =
            LinearInnerProductProofWitness { a: private_vec, delta_a: blinding_factor };
        let lip_proof = self.lip.prove(&lip_statement, &lip_witness, transcript)?;

        // Return the proof
        Ok(RlweRelationProof {
            comm_rev: comm_rev.compress(),
            comm_wrho: comm_wrho.compress(),
            comm_y_r: range_product_r.comm_y.compress(),
            comm_y_e: range_product_e.comm_y.compress(),
            comm_y_vw: range_product_vw.comm_y.compress(),
            z_r: range_product_r.z,
            z_e: range_product_e.z,
            z_vw: range_product_vw.z,
            lip_proof: lip_proof,
        })
    }
}

impl<'a> ZeroKnowledgeVerifier<RlweRelationProofStatement<'a>, RlweRelationProof>
    for RlweRelationProverVerifier
{
    #[allow(non_snake_case)]
    fn verify(
        &self,
        statement: &RlweRelationProofStatement<'a>,
        proof: &RlweRelationProof,
        transcript: &mut impl Transcript,
    ) -> status::Status {
        let ValidatedStatementParams { q, samples_required } =
            check_statement_can_be_handled(statement, self.n)?;

        let n = self.n;
        let bound_e = statement.bound_e;
        let bound_r = statement.bound_r;

        let context = &statement.context;
        // Unpack polynomials.
        let mut a = unpack_rns_polynomial(context, &statement.a, n)?;
        let c = unpack_rns_polynomial(context, &statement.c, n)?;
        append_statement(transcript, statement, q, &a, &c);
        if statement.flip_a {
            for i in 0..n {
                if a[i] != 0 {
                    a[i] = q - a[i];
                }
            }
        }

        let decompression_error = status::permission_denied(
            "Proof verification failed, failed to decompress a commitment.",
        );
        let comm_rev = proof.comm_rev.decompress().ok_or(decompression_error.clone())?;
        let comm_wrho = proof.comm_wrho.decompress().ok_or(decompression_error.clone())?;
        let comm_y_r = proof.comm_y_r.decompress().ok_or(decompression_error.clone())?;
        let comm_y_e = proof.comm_y_e.decompress().ok_or(decompression_error.clone())?;
        let comm_y_vw = proof.comm_y_vw.decompress().ok_or(decompression_error.clone())?;
        let z_length_error = status::permission_denied(
            "Proof verification failed, z_r, z_e, z_vw are not of correct length (128).",
        );
        let z_r: &[Scalar; 128] =
            proof.z_r.as_slice().try_into().map_err(|_| z_length_error.clone())?;
        let z_e: &[Scalar; 128] =
            proof.z_e.as_slice().try_into().map_err(|_| z_length_error.clone())?;
        let z_vw: &[Scalar; 128] = proof.z_vw.as_slice().try_into().map_err(|_| z_length_error)?;

        let range_comm_offset = 3 * n + MAX_RHOS;

        transcript.append_message(b"witness commitment", &proof.comm_rev.to_bytes());

        // Select points rho at which to test that ar+e+vp = c mod q, where p(X) = X^n + 1.
        let rho_vec = sample_rhos(transcript, q, samples_required);

        transcript.append_message(b"w(rho) commitment", &proof.comm_wrho.to_bytes());

        let (arho_vec, crho_vec, prho_vec) =
            evaluate_public_polynomials(&rho_vec, &a, &c, n, q, samples_required);

        // We will use powers of tau to linearly combine the require polynomial evaluations into one vector.
        let mut buf = [0u8; 16];
        transcript.challenge_bytes(b"tau", &mut buf);
        let tau = Scalar::from(u128::from_le_bytes(buf));

        let (mut public_vec, mut result) = create_public_vec(
            &rho_vec,
            &arho_vec,
            &crho_vec,
            &prho_vec,
            tau,
            q,
            n,
            samples_required,
        );

        let (R_r, psi_r) = generate_range_product_for_verification_and_verify_z_bound(
            n,
            bound_r,
            comm_y_r,
            z_r,
            transcript,
            &RANGE_LABELS_R,
        )?;
        let (R_e, psi_e) = generate_range_product_for_verification_and_verify_z_bound(
            n,
            bound_e,
            comm_y_e,
            z_e,
            transcript,
            &RANGE_LABELS_E,
        )?;
        let (R_vw, psi_vw) = generate_range_product_for_verification_and_verify_z_bound(
            n + MAX_RHOS,
            q * (n as u128),
            comm_y_vw,
            z_vw,
            transcript,
            &RANGE_LABELS_VW,
        )?;

        // We can combine the product proofs required for the range proofs into the existing
        // inner product to be proven.
        update_public_vec_for_range_proof(
            &mut public_vec,
            &mut result,
            &R_r,
            &R_e,
            &R_vw,
            z_r,
            z_e,
            z_vw,
            &psi_r,
            &psi_e,
            &psi_vw,
            n,
            range_comm_offset,
            samples_required,
            transcript,
        );

        let round_combination_scalars = sample_round_combination_scalars(transcript)?;
        scale_public_vec_for_round_combination(
            &mut public_vec,
            n,
            range_comm_offset,
            &round_combination_scalars,
        );

        let private_vec_comm = combine_round_commitments(
            comm_rev,
            comm_wrho,
            comm_y_r,
            comm_y_e,
            comm_y_vw,
            &round_combination_scalars,
        );

        // Set up linear product statement and prove it
        let lip_statement = LinearInnerProductProofStatement {
            n: range_comm_offset + 3 * 128,
            b: public_vec,
            c: result,
            comm_a: private_vec_comm.compress(),
        };
        self.lip.verify(&lip_statement, &proof.lip_proof, transcript)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ahe::{create_public_parameters, get_moduli, get_rns_context_ref};
    use googletest::{gtest, verify_eq, verify_lt, verify_ne, verify_true};
    use merlin::Transcript as MerlinTranscript;
    use sha3::Sha3_512;
    use shell_types::read_small_rns_polynomial_from_buffer;
    use single_thread_hkdf::generate_seed;

    #[test]
    fn test_unpack_rns_polynomial() -> googletest::Result<()> {
        // We create an ahe_parameters instance to get the context reference and moduli objects.
        let qvec = vec![1000_000_009];
        let seed_wrapper = generate_seed()?;
        let ahe_parameters = create_public_parameters(2, 54001, &qvec, 1, 1.0, 1.0, &seed_wrapper)?;
        let context = get_rns_context_ref(&ahe_parameters);
        let moduli = get_moduli(&ahe_parameters);
        let a_buffer = [1, 2, 3, 4];
        let expected_result = [1 as u128, 2 as u128, 3 as u128, 4 as u128];
        let n = 4;
        let a = read_small_rns_polynomial_from_buffer(&a_buffer, n as u64, &moduli)?;
        let a_unpacked = unpack_rns_polynomial(&context, &a, n)?;
        assert!(a_unpacked.eq(&expected_result));
        Ok(())
    }

    #[test]
    fn test_calculate_samples_required() -> googletest::Result<()> {
        let q = 1000_000_009;
        let samples_required = calculate_samples_required(1000, q, 128, MAX_RHOS);
        verify_eq!(samples_required, Some(7))?;

        // Production 48-bit RNS prime and testing 35-bit RNS prime at n = 4096.
        let q = 281474975662081;
        let samples_required = calculate_samples_required(4096, q, 128, MAX_RHOS);
        verify_eq!(samples_required, Some(4))?;

        let q = 34359361537;
        let samples_required = calculate_samples_required(4096, q, 128, MAX_RHOS);
        verify_eq!(samples_required, Some(6))?;

        // Distinguishes degree 2n - 1 (= 8191) from n (= 4096): (2^44 / 4096)^4 = 2^128,
        // whereas (2^44 / 8191)^4 < 2^128 so 5 samples are required.
        let q = 1u64 << 44;
        let samples_required = calculate_samples_required(4096, q, 128, MAX_RHOS);
        verify_eq!(samples_required, Some(5))?;

        // Exact integer boundary cases, including u64::MAX (= 2^64 - 1) where f64 rounds up to 2^64.
        let q = 6;
        let samples_required = calculate_samples_required(2, q, 10, MAX_RHOS);
        verify_eq!(samples_required, Some(10))?;

        let q = 5;
        let samples_required = calculate_samples_required(2, q, 10, MAX_RHOS);
        verify_eq!(samples_required, Some(14))?;

        let q = 1u64 << 32;
        let samples_required = calculate_samples_required(1, q, 128, MAX_RHOS);
        verify_eq!(samples_required, Some(4))?;

        let q = (1u64 << 32) - 1;
        let samples_required = calculate_samples_required(1, q, 128, MAX_RHOS);
        verify_eq!(samples_required, Some(5))?;

        let q = u64::MAX;
        let samples_required = calculate_samples_required(1, q, 128, MAX_RHOS);
        verify_eq!(samples_required, Some(3))?;

        // Invalid or too-many-samples inputs.
        let q = 1000_000_009;
        let samples_required = calculate_samples_required(0, q, 128, MAX_RHOS);
        verify_eq!(samples_required, None)?;

        let q = 7;
        let samples_required = calculate_samples_required(4, q, 128, MAX_RHOS);
        verify_eq!(samples_required, None)?;

        let q = 6;
        let samples_required = calculate_samples_required(4, q, 128, MAX_RHOS);
        verify_eq!(samples_required, None)?;

        let q = 40961;
        let samples_required = calculate_samples_required(4096, q, 128, MAX_RHOS);
        verify_eq!(samples_required, None)?;
        Ok(())
    }

    #[test]
    fn test_derive_modulus_from_qs() -> googletest::Result<()> {
        assert!(derive_modulus_from_qs(&[])
            .err()
            .expect("Empty qs should be rejected.")
            .message()
            .contains("at least one modulus"));
        assert!(derive_modulus_from_qs(&[1000_000_009, 0])
            .err()
            .expect("Zero modulus should be rejected.")
            .message()
            .contains("greater than 1"));
        assert!(derive_modulus_from_qs(&[1])
            .err()
            .expect("Modulus 1 should be rejected.")
            .message()
            .contains("greater than 1"));
        assert!(derive_modulus_from_qs(&[1000_000_009, 1])
            .err()
            .expect("Composite context with modulus 1 should be rejected.")
            .message()
            .contains("greater than 1"));
        assert!(derive_modulus_from_qs(&[1000_000_009, 1000_000_009])
            .err()
            .expect("Duplicate moduli should be rejected.")
            .message()
            .contains("distinct"));
        assert!(derive_modulus_from_qs(&[1000_000_009, 1000_000_033, 1000_000_009])
            .err()
            .expect("Non-adjacent duplicate moduli should be rejected.")
            .message()
            .contains("distinct"));
        assert!(derive_modulus_from_qs(&[281474976546817, 281474975662081, 281474975563777])
            .err()
            .expect("Product overflowing u128 should be rejected.")
            .message()
            .contains("overflows u128"));

        verify_eq!(derive_modulus_from_qs(&[1000_000_009])?, (1000_000_009u128, 1000_000_009u64))?;
        // Unsorted multi-prime slice still returns the smallest factor as min_q_factor.
        let q_large = 281474976546817u64;
        let q_small = 281474975662081u64;
        verify_eq!(
            derive_modulus_from_qs(&[q_large, q_small])?,
            ((q_large as u128) * (q_small as u128), q_small)
        )?;
        Ok(())
    }

    #[test]
    fn test_check_statement_can_be_handled_verifies_n() -> googletest::Result<()> {
        // We create an ahe_parameters instance to get the context reference and moduli objects.
        let qvec = vec![288230376151760897];
        let seed_wrapper = generate_seed()?;
        let ahe_parameters =
            create_public_parameters(12, 54001, &qvec, 1, 1.0, 1.0, &seed_wrapper)?;
        let context = get_rns_context_ref(&ahe_parameters);
        let n = 4096;
        let moduli = get_moduli(&ahe_parameters);

        let poly_buffer = [1; 4096];

        let a = read_small_rns_polynomial_from_buffer(&poly_buffer, n as u64, &moduli)?;
        let c = read_small_rns_polynomial_from_buffer(&poly_buffer, n as u64, &moduli)?;

        let statement = RlweRelationProofStatement {
            n: n,
            context: context,
            a: &a,
            flip_a: false,
            c: &c,
            bound_e: 16,
            bound_r: 1,
        };
        check_statement_can_be_handled(&statement, n)?;
        assert!(check_statement_can_be_handled(&statement, 2048)
            .err()
            .expect("The n don't match so there should have been an error returned here.")
            .message()
            .contains("not match"));
        Ok(())
    }

    #[test]
    fn test_check_statement_can_be_handled_checks_for_overflow() -> googletest::Result<()> {
        // We create an ahe_parameters instance to get the context reference and moduli objects.
        let q1 = 288230376152137729;
        let q2 = 288230376151760897; // First two 58 bit primes congruent to 1 mod 8192
        let qvec = vec![q1, q2];
        let seed_wrapper = generate_seed()?;
        let ahe_parameters =
            create_public_parameters(12, 54001, &qvec, 1, 1.0, 1.0, &seed_wrapper)?;
        let context = get_rns_context_ref(&ahe_parameters);
        let n = 4096;
        let moduli = get_moduli(&ahe_parameters);

        let poly_buffer = [1; 4096];

        let a = read_small_rns_polynomial_from_buffer(&poly_buffer, n as u64, &moduli)?;
        let c = read_small_rns_polynomial_from_buffer(&poly_buffer, n as u64, &moduli)?;

        let statement = RlweRelationProofStatement {
            n: n,
            context: context,
            a: &a,
            flip_a: false,
            c: &c,
            bound_e: 16,
            bound_r: 1,
        };
        assert!(check_statement_can_be_handled(&statement, 4096)
            .err()
            .expect("There should have been an overflow error returned here.")
            .message()
            .contains("overflow"));
        Ok(())
    }

    #[test]
    fn test_check_statement_can_be_handled_with_valid_statement() -> googletest::Result<()> {
        // We create an ahe_parameters instance to get the context reference and moduli objects.
        let q1 = 18014398509506561;
        let q2 = 18014398509998081; // First two 54 bit primes congruent to 1 mod 8192
        let qvec = vec![q1, q2];
        let seed_wrapper = generate_seed()?;
        let ahe_parameters =
            create_public_parameters(12, 54001, &qvec, 1, 1.0, 1.0, &seed_wrapper)?;
        let context = get_rns_context_ref(&ahe_parameters);
        let n = 4096;
        let moduli = get_moduli(&ahe_parameters);

        let poly_buffer = [1; 4096];

        let a = read_small_rns_polynomial_from_buffer(&poly_buffer, n as u64, &moduli)?;
        let c = read_small_rns_polynomial_from_buffer(&poly_buffer, n as u64, &moduli)?;

        let statement = RlweRelationProofStatement {
            n: n,
            context: context,
            a: &a,
            flip_a: false,
            c: &c,
            bound_e: 16,
            bound_r: 1,
        };
        let validated = check_statement_can_be_handled(&statement, 4096)?;
        verify_eq!(validated.q, (q1 as u128) * (q2 as u128))?;
        verify_eq!(validated.samples_required, 4)?;
        Ok(())
    }

    #[test]
    fn test_check_statement_can_be_handled_checks_for_max_rhos() -> googletest::Result<()> {
        // We create an ahe_parameters instance to get the context reference and moduli objects.
        let qvec = vec![40961];
        let seed_wrapper = generate_seed()?;
        let ahe_parameters =
            create_public_parameters(12, 14001, &qvec, 1, 1.0, 1.0, &seed_wrapper)?;
        let context = get_rns_context_ref(&ahe_parameters);
        let n = 4096;
        let moduli = get_moduli(&ahe_parameters);

        let poly_buffer = [1; 4096];

        let a = read_small_rns_polynomial_from_buffer(&poly_buffer, n as u64, &moduli)?;
        let c = read_small_rns_polynomial_from_buffer(&poly_buffer, n as u64, &moduli)?;

        let statement = RlweRelationProofStatement {
            n: n,
            context: context,
            a: &a,
            flip_a: false,
            c: &c,
            bound_e: 16,
            bound_r: 1,
        };

        assert!(check_statement_can_be_handled(&statement, 4096).err()
        .expect("These parameters required too many MAX_RHOS so this should have returned an error.")
        .message().contains("samples"));
        Ok(())
    }

    #[test]
    fn test_check_statement_can_be_handled_rejects_u128_overflow_from_context(
    ) -> googletest::Result<()> {
        // Three 48-bit NTT-friendly primes whose product (~144 bits) overflows u128.
        let overflow_qvec = vec![281474976546817u64, 281474975662081u64, 281474975563777u64];
        let seed_wrapper = generate_seed()?;
        let overflow_params =
            create_public_parameters(12, 54001, &overflow_qvec, 1, 1.0, 1.0, &seed_wrapper)?;
        let n = 4096;
        let overflow_moduli = get_moduli(&overflow_params);
        let poly_buffer = [1; 4096];
        let a = read_small_rns_polynomial_from_buffer(&poly_buffer, n as u64, &overflow_moduli)?;
        let c = read_small_rns_polynomial_from_buffer(&poly_buffer, n as u64, &overflow_moduli)?;
        let statement = RlweRelationProofStatement {
            n,
            context: get_rns_context_ref(&overflow_params),
            a: &a,
            flip_a: false,
            c: &c,
            bound_e: 16,
            bound_r: 1,
        };
        assert!(check_statement_can_be_handled(&statement, n)
            .err()
            .expect("3-prime RNS context overflowing u128 should be rejected.")
            .message()
            .contains("overflows u128"));
        Ok(())
    }

    #[test]
    fn test_check_statement_can_be_handled_rejects_duplicate_moduli_from_context(
    ) -> googletest::Result<()> {
        let dup_qvec = vec![281474975662081u64, 281474975662081u64];
        let seed_wrapper = generate_seed()?;
        let dup_params =
            create_public_parameters(12, 54001, &dup_qvec, 1, 1.0, 1.0, &seed_wrapper)?;
        let n = 4096;
        let dup_moduli = get_moduli(&dup_params);
        let poly_buffer = [1; 4096];
        let a = read_small_rns_polynomial_from_buffer(&poly_buffer, n as u64, &dup_moduli)?;
        let c = read_small_rns_polynomial_from_buffer(&poly_buffer, n as u64, &dup_moduli)?;
        let statement = RlweRelationProofStatement {
            n,
            context: get_rns_context_ref(&dup_params),
            a: &a,
            flip_a: false,
            c: &c,
            bound_e: 16,
            bound_r: 1,
        };
        assert!(check_statement_can_be_handled(&statement, n)
            .err()
            .expect("Duplicate moduli in RNS context should be rejected.")
            .message()
            .contains("distinct"));
        Ok(())
    }

    #[test]
    fn test_check_statement_can_be_handled_rejects_q_at_least_2_pow_125() -> googletest::Result<()>
    {
        // Three 43-bit NTT-friendly primes whose product lies in (2^127, 2^128).
        let large_qvec = vec![6219777024001u64, 6219777064961u64, 6219777138689u64];
        let seed_wrapper = generate_seed()?;
        let large_params =
            create_public_parameters(12, 54001, &large_qvec, 1, 1.0, 1.0, &seed_wrapper)?;
        let n = 4096;
        let large_moduli = get_moduli(&large_params);
        let poly_buffer = [1; 4096];
        let a = read_small_rns_polynomial_from_buffer(&poly_buffer, n as u64, &large_moduli)?;
        let c = read_small_rns_polynomial_from_buffer(&poly_buffer, n as u64, &large_moduli)?;
        let statement = RlweRelationProofStatement {
            n,
            context: get_rns_context_ref(&large_params),
            a: &a,
            flip_a: false,
            c: &c,
            bound_e: 16,
            bound_r: 1,
        };
        assert!(check_statement_can_be_handled(&statement, n)
            .err()
            .expect("RNS context with q >= 2^125 should be rejected without panicking.")
            .message()
            .contains("2^125"));
        Ok(())
    }

    #[test]
    fn test_check_statement_can_be_handled_rejects_bounds_overflow() -> googletest::Result<()> {
        let qvec = vec![1000_000_009u64];
        let seed_wrapper = generate_seed()?;
        let params = create_public_parameters(2, 54001, &qvec, 1, 1.0, 1.0, &seed_wrapper)?;
        let n = 4;
        let moduli = get_moduli(&params);
        let poly_buffer = [1; 4];
        let a = read_small_rns_polynomial_from_buffer(&poly_buffer, n as u64, &moduli)?;
        let c = read_small_rns_polynomial_from_buffer(&poly_buffer, n as u64, &moduli)?;
        let statement = RlweRelationProofStatement {
            n,
            context: get_rns_context_ref(&params),
            a: &a,
            flip_a: false,
            c: &c,
            bound_e: u128::MAX,
            bound_r: 1,
        };
        assert!(check_statement_can_be_handled(&statement, n)
            .err()
            .expect("Overflowing q + bound_e + bound_r should be rejected without panicking.")
            .message()
            .contains("overflow"));
        Ok(())
    }

    #[test]
    fn test_check_statement_can_be_handled_rejects_small_factor_in_composite_q(
    ) -> googletest::Result<()> {
        // Composite q = q1 * q2 is ~63 bits, which would pass if checked against q,
        // but its smallest prime factor q1 = 40961 derived from context requires 56 > MAX_RHOS.
        let qvec = vec![281474975662081u64, 40961u64];
        let seed_wrapper = generate_seed()?;
        let ahe_parameters =
            create_public_parameters(12, 14001, &qvec, 1, 1.0, 1.0, &seed_wrapper)?;
        let n = 4096;
        let moduli = get_moduli(&ahe_parameters);
        let poly_buffer = [1; 4096];
        let a = read_small_rns_polynomial_from_buffer(&poly_buffer, n as u64, &moduli)?;
        let c = read_small_rns_polynomial_from_buffer(&poly_buffer, n as u64, &moduli)?;

        let statement = RlweRelationProofStatement {
            n,
            context: get_rns_context_ref(&ahe_parameters),
            a: &a,
            flip_a: false,
            c: &c,
            bound_e: 16,
            bound_r: 1,
        };
        assert!(check_statement_can_be_handled(&statement, n)
            .err()
            .expect("Small prime factor in composite q should exceed MAX_RHOS.")
            .message()
            .contains("samples"));
        Ok(())
    }

    #[test]
    fn test_valid_rlwe_relation_proof_composite_q_rho_sampling() -> googletest::Result<()> {
        #[derive(Clone)]
        struct RhoCountingTranscript {
            inner: MerlinTranscript,
            rho_draw_lengths: Vec<usize>,
        }

        impl Transcript for RhoCountingTranscript {
            fn append_message(&mut self, label: &'static [u8], message: &[u8]) {
                self.inner.append_message(label, message);
            }

            fn append_u64(&mut self, label: &'static [u8], message: u64) {
                self.inner.append_u64(label, message);
            }

            fn challenge_bytes(&mut self, label: &'static [u8], dest: &mut [u8]) {
                self.inner.challenge_bytes(label, dest);
                if label == b"rho" {
                    self.rho_draw_lengths.push(dest.len());
                }
            }
        }

        let q1 = 1000_000_009u64;
        let q2 = 1000_000_033u64;
        let qvec = vec![q1, q2];
        let seed_wrapper = generate_seed()?;
        let ahe_parameters = create_public_parameters(2, 54001, &qvec, 1, 1.0, 1.0, &seed_wrapper)?;
        let context = get_rns_context_ref(&ahe_parameters);
        let n = 4;
        let moduli = get_moduli(&ahe_parameters);

        let a_buffer = [1, 2, 3, 4];
        let r_buffer = [1, 0, 1, -1];
        let e_buffer = [5, -9, 1, 12];
        let c_buffer = [5, -8, 9, 17];
        let v_buffer = [-1, -1, 4, 0];

        let a = read_small_rns_polynomial_from_buffer(&a_buffer, n as u64, &moduli)?;
        let c = read_small_rns_polynomial_from_buffer(&c_buffer, n as u64, &moduli)?;
        let r = read_small_rns_polynomial_from_buffer(&r_buffer, n as u64, &moduli)?;
        let e = read_small_rns_polynomial_from_buffer(&e_buffer, n as u64, &moduli)?;
        let v = read_small_rns_polynomial_from_buffer(&v_buffer, n as u64, &moduli)?;

        let statement = RlweRelationProofStatement {
            n,
            context,
            a: &a,
            flip_a: false,
            c: &c,
            bound_e: 16,
            bound_r: 1,
        };
        let witness = RlweRelationProofWitness { r: &r, e: &e, v: &v };
        let transcript_initializer = b"Rlwe Composite q Test Transcript";

        let prover = RlweRelationProverVerifier::new(b"42", statement.n);
        let mut prover_tx = RhoCountingTranscript {
            inner: MerlinTranscript::new(transcript_initializer),
            rho_draw_lengths: Vec::new(),
        };
        let proof = prover.prove(&statement, &witness, &mut prover_tx)?;

        let verifier = RlweRelationProverVerifier::new(b"42", statement.n);
        let mut verifier_tx = RhoCountingTranscript {
            inner: MerlinTranscript::new(transcript_initializer),
            rho_draw_lengths: Vec::new(),
        };
        verifier.verify(&statement, &proof, &mut verifier_tx)?;

        // For min_q_factor = 1000_000_009 and degree 2*4 - 1 = 7, 5 samples of 32 bytes each are
        // required (whereas composite q = q1 * q2 would only have drawn 3).
        verify_eq!(prover_tx.rho_draw_lengths, vec![32; 5])?;
        verify_eq!(verifier_tx.rho_draw_lengths, vec![32; 5])?;
        Ok(())
    }

    #[test]
    #[allow(non_snake_case)]
    fn test_try_matrices_and_compute_z_valid() -> googletest::Result<()> {
        let v = [1, -2, 3, -4];
        let R1 = [1, 2, 3, 4];
        let R2 = [4, 3, 2, 1];
        let y = [1; 128];
        let half_loose_bound = 10000;
        let result = try_matrices_and_compute_z(&v, &R1, &R2, &y, half_loose_bound)?;
        let mut expected_z = vec![1; 128];
        expected_z[0] += 10;
        expected_z[1] += 0;
        expected_z[2] += -5;
        verify_eq!(result, expected_z)?;
        Ok(())
    }

    #[test]
    #[allow(non_snake_case)]
    fn test_try_matrices_and_compute_z_mismatched_lengths() -> googletest::Result<()> {
        let v = [1, -2, 3, -4];
        let R1 = [1, 2, 3];
        let R2 = [4, 3, 2, 1];
        let y = [1; 128];
        let half_loose_bound = 1000;
        let result = try_matrices_and_compute_z(&v, &R1, &R2, &y, half_loose_bound);
        assert!(result.is_err());
        verify_eq!(result.unwrap_err().message(), "R1, R2, and v must have the same length")?;
        Ok(())
    }

    #[test]
    #[allow(non_snake_case)]
    fn test_try_matrices_and_compute_z_sample_rejected() -> googletest::Result<()> {
        let v = [1000, -2000, 3000, -4000];
        let R1 = [1, 2, 3, 4];
        let R2 = [4, 3, 2, 1];
        let y = [1; 128];
        let half_loose_bound = 100000;
        let result = try_matrices_and_compute_z(&v, &R1, &R2, &y, half_loose_bound);
        assert!(result.is_err());
        verify_eq!(result.unwrap_err().message(), "Sample Rejected")?;
        Ok(())
    }

    #[test]
    #[allow(non_snake_case)]
    fn test_generate_range_product() -> googletest::Result<()> {
        const TEST_LABELS: RangeProofLabels = RangeProofLabels {
            comm_y: b"comm_y_test",
            range_matrix: b"range_matrix_test",
            z: b"z_test",
            psi: b"psi_test",
        };
        let bound = 10;
        let v = [1, -2, 3, -4];
        let prover = LinearInnerProductProverVerifier::new(b"42", 132);
        let mut transcript = MerlinTranscript::new(b"42");
        let result = generate_range_product(&v, bound, &prover, 4, &mut transcript, &TEST_LABELS)?;
        let mut private_vec = [Scalar::from(0u128); 132];
        for i in 0..4 {
            private_vec[i] = Scalar::from((v[i] + (bound as i128)) as u128) - Scalar::from(bound);
        }
        for i in 0..128 {
            private_vec[i + 4] = result.y[i];
        }
        let mut public_vec = [Scalar::from(0u128); 132];
        for i in 0..4 {
            public_vec[i] = result.R[i];
        }
        let mut inner_product = Scalar::from(0u128);
        for i in 0..128 {
            public_vec[i + 4] = result.psi[i];
            inner_product += result.z[i] * result.psi[i];
        }
        let mut expected_result = Scalar::from(0u128);
        for j in 0..132 {
            expected_result += public_vec[j] * private_vec[j];
        }
        assert_eq!(inner_product, expected_result);
        let expected_comm_y = prover.commit_partial(&result.y, result.delta_y, 4, 132)?;
        assert_eq!(result.comm_y, expected_comm_y);

        let mut verifier_transcript = MerlinTranscript::new(b"42");
        let z_arr: &[Scalar; 128] = result.z.as_slice().try_into().unwrap();
        let (verif_R, verif_psi) = generate_range_product_for_verification_and_verify_z_bound(
            v.len(),
            bound,
            result.comm_y,
            z_arr,
            &mut verifier_transcript,
            &TEST_LABELS,
        )?;
        assert_eq!(verif_R, result.R);
        assert_eq!(verif_psi, result.psi);
        Ok(())
    }

    #[test]
    fn test_valid_rlwe_relation_proof() -> googletest::Result<()> {
        // We create an ahe_parameters instance to get the context reference and moduli objects.
        let qvec = vec![1000_000_009];
        let seed_wrapper = generate_seed()?;
        let ahe_parameters = create_public_parameters(2, 54001, &qvec, 1, 1.0, 1.0, &seed_wrapper)?;
        let context = get_rns_context_ref(&ahe_parameters);
        let n = 4;
        let moduli = get_moduli(&ahe_parameters);

        let a_buffer = [1, 2, 3, 4];
        let r_buffer = [1, 0, 1, -1];
        let e_buffer = [5, -9, 1, 12];
        let c_buffer = [5, -8, 9, 17];
        let v_buffer = [-1, -1, 4, 0];

        let a = read_small_rns_polynomial_from_buffer(&a_buffer, n as u64, &moduli)?;
        let c = read_small_rns_polynomial_from_buffer(&c_buffer, n as u64, &moduli)?;
        let r = read_small_rns_polynomial_from_buffer(&r_buffer, n as u64, &moduli)?;
        let e = read_small_rns_polynomial_from_buffer(&e_buffer, n as u64, &moduli)?;
        let v = read_small_rns_polynomial_from_buffer(&v_buffer, n as u64, &moduli)?;

        let statement = RlweRelationProofStatement {
            n: n,
            context: context,
            a: &a,
            flip_a: false,
            c: &c,
            bound_e: 16,
            bound_r: 1,
        };
        let witness = RlweRelationProofWitness { r: &r, e: &e, v: &v };
        let transcript_initializer = b"Rlwe Test Transcript";

        let prover = RlweRelationProverVerifier::new(b"42", statement.n);
        let mut transcript = MerlinTranscript::new(transcript_initializer);
        let proof = prover.prove(&statement, &witness, &mut transcript)?;

        let verifier = RlweRelationProverVerifier::new(b"42", statement.n);
        let mut transcript = MerlinTranscript::new(transcript_initializer);
        verifier.verify(&statement, &proof, &mut transcript)?;
        Ok(())
    }

    #[test]
    fn test_valid_flipped_rlwe_relation_proof() -> googletest::Result<()> {
        // We create an ahe_parameters instance to get the context reference and moduli objects.
        let qvec = vec![1000_000_009];
        let seed_wrapper = generate_seed()?;
        let ahe_parameters = create_public_parameters(2, 54001, &qvec, 1, 1.0, 1.0, &seed_wrapper)?;
        let context = get_rns_context_ref(&ahe_parameters);
        let n = 4;
        let moduli = get_moduli(&ahe_parameters);

        let a_buffer = [-1, -2, -3, -4];
        let r_buffer = [1, 0, 1, -1];
        let e_buffer = [5, -9, 1, 12];
        let c_buffer = [5, -8, 9, 17];
        let v_buffer = [-1, -1, 4, 0];

        let a = read_small_rns_polynomial_from_buffer(&a_buffer, n as u64, &moduli)?;
        let c = read_small_rns_polynomial_from_buffer(&c_buffer, n as u64, &moduli)?;
        let r = read_small_rns_polynomial_from_buffer(&r_buffer, n as u64, &moduli)?;
        let e = read_small_rns_polynomial_from_buffer(&e_buffer, n as u64, &moduli)?;
        let v = read_small_rns_polynomial_from_buffer(&v_buffer, n as u64, &moduli)?;

        let statement = RlweRelationProofStatement {
            n: n,
            context: context,
            a: &a,
            flip_a: true,
            c: &c,
            bound_e: 16,
            bound_r: 1,
        };
        let witness = RlweRelationProofWitness { r: &r, e: &e, v: &v };
        let transcript_initializer = b"Rlwe Test Transcript";

        let prover = RlweRelationProverVerifier::new(b"42", statement.n);
        let mut transcript = MerlinTranscript::new(transcript_initializer);
        let proof = prover.prove(&statement, &witness, &mut transcript)?;

        let verifier = RlweRelationProverVerifier::new(b"42", statement.n);
        let mut transcript = MerlinTranscript::new(transcript_initializer);
        verifier.verify(&statement, &proof, &mut transcript)?;
        Ok(())
    }

    #[test]
    fn test_verifier_rejects_invalid_lip_proof() -> googletest::Result<()> {
        // We create an ahe_parameters instance to get the context reference and moduli objects.
        let qvec = vec![1000_000_009];
        let seed_wrapper = generate_seed()?;
        let ahe_parameters = create_public_parameters(2, 54001, &qvec, 1, 1.0, 1.0, &seed_wrapper)?;
        let context = get_rns_context_ref(&ahe_parameters);
        let n = 4;
        let moduli = get_moduli(&ahe_parameters);

        let a_buffer = [1, 2, 3, 4];
        let r_buffer = [1, 0, 1, -1];
        let e_buffer = [5, -9, 1, 12];
        let c_buffer = [5, -8, 9, 17];
        let v_buffer = [-1, -1, 4, 0];

        let a = read_small_rns_polynomial_from_buffer(&a_buffer, n as u64, &moduli)?;
        let c = read_small_rns_polynomial_from_buffer(&c_buffer, n as u64, &moduli)?;
        let r = read_small_rns_polynomial_from_buffer(&r_buffer, n as u64, &moduli)?;
        let e = read_small_rns_polynomial_from_buffer(&e_buffer, n as u64, &moduli)?;
        let v = read_small_rns_polynomial_from_buffer(&v_buffer, n as u64, &moduli)?;

        let statement = RlweRelationProofStatement {
            n: n,
            context: context,
            a: &a,
            flip_a: false,
            c: &c,
            bound_e: 16,
            bound_r: 1,
        };
        let witness = RlweRelationProofWitness { r: &r, e: &e, v: &v };
        let transcript_initializer = b"Rlwe Test Transcript";

        let prover = RlweRelationProverVerifier::new(b"42", statement.n);
        let mut transcript = MerlinTranscript::new(transcript_initializer);
        let mut proof = prover.prove(&statement, &witness, &mut transcript)?;

        // We prove a different LIP with the same length to provide an invalid LIP proof.
        let lip_length = 3 * n + MAX_RHOS + 3 * 128;
        let lip_prover = LinearInnerProductProverVerifier::new(b"42", lip_length);
        let lip_a = vec![Scalar::from(13u128); lip_length];
        let lip_statement = LinearInnerProductProofStatement {
            n: lip_length,
            b: vec![Scalar::from(7u128); lip_length],
            c: Scalar::from(91u128 * (lip_length as u128)),
            comm_a: lip_prover
                .commit_partial(&lip_a, Scalar::from(42u128), 0, lip_length)?
                .compress(),
        };
        let lip_witness =
            LinearInnerProductProofWitness { a: lip_a, delta_a: Scalar::from(42u128) };
        let mut lip_transcript = MerlinTranscript::new(transcript_initializer);
        proof.lip_proof = lip_prover.prove(&lip_statement, &lip_witness, &mut lip_transcript)?;

        let verifier = RlweRelationProverVerifier::new(b"42", statement.n);
        let mut transcript = MerlinTranscript::new(transcript_initializer);
        let res = verifier.verify(&statement, &proof, &mut transcript);
        println!("res: {:?}", res);
        assert!(res
            .err()
            .expect("Unrelated lip proof should have been rejected.")
            .message()
            .contains("final check"));
        Ok(())
    }

    #[test]
    fn test_verifer_checks_z_bounds() -> googletest::Result<()> {
        // We create an ahe_parameters instance to get the context reference and moduli objects.
        let qvec = vec![1000_000_009];
        let seed_wrapper = generate_seed()?;
        let ahe_parameters = create_public_parameters(2, 54001, &qvec, 1, 1.0, 1.0, &seed_wrapper)?;
        let context = get_rns_context_ref(&ahe_parameters);
        let n = 4;
        let moduli = get_moduli(&ahe_parameters);

        let a_buffer = [1, 2, 3, 4];
        let r_buffer = [1, 0, 1, -1];
        let e_buffer = [5, -9, 1, 12];
        let c_buffer = [5, -8, 9, 17];
        let v_buffer = [-1, -1, 4, 0];

        let a = read_small_rns_polynomial_from_buffer(&a_buffer, n as u64, &moduli)?;
        let c = read_small_rns_polynomial_from_buffer(&c_buffer, n as u64, &moduli)?;
        let r = read_small_rns_polynomial_from_buffer(&r_buffer, n as u64, &moduli)?;
        let e = read_small_rns_polynomial_from_buffer(&e_buffer, n as u64, &moduli)?;
        let v = read_small_rns_polynomial_from_buffer(&v_buffer, n as u64, &moduli)?;

        let statement = RlweRelationProofStatement {
            n: n,
            context: context,
            a: &a,
            flip_a: false,
            c: &c,
            bound_e: 16,
            bound_r: 1,
        };
        let witness = RlweRelationProofWitness { r: &r, e: &e, v: &v };
        let transcript_initializer = b"Rlwe Test Transcript";

        let prover = RlweRelationProverVerifier::new(b"42", statement.n);
        let verifier = RlweRelationProverVerifier::new(b"42", statement.n);
        {
            let mut transcript = MerlinTranscript::new(transcript_initializer);
            let mut proof = prover.prove(&statement, &witness, &mut transcript)?;

            proof.z_r = vec![Scalar::from(1_000_000_000u128); 128];

            let mut transcript = MerlinTranscript::new(transcript_initializer);
            let err = verifier.verify(&statement, &proof, &mut transcript).err();
            assert!(!err
                .expect("Incorrect z_r should have invalidated the proof.")
                .message()
                .contains("final check"));
        }
        {
            let mut transcript = MerlinTranscript::new(transcript_initializer);
            let mut proof = prover.prove(&statement, &witness, &mut transcript)?;

            proof.z_e = vec![Scalar::from(1_000_000_000u128); 128];

            let mut transcript = MerlinTranscript::new(transcript_initializer);
            let err = verifier.verify(&statement, &proof, &mut transcript).err();
            assert!(!err
                .expect("Incorrect z_e should have invalidated the proof.")
                .message()
                .contains("final check"));
        }
        {
            let mut transcript = MerlinTranscript::new(transcript_initializer);
            let mut proof = prover.prove(&statement, &witness, &mut transcript)?;

            proof.z_vw = vec![Scalar::from(1_000_000_000_000_000_000u128); 128];

            let mut transcript = MerlinTranscript::new(transcript_initializer);
            let err = verifier.verify(&statement, &proof, &mut transcript).err();
            assert!(!err
                .expect("Incorrect z_vw should have invalidated the proof.")
                .message()
                .contains("final check"));
        }
        Ok(())
    }

    #[test]
    fn test_verifer_tests_z() -> googletest::Result<()> {
        // We create an ahe_parameters instance to get the context reference and moduli objects.
        let qvec = vec![1000_000_009];
        let seed_wrapper = generate_seed()?;
        let ahe_parameters = create_public_parameters(2, 54001, &qvec, 1, 1.0, 1.0, &seed_wrapper)?;
        let context = get_rns_context_ref(&ahe_parameters);
        let n = 4;
        let moduli = get_moduli(&ahe_parameters);

        let a_buffer = [1, 2, 3, 4];
        let r_buffer = [1, 0, 1, -1];
        let e_buffer = [5, -9, 1, 12];
        let c_buffer = [5, -8, 9, 17];
        let v_buffer = [-1, -1, 4, 0];

        let a = read_small_rns_polynomial_from_buffer(&a_buffer, n as u64, &moduli)?;
        let c = read_small_rns_polynomial_from_buffer(&c_buffer, n as u64, &moduli)?;
        let r = read_small_rns_polynomial_from_buffer(&r_buffer, n as u64, &moduli)?;
        let e = read_small_rns_polynomial_from_buffer(&e_buffer, n as u64, &moduli)?;
        let v = read_small_rns_polynomial_from_buffer(&v_buffer, n as u64, &moduli)?;

        let statement = RlweRelationProofStatement {
            n: n,
            context: context,
            a: &a,
            flip_a: false,
            c: &c,
            bound_e: 16,
            bound_r: 1,
        };
        let witness = RlweRelationProofWitness { r: &r, e: &e, v: &v };
        let transcript_initializer = b"Rlwe Test Transcript";

        let prover = RlweRelationProverVerifier::new(b"42", statement.n);
        let verifier = RlweRelationProverVerifier::new(b"42", statement.n);
        {
            let mut transcript = MerlinTranscript::new(transcript_initializer);
            let mut proof = prover.prove(&statement, &witness, &mut transcript)?;

            proof.z_r = vec![Scalar::from(1u128); 128];

            let mut transcript = MerlinTranscript::new(transcript_initializer);
            assert!(verifier
                .verify(&statement, &proof, &mut transcript)
                .err()
                .expect("Incorrect z_r should have been rejected.")
                .message()
                .contains("final check"));
        }
        {
            let mut transcript = MerlinTranscript::new(transcript_initializer);
            let mut proof = prover.prove(&statement, &witness, &mut transcript)?;

            proof.z_e = vec![Scalar::from(1u128); 128];

            let mut transcript = MerlinTranscript::new(transcript_initializer);
            assert!(verifier
                .verify(&statement, &proof, &mut transcript)
                .err()
                .expect("Incorrect z_e should have been rejected.")
                .message()
                .contains("final check"));
        }
        {
            let mut transcript = MerlinTranscript::new(transcript_initializer);
            let mut proof = prover.prove(&statement, &witness, &mut transcript)?;

            proof.z_vw = vec![Scalar::from(1u128); 128];

            let mut transcript = MerlinTranscript::new(transcript_initializer);
            assert!(verifier
                .verify(&statement, &proof, &mut transcript)
                .err()
                .expect("Incorrect z_vw should have been rejected.")
                .message()
                .contains("final check"));
        }
        Ok(())
    }

    #[test]
    fn test_verifer_tests_commitments() -> googletest::Result<()> {
        // We create an ahe_parameters instance to get the context reference and moduli objects.
        let qvec = vec![1000_000_009];
        let seed_wrapper = generate_seed()?;
        let ahe_parameters = create_public_parameters(2, 54001, &qvec, 1, 1.0, 1.0, &seed_wrapper)?;
        let context = get_rns_context_ref(&ahe_parameters);
        let n = 4;
        let moduli = get_moduli(&ahe_parameters);

        let a_buffer = [1, 2, 3, 4];
        let r_buffer = [1, 0, 1, -1];
        let e_buffer = [5, -9, 1, 12];
        let c_buffer = [5, -8, 9, 17];
        let v_buffer = [-1, -1, 4, 0];

        let a = read_small_rns_polynomial_from_buffer(&a_buffer, n as u64, &moduli)?;
        let c = read_small_rns_polynomial_from_buffer(&c_buffer, n as u64, &moduli)?;
        let r = read_small_rns_polynomial_from_buffer(&r_buffer, n as u64, &moduli)?;
        let e = read_small_rns_polynomial_from_buffer(&e_buffer, n as u64, &moduli)?;
        let v = read_small_rns_polynomial_from_buffer(&v_buffer, n as u64, &moduli)?;

        let statement = RlweRelationProofStatement {
            n: n,
            context: context,
            a: &a,
            flip_a: false,
            c: &c,
            bound_e: 16,
            bound_r: 1,
        };
        let witness = RlweRelationProofWitness { r: &r, e: &e, v: &v };
        let transcript_initializer = b"Rlwe Test Transcript";

        let prover = RlweRelationProverVerifier::new(b"42", statement.n);
        let verifier = RlweRelationProverVerifier::new(b"42", statement.n);
        {
            let mut transcript = MerlinTranscript::new(transcript_initializer);
            let mut proof = prover.prove(&statement, &witness, &mut transcript)?;

            proof.comm_rev = RistrettoPoint::hash_from_bytes::<Sha3_512>(b"6").compress();
        }
        {
            let mut transcript = MerlinTranscript::new(transcript_initializer);
            let mut proof = prover.prove(&statement, &witness, &mut transcript)?;

            proof.comm_wrho = RistrettoPoint::hash_from_bytes::<Sha3_512>(b"28").compress();

            transcript = MerlinTranscript::new(transcript_initializer);
            assert!(verifier
                .verify(&statement, &proof, &mut transcript)
                .err()
                .expect("Incorrect commitment should have been rejected.")
                .message()
                .contains("final check"));
        }
        {
            let mut transcript = MerlinTranscript::new(transcript_initializer);
            let mut proof = prover.prove(&statement, &witness, &mut transcript)?;

            proof.comm_y_r = RistrettoPoint::hash_from_bytes::<Sha3_512>(b"496").compress();

            transcript = MerlinTranscript::new(transcript_initializer);
            assert!(verifier
                .verify(&statement, &proof, &mut transcript)
                .err()
                .expect("Incorrect commitment should have been rejected.")
                .message()
                .contains("final check"));
        }
        {
            let mut transcript = MerlinTranscript::new(transcript_initializer);
            let mut proof = prover.prove(&statement, &witness, &mut transcript)?;

            proof.comm_y_e = RistrettoPoint::hash_from_bytes::<Sha3_512>(b"8128").compress();

            transcript = MerlinTranscript::new(transcript_initializer);
            assert!(verifier
                .verify(&statement, &proof, &mut transcript)
                .err()
                .expect("Incorrect commitment should have been rejected.")
                .message()
                .contains("final check"));
        }
        {
            let mut transcript = MerlinTranscript::new(transcript_initializer);
            let mut proof = prover.prove(&statement, &witness, &mut transcript)?;

            proof.comm_y_vw = RistrettoPoint::hash_from_bytes::<Sha3_512>(b"33550336").compress();

            transcript = MerlinTranscript::new(transcript_initializer);
            assert!(verifier
                .verify(&statement, &proof, &mut transcript)
                .err()
                .expect("Incorrect commitment should have been rejected.")
                .message()
                .contains("final check"));
        }
        Ok(())
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    enum TranscriptEvent {
        Append { label: &'static [u8], message: Vec<u8> },
        AppendU64 { label: &'static [u8], message: u64 },
        Challenge { label: &'static [u8], output: Vec<u8> },
    }

    #[derive(Clone)]
    struct RecordingTranscript {
        inner: MerlinTranscript,
        events: Vec<TranscriptEvent>,
    }

    impl RecordingTranscript {
        fn new(label: &'static [u8]) -> Self {
            Self { inner: MerlinTranscript::new(label), events: Vec::new() }
        }

        fn first_index_of(&self, is_challenge: bool, label: &[u8]) -> Option<usize> {
            self.events.iter().position(|e| match e {
                TranscriptEvent::Append { label: l, .. } => !is_challenge && *l == label,
                TranscriptEvent::Challenge { label: l, .. } => is_challenge && *l == label,
                TranscriptEvent::AppendU64 { .. } => false,
            })
        }

        fn append_payload(&self, label: &[u8]) -> Option<&[u8]> {
            self.events.iter().find_map(|e| match e {
                TranscriptEvent::Append { label: l, message } if *l == label => {
                    Some(message.as_slice())
                }
                _ => None,
            })
        }

        fn challenge_outputs(&self, label: &[u8]) -> Vec<Vec<u8>> {
            self.events
                .iter()
                .filter_map(|e| match e {
                    TranscriptEvent::Challenge { label: l, output } if *l == label => {
                        Some(output.clone())
                    }
                    _ => None,
                })
                .collect()
        }
    }

    impl Transcript for RecordingTranscript {
        fn append_message(&mut self, label: &'static [u8], message: &[u8]) {
            self.inner.append_message(label, message);
            self.events.push(TranscriptEvent::Append { label, message: message.to_vec() });
        }

        fn append_u64(&mut self, label: &'static [u8], message: u64) {
            self.inner.append_u64(label, message);
            self.events.push(TranscriptEvent::AppendU64 { label, message });
        }

        fn challenge_bytes(&mut self, label: &'static [u8], dest: &mut [u8]) {
            self.inner.challenge_bytes(label, dest);
            self.events.push(TranscriptEvent::Challenge { label, output: dest.to_vec() });
        }
    }

    #[test]
    fn test_range_verification_rejects_wrong_z_length() -> googletest::Result<()> {
        let qvec = vec![1000_000_009];
        let seed_wrapper = generate_seed()?;
        let ahe_parameters = create_public_parameters(2, 54001, &qvec, 1, 1.0, 1.0, &seed_wrapper)?;
        let context = get_rns_context_ref(&ahe_parameters);
        let n = 4;
        let moduli = get_moduli(&ahe_parameters);

        let a = read_small_rns_polynomial_from_buffer(&[1, 2, 3, 4], n as u64, &moduli)?;
        let c = read_small_rns_polynomial_from_buffer(&[5, -8, 9, 17], n as u64, &moduli)?;
        let r = read_small_rns_polynomial_from_buffer(&[1, 0, 1, -1], n as u64, &moduli)?;
        let e = read_small_rns_polynomial_from_buffer(&[5, -9, 1, 12], n as u64, &moduli)?;
        let v = read_small_rns_polynomial_from_buffer(&[-1, -1, 4, 0], n as u64, &moduli)?;

        let statement = RlweRelationProofStatement {
            n,
            context,
            a: &a,
            flip_a: false,
            c: &c,
            bound_e: 16,
            bound_r: 1,
        };
        let witness = RlweRelationProofWitness { r: &r, e: &e, v: &v };
        let transcript_initializer = b"Rlwe Test Transcript";

        let prover = RlweRelationProverVerifier::new(b"42", statement.n);
        let verifier = RlweRelationProverVerifier::new(b"42", statement.n);
        let mut transcript = MerlinTranscript::new(transcript_initializer);
        let base_proof = prover.prove(&statement, &witness, &mut transcript)?;

        let mut short_zr = base_proof.clone();
        short_zr.z_r.pop();
        let mut transcript = MerlinTranscript::new(transcript_initializer);
        assert!(verifier
            .verify(&statement, &short_zr, &mut transcript)
            .expect_err("Short z_r should fail")
            .message()
            .contains("not of correct length (128)"));

        let mut long_ze = base_proof.clone();
        long_ze.z_e.push(Scalar::from(0u64));
        let mut transcript = MerlinTranscript::new(transcript_initializer);
        assert!(verifier
            .verify(&statement, &long_ze, &mut transcript)
            .expect_err("Long z_e should fail")
            .message()
            .contains("not of correct length (128)"));

        let mut empty_zvw = base_proof;
        empty_zvw.z_vw.clear();
        let mut transcript = MerlinTranscript::new(transcript_initializer);
        assert!(verifier
            .verify(&statement, &empty_zvw, &mut transcript)
            .expect_err("Empty z_vw should fail")
            .message()
            .contains("not of correct length (128)"));

        Ok(())
    }

    #[test]
    fn test_transcript_absorbs_z_before_flattening_and_phi() -> googletest::Result<()> {
        let qvec = vec![1000_000_009];
        let seed_wrapper = generate_seed()?;
        let ahe_parameters = create_public_parameters(2, 54001, &qvec, 1, 1.0, 1.0, &seed_wrapper)?;
        let context = get_rns_context_ref(&ahe_parameters);
        let n = 4;
        let moduli = get_moduli(&ahe_parameters);

        let a = read_small_rns_polynomial_from_buffer(&[1, 2, 3, 4], n as u64, &moduli)?;
        let c = read_small_rns_polynomial_from_buffer(&[5, -8, 9, 17], n as u64, &moduli)?;
        let r = read_small_rns_polynomial_from_buffer(&[1, 0, 1, -1], n as u64, &moduli)?;
        let e = read_small_rns_polynomial_from_buffer(&[5, -9, 1, 12], n as u64, &moduli)?;
        let v = read_small_rns_polynomial_from_buffer(&[-1, -1, 4, 0], n as u64, &moduli)?;

        let statement = RlweRelationProofStatement {
            n,
            context,
            a: &a,
            flip_a: false,
            c: &c,
            bound_e: 16,
            bound_r: 1,
        };
        let witness = RlweRelationProofWitness { r: &r, e: &e, v: &v };
        let transcript_initializer = b"Rlwe Test Transcript";

        let prover = RlweRelationProverVerifier::new(b"42", statement.n);
        let verifier = RlweRelationProverVerifier::new(b"42", statement.n);

        let mut prover_tx = RecordingTranscript::new(transcript_initializer);
        let proof = prover.prove(&statement, &witness, &mut prover_tx)?;

        let mut verifier_tx = RecordingTranscript::new(transcript_initializer);
        verifier.verify(&statement, &proof, &mut verifier_tx)?;

        assert_eq!(prover_tx.events, verifier_tx.events);

        let idx_comm_y_r = verifier_tx.first_index_of(false, b"comm_y_r").unwrap();
        let idx_mat_r = verifier_tx.first_index_of(true, b"range_matrix_r").unwrap();
        let idx_z_r = verifier_tx.first_index_of(false, b"z_r").unwrap();
        let idx_flat_r = verifier_tx.first_index_of(true, b"psi_r").unwrap();

        let idx_comm_y_e = verifier_tx.first_index_of(false, b"comm_y_e").unwrap();
        let idx_mat_e = verifier_tx.first_index_of(true, b"range_matrix_e").unwrap();
        let idx_z_e = verifier_tx.first_index_of(false, b"z_e").unwrap();
        let idx_flat_e = verifier_tx.first_index_of(true, b"psi_e").unwrap();

        let idx_comm_y_vw = verifier_tx.first_index_of(false, b"comm_y_vw").unwrap();
        let idx_mat_vw = verifier_tx.first_index_of(true, b"range_matrix_vw").unwrap();
        let idx_z_vw = verifier_tx.first_index_of(false, b"z_vw").unwrap();
        let idx_flat_vw = verifier_tx.first_index_of(true, b"psi_vw").unwrap();

        let idx_phi = verifier_tx.first_index_of(true, b"phi").unwrap();

        assert!(idx_comm_y_r < idx_mat_r);
        assert!(idx_mat_r < idx_z_r);
        assert!(idx_z_r < idx_flat_r);
        assert!(idx_flat_r < idx_comm_y_e);
        assert!(idx_comm_y_e < idx_mat_e);
        assert!(idx_mat_e < idx_z_e);
        assert!(idx_z_e < idx_flat_e);
        assert!(idx_flat_e < idx_comm_y_vw);
        assert!(idx_comm_y_vw < idx_mat_vw);
        assert!(idx_mat_vw < idx_z_vw);
        assert!(idx_z_vw < idx_flat_vw);
        assert!(idx_flat_vw < idx_phi);

        for (label, z_vec) in
            [(&b"z_r"[..], &proof.z_r), (&b"z_e"[..], &proof.z_e), (&b"z_vw"[..], &proof.z_vw)]
        {
            let expected_bytes: Vec<u8> = z_vec.iter().flat_map(|s| *s.as_bytes()).collect();
            assert_eq!(verifier_tx.append_payload(label), Some(expected_bytes.as_slice()));
        }

        let toggle_scalar = |s: Scalar| {
            if s == Scalar::from(0u64) {
                Scalar::from(1u64)
            } else {
                Scalar::from(0u64)
            }
        };

        // Mutating z_r within bounds must alter psi_r (and subsequent challenges) and fail.
        {
            let mut mutated = proof.clone();
            mutated.z_r[0] = toggle_scalar(mutated.z_r[0]);
            let mut tx = RecordingTranscript::new(transcript_initializer);
            assert!(verifier
                .verify(&statement, &mutated, &mut tx)
                .expect_err("Mutated z_r must fail verification")
                .message()
                .contains("final check"));
            assert_eq!(
                tx.challenge_outputs(b"range_matrix_r"),
                verifier_tx.challenge_outputs(b"range_matrix_r")
            );
            assert_ne!(tx.challenge_outputs(b"psi_r"), verifier_tx.challenge_outputs(b"psi_r"));
            assert_ne!(tx.challenge_outputs(b"phi"), verifier_tx.challenge_outputs(b"phi"));
        }

        // Mutating z_e within bounds must leave psi_r intact, alter psi_e and phi, and fail.
        {
            let mut mutated = proof.clone();
            mutated.z_e[0] = toggle_scalar(mutated.z_e[0]);
            let mut tx = RecordingTranscript::new(transcript_initializer);
            assert!(verifier
                .verify(&statement, &mutated, &mut tx)
                .expect_err("Mutated z_e must fail verification")
                .message()
                .contains("final check"));
            assert_eq!(tx.challenge_outputs(b"psi_r"), verifier_tx.challenge_outputs(b"psi_r"));
            assert_eq!(
                tx.challenge_outputs(b"range_matrix_e"),
                verifier_tx.challenge_outputs(b"range_matrix_e")
            );
            assert_ne!(tx.challenge_outputs(b"psi_e"), verifier_tx.challenge_outputs(b"psi_e"));
            assert_ne!(tx.challenge_outputs(b"phi"), verifier_tx.challenge_outputs(b"phi"));
        }

        // Mutating z_vw within bounds must leave psi_r and psi_e intact, alter psi_vw and phi, and fail.
        {
            let mut mutated = proof.clone();
            mutated.z_vw[0] = toggle_scalar(mutated.z_vw[0]);
            let mut tx = RecordingTranscript::new(transcript_initializer);
            assert!(verifier
                .verify(&statement, &mutated, &mut tx)
                .expect_err("Mutated z_vw must fail verification")
                .message()
                .contains("final check"));
            assert_eq!(tx.challenge_outputs(b"psi_e"), verifier_tx.challenge_outputs(b"psi_e"));
            assert_eq!(
                tx.challenge_outputs(b"range_matrix_vw"),
                verifier_tx.challenge_outputs(b"range_matrix_vw")
            );
            assert_ne!(tx.challenge_outputs(b"psi_vw"), verifier_tx.challenge_outputs(b"psi_vw"));
            assert_ne!(tx.challenge_outputs(b"phi"), verifier_tx.challenge_outputs(b"phi"));
        }

        Ok(())
    }

    #[gtest]
    fn test_statement_absorbed_before_comm_rev_and_rho() -> googletest::Result<()> {
        let qvec = vec![1000_000_009];
        let seed_wrapper = generate_seed()?;
        let ahe_parameters = create_public_parameters(2, 54001, &qvec, 1, 1.0, 1.0, &seed_wrapper)?;
        let context = get_rns_context_ref(&ahe_parameters);
        let n = 4;
        let q = 1000_000_009u128;
        let moduli = get_moduli(&ahe_parameters);

        let a_buffer = [1, 2, 3, 4];
        let r_buffer = [1, 0, 1, -1];
        let e_buffer = [5, -9, 1, 12];
        let c_buffer = [5, -8, 9, 17];
        let v_buffer = [-1, -1, 4, 0];

        let a = read_small_rns_polynomial_from_buffer(&a_buffer, n as u64, &moduli)?;
        let c = read_small_rns_polynomial_from_buffer(&c_buffer, n as u64, &moduli)?;
        let r = read_small_rns_polynomial_from_buffer(&r_buffer, n as u64, &moduli)?;
        let e = read_small_rns_polynomial_from_buffer(&e_buffer, n as u64, &moduli)?;
        let v = read_small_rns_polynomial_from_buffer(&v_buffer, n as u64, &moduli)?;

        let statement = RlweRelationProofStatement {
            n,
            context,
            a: &a,
            flip_a: false,
            c: &c,
            bound_e: 16,
            bound_r: 1,
        };
        let witness = RlweRelationProofWitness { r: &r, e: &e, v: &v };
        let transcript_initializer = b"Rlwe Statement Binding Test";

        let prover = RlweRelationProverVerifier::new(b"42", statement.n);
        let mut prover_tx = RecordingTranscript::new(transcript_initializer);
        let proof = prover.prove(&statement, &witness, &mut prover_tx)?;

        let verifier = RlweRelationProverVerifier::new(b"42", statement.n);
        let mut verifier_tx = RecordingTranscript::new(transcript_initializer);
        verifier.verify(&statement, &proof, &mut verifier_tx)?;

        verify_eq!(prover_tx.events, verifier_tx.events)?;

        let expected_n_bytes = (n as u64).to_le_bytes();
        let expected_q_bytes = q.to_le_bytes();
        let expected_bound_e_bytes = statement.bound_e.to_le_bytes();
        let expected_bound_r_bytes = statement.bound_r.to_le_bytes();
        let expected_flip_a_bytes = [u8::from(statement.flip_a)];
        let expected_a_bytes: Vec<u8> = unpack_rns_polynomial(&statement.context, &a, n)?
            .into_iter()
            .flat_map(u128::to_le_bytes)
            .collect();
        let expected_c_bytes: Vec<u8> = unpack_rns_polynomial(&statement.context, &c, n)?
            .into_iter()
            .flat_map(u128::to_le_bytes)
            .collect();
        let expected_fields: [(&[u8], &[u8]); 7] = [
            (b"statement_n", &expected_n_bytes),
            (b"statement_q", &expected_q_bytes),
            (b"statement_bound_e", &expected_bound_e_bytes),
            (b"statement_bound_r", &expected_bound_r_bytes),
            (b"statement_flip_a", &expected_flip_a_bytes),
            (b"statement_a", expected_a_bytes.as_slice()),
            (b"statement_c", expected_c_bytes.as_slice()),
        ];

        for tx in [&prover_tx, &verifier_tx] {
            let idx_comm_rev = tx
                .first_index_of(false, b"witness commitment")
                .expect("witness commitment must be absorbed into transcript");
            let idx_rho = tx.first_index_of(true, b"rho").expect("rho challenge must be squeezed");
            verify_lt!(idx_comm_rev, idx_rho)?;
            for (label, expected_bytes) in expected_fields {
                let idx_field = tx
                    .first_index_of(false, label)
                    .expect("statement field must be absorbed into transcript");
                verify_lt!(idx_field, idx_comm_rev)?;
                verify_eq!(tx.append_payload(label), Some(expected_bytes))?;
            }
        }
        verify_eq!(prover_tx.challenge_outputs(b"rho"), verifier_tx.challenge_outputs(b"rho"))?;

        // Mutating any statement field must change the derived rho challenges and fail
        // verification.
        let a_mutated = read_small_rns_polynomial_from_buffer(&[2, 2, 3, 4], n as u64, &moduli)?;
        let c_mutated = read_small_rns_polynomial_from_buffer(&[6, -8, 9, 17], n as u64, &moduli)?;
        let q_mutated_vec = vec![1000_000_033];
        let ahe_parameters_mutated_q =
            create_public_parameters(2, 54001, &q_mutated_vec, 1, 1.0, 1.0, &seed_wrapper)?;
        let moduli_mutated_q = get_moduli(&ahe_parameters_mutated_q);
        let a_mutated_q =
            read_small_rns_polynomial_from_buffer(&a_buffer, n as u64, &moduli_mutated_q)?;
        let c_mutated_q =
            read_small_rns_polynomial_from_buffer(&c_buffer, n as u64, &moduli_mutated_q)?;
        let mutated_statements = [
            RlweRelationProofStatement {
                n,
                context: get_rns_context_ref(&ahe_parameters),
                a: &a_mutated,
                flip_a: false,
                c: &c,
                bound_e: 16,
                bound_r: 1,
            },
            RlweRelationProofStatement {
                n,
                context: get_rns_context_ref(&ahe_parameters),
                a: &a,
                flip_a: true,
                c: &c,
                bound_e: 16,
                bound_r: 1,
            },
            RlweRelationProofStatement {
                n,
                context: get_rns_context_ref(&ahe_parameters),
                a: &a,
                flip_a: false,
                c: &c_mutated,
                bound_e: 16,
                bound_r: 1,
            },
            RlweRelationProofStatement {
                n,
                context: get_rns_context_ref(&ahe_parameters_mutated_q),
                a: &a_mutated_q,
                flip_a: false,
                c: &c_mutated_q,
                bound_e: 16,
                bound_r: 1,
            },
            RlweRelationProofStatement {
                n,
                context: get_rns_context_ref(&ahe_parameters),
                a: &a,
                flip_a: false,
                c: &c,
                bound_e: 17,
                bound_r: 1,
            },
            RlweRelationProofStatement {
                n,
                context: get_rns_context_ref(&ahe_parameters),
                a: &a,
                flip_a: false,
                c: &c,
                bound_e: 16,
                bound_r: 2,
            },
        ];
        for mutated_statement in &mutated_statements {
            let mut mutated_tx = RecordingTranscript::new(transcript_initializer);
            let mutated_result = verifier.verify(mutated_statement, &proof, &mut mutated_tx);
            verify_true!(mutated_result.is_err())?;
            verify_ne!(
                mutated_tx.challenge_outputs(b"rho"),
                verifier_tx.challenge_outputs(b"rho")
            )?;
        }
        Ok(())
    }

    #[gtest]
    fn test_round_combination_scalars_sampled_after_phi_and_nonzero() -> googletest::Result<()> {
        struct CannedTranscript {
            responses: std::collections::VecDeque<Vec<u8>>,
        }

        impl Transcript for CannedTranscript {
            fn append_message(&mut self, _label: &'static [u8], _message: &[u8]) {}

            fn append_u64(&mut self, _label: &'static [u8], _message: u64) {}

            fn challenge_bytes(&mut self, _label: &'static [u8], dest: &mut [u8]) {
                if let Some(next) = self.responses.pop_front() {
                    dest.copy_from_slice(&next);
                } else {
                    dest.fill(0);
                }
            }
        }

        // First draw yields Scalar::ZERO; resampling picks up the subsequent non-zero draw.
        let mut nonzero_bytes = vec![0u8; 64];
        nonzero_bytes[0] = 7;
        let mut retrying_tx = CannedTranscript {
            responses: std::collections::VecDeque::from([vec![0u8; 64], nonzero_bytes]),
        };
        let sampled = sample_nonzero_challenge_scalar(&mut retrying_tx, b"beta_wrho")?;
        verify_eq!(sampled, Scalar::from(7u64))?;

        // A transcript that only returns zeros fails cleanly instead of returning Scalar::ZERO.
        let mut zero_tx = CannedTranscript { responses: std::collections::VecDeque::new() };
        verify_true!(sample_nonzero_challenge_scalar(&mut zero_tx, b"beta_wrho").is_err())?;

        // Verify that prove and verify squeeze all five 64-byte combination scalars after `phi`.
        let qvec = vec![1000_000_009];
        let seed_wrapper = generate_seed()?;
        let ahe_parameters = create_public_parameters(2, 54001, &qvec, 1, 1.0, 1.0, &seed_wrapper)?;
        let context = get_rns_context_ref(&ahe_parameters);
        let n = 4;
        let moduli = get_moduli(&ahe_parameters);

        let a = read_small_rns_polynomial_from_buffer(&[1, 2, 3, 4], n as u64, &moduli)?;
        let c = read_small_rns_polynomial_from_buffer(&[5, -8, 9, 17], n as u64, &moduli)?;
        let r = read_small_rns_polynomial_from_buffer(&[1, 0, 1, -1], n as u64, &moduli)?;
        let e = read_small_rns_polynomial_from_buffer(&[5, -9, 1, 12], n as u64, &moduli)?;
        let v = read_small_rns_polynomial_from_buffer(&[-1, -1, 4, 0], n as u64, &moduli)?;

        let statement = RlweRelationProofStatement {
            n,
            context,
            a: &a,
            flip_a: false,
            c: &c,
            bound_e: 16,
            bound_r: 1,
        };
        let witness = RlweRelationProofWitness { r: &r, e: &e, v: &v };
        let transcript_initializer = b"Rlwe Round Combination Transcript";

        let prover = RlweRelationProverVerifier::new(b"42", n);
        let verifier = RlweRelationProverVerifier::new(b"42", n);

        let mut prover_tx = RecordingTranscript::new(transcript_initializer);
        let proof = prover.prove(&statement, &witness, &mut prover_tx)?;

        let mut verifier_tx = RecordingTranscript::new(transcript_initializer);
        verifier.verify(&statement, &proof, &mut verifier_tx)?;

        verify_eq!(prover_tx.events, verifier_tx.events)?;

        let idx_phi = verifier_tx.first_index_of(true, b"phi").unwrap();
        let idx_lip_dom_sep = verifier_tx.first_index_of(false, b"dom-sep").unwrap();
        let labels = [
            &b"beta_rev"[..],
            &b"beta_wrho"[..],
            &b"beta_y_r"[..],
            &b"beta_y_e"[..],
            &b"beta_y_vw"[..],
        ];
        let mut prev_idx = idx_phi;
        let mut scalars = Vec::with_capacity(labels.len());
        for label in labels {
            let idx = verifier_tx.first_index_of(true, label).unwrap();
            verify_lt!(prev_idx, idx)?;
            verify_lt!(idx, idx_lip_dom_sep)?;
            prev_idx = idx;

            let draws = verifier_tx.challenge_outputs(label);
            verify_eq!(draws.len(), 1)?;
            verify_eq!(draws[0].len(), 64)?;
            let buf: [u8; 64] = draws[0].as_slice().try_into().unwrap();
            let s = Scalar::from_bytes_mod_order_wide(&buf);
            verify_ne!(s, Scalar::ZERO)?;
            verify_ne!(s, Scalar::ONE)?;
            scalars.push(s);
        }
        // All five combination scalars must be pairwise distinct.
        for i in 0..scalars.len() {
            for j in (i + 1)..scalars.len() {
                verify_ne!(scalars[i], scalars[j])?;
            }
        }
        Ok(())
    }

    #[gtest]
    fn test_scale_public_vec_for_round_combination_exact_slices() -> googletest::Result<()> {
        let n = 4;
        let range_comm_offset = 3 * n + MAX_RHOS;
        let betas = RoundCombinationScalars {
            beta_rev: Scalar::from(2u64),
            beta_wrho: Scalar::from(3u64),
            beta_y_r: Scalar::from(5u64),
            beta_y_e: Scalar::from(7u64),
            beta_y_vw: Scalar::from(11u64),
        };
        let mut public_vec = vec![Scalar::ONE; range_comm_offset + 384];
        scale_public_vec_for_round_combination(&mut public_vec, n, range_comm_offset, &betas);

        let inv_rev = betas.beta_rev.invert();
        let inv_wrho = betas.beta_wrho.invert();
        let inv_y_r = betas.beta_y_r.invert();
        let inv_y_e = betas.beta_y_e.invert();
        let inv_y_vw = betas.beta_y_vw.invert();

        verify_eq!(public_vec[0..3 * n], vec![inv_rev; 3 * n][..])?;
        verify_eq!(public_vec[3 * n..range_comm_offset], vec![inv_wrho; MAX_RHOS][..])?;
        verify_eq!(public_vec[range_comm_offset..range_comm_offset + 128], vec![inv_y_r; 128][..])?;
        verify_eq!(
            public_vec[range_comm_offset + 128..range_comm_offset + 256],
            vec![inv_y_e; 128][..]
        )?;
        verify_eq!(
            public_vec[range_comm_offset + 256..range_comm_offset + 384],
            vec![inv_y_vw; 128][..]
        )?;
        Ok(())
    }

    #[gtest]
    #[allow(non_snake_case)]
    fn test_rejects_cross_round_commitment_offset() -> googletest::Result<()> {
        let qvec = vec![1000_000_009];
        let seed_wrapper = generate_seed()?;
        let ahe_parameters = create_public_parameters(2, 54001, &qvec, 1, 1.0, 1.0, &seed_wrapper)?;
        let context = get_rns_context_ref(&ahe_parameters);
        let n = 4;
        let moduli = get_moduli(&ahe_parameters);

        // Choose c = [1_000_000, 0, 0, 0], where e[0] = 1_000_000 exceeds bound_e = 16.
        let a = read_small_rns_polynomial_from_buffer(&[1, 2, 3, 4], n as u64, &moduli)?;
        let c = read_small_rns_polynomial_from_buffer(&[1_000_000, 0, 0, 0], n as u64, &moduli)?;
        let statement = RlweRelationProofStatement {
            n,
            context,
            a: &a,
            flip_a: false,
            c: &c,
            bound_e: 16,
            bound_r: 1,
        };
        let transcript_initializer = b"Rlwe Cross-Round Commitment Offset Test";

        let prover = RlweRelationProverVerifier::new(b"42", n);
        let verifier = RlweRelationProverVerifier::new(b"42", n);

        let ValidatedStatementParams { q, samples_required } =
            check_statement_can_be_handled(&statement, n)?;
        let a_unpacked = unpack_rns_polynomial(&statement.context, &a, n)?;
        let c_unpacked = unpack_rns_polynomial(&statement.context, &c, n)?;
        let range_comm_offset = 3 * n + MAX_RHOS;

        let mut transcript = MerlinTranscript::new(transcript_initializer);
        append_statement(&mut transcript, &statement, q, &a_unpacked, &c_unpacked);

        // Commit to zero vectors in earlier rounds so generator slots for e[0] and y_e[0]
        // are deferred until after rho, tau, R_e, and psi_e are fixed.
        let delta_rev = Scalar::from(11u64);
        let comm_rev =
            prover.lip.commit_partial(&vec![Scalar::ZERO; 3 * n], delta_rev, 0, 3 * n)?;
        transcript.append_message(b"witness commitment", &comm_rev.compress().to_bytes());

        let rho_vec = sample_rhos(&mut transcript, q, samples_required);

        let delta_w = Scalar::from(13u64);
        let comm_wrho = prover.lip.commit_partial(
            &vec![Scalar::ZERO; MAX_RHOS],
            delta_w,
            3 * n,
            range_comm_offset,
        )?;
        transcript.append_message(b"w(rho) commitment", &comm_wrho.compress().to_bytes());

        let (arho_vec, crho_vec, prho_vec) =
            evaluate_public_polynomials(&rho_vec, &a_unpacked, &c_unpacked, n, q, samples_required);
        let mut tau_buf = [0u8; 16];
        transcript.challenge_bytes(b"tau", &mut tau_buf);
        let tau = Scalar::from(u128::from_le_bytes(tau_buf));

        let (mut public_vec, mut result) = create_public_vec(
            &rho_vec,
            &arho_vec,
            &crho_vec,
            &prho_vec,
            tau,
            q,
            n,
            samples_required,
        );

        let delta_y_r = Scalar::from(17u64);
        let comm_y_r = prover.lip.commit_partial(
            &vec![Scalar::ZERO; 128],
            delta_y_r,
            range_comm_offset,
            range_comm_offset + 128,
        )?;
        let z_r = [Scalar::ZERO; 128];
        let (R_r, psi_r) = generate_range_product_for_verification_and_verify_z_bound(
            n,
            statement.bound_r,
            comm_y_r,
            &z_r,
            &mut transcript,
            &RANGE_LABELS_R,
        )?;

        let delta_y_e = Scalar::from(19u64);
        let comm_y_e = prover.lip.commit_partial(
            &vec![Scalar::ZERO; 128],
            delta_y_e,
            range_comm_offset + 128,
            range_comm_offset + 256,
        )?;
        let z_e = [Scalar::ZERO; 128];
        let (R_e, psi_e) = generate_range_product_for_verification_and_verify_z_bound(
            n,
            statement.bound_e,
            comm_y_e,
            &z_e,
            &mut transcript,
            &RANGE_LABELS_E,
        )?;

        // Place e[0] and compensating y_e[0] in earlier-round generator slots inside comm_y_vw.
        let e0 = Scalar::from(1_000_000u128);
        verify_ne!(psi_e[0], Scalar::ZERO)?;
        let y_e0 = -(R_e[0] * e0) * psi_e[0].invert();
        let mut offset_vec = vec![Scalar::ZERO; range_comm_offset + 384];
        offset_vec[n] = e0;
        offset_vec[range_comm_offset + 128] = y_e0;

        let delta_y_vw = Scalar::from(23u64);
        let comm_y_vw = prover.lip.commit(&offset_vec, delta_y_vw)?.decompress().unwrap();
        let z_vw = [Scalar::ZERO; 128];
        let (R_vw, psi_vw) = generate_range_product_for_verification_and_verify_z_bound(
            n + MAX_RHOS,
            q * (n as u128),
            comm_y_vw,
            &z_vw,
            &mut transcript,
            &RANGE_LABELS_VW,
        )?;

        update_public_vec_for_range_proof(
            &mut public_vec,
            &mut result,
            &R_r,
            &R_e,
            &R_vw,
            &z_r,
            &z_e,
            &z_vw,
            &psi_r,
            &psi_e,
            &psi_vw,
            n,
            range_comm_offset,
            samples_required,
            &mut transcript,
        );

        // Confirm that without per-round combination scalars, the direct commitment sum and
        // inner product would match the statement.
        verify_eq!(zk_linear_innerproduct::inner_product(&offset_vec, &public_vec), result)?;
        let uncombined_comm = comm_rev + comm_wrho + comm_y_r + comm_y_e + comm_y_vw;
        let uncombined_delta = delta_rev + delta_w + delta_y_r + delta_y_e + delta_y_vw;
        verify_eq!(uncombined_comm.compress(), prover.lip.commit(&offset_vec, uncombined_delta)?)?;

        // Under the verifier's random round combination, the combined commitment opens to
        // `beta_y_vw * offset_vec`, whose inner product with the inverse-scaled `public_vec`
        // no longer equals `result`.
        let betas = sample_round_combination_scalars(&mut transcript)?;
        scale_public_vec_for_round_combination(&mut public_vec, n, range_comm_offset, &betas);
        let combined_comm =
            combine_round_commitments(comm_rev, comm_wrho, comm_y_r, comm_y_e, comm_y_vw, &betas);
        let combined_opening: Vec<Scalar> =
            offset_vec.iter().map(|&entry| betas.beta_y_vw * entry).collect();
        let combined_delta = betas.beta_rev * delta_rev
            + betas.beta_wrho * delta_w
            + betas.beta_y_r * delta_y_r
            + betas.beta_y_e * delta_y_e
            + betas.beta_y_vw * delta_y_vw;
        verify_eq!(
            combined_comm.compress(),
            prover.lip.commit(&combined_opening, combined_delta)?
        )?;
        verify_ne!(zk_linear_innerproduct::inner_product(&combined_opening, &public_vec), result)?;

        let lip_statement = LinearInnerProductProofStatement {
            n: range_comm_offset + 3 * 128,
            b: public_vec,
            c: result,
            comm_a: combined_comm.compress(),
        };
        let lip_witness =
            LinearInnerProductProofWitness { a: combined_opening, delta_a: combined_delta };
        let lip_proof = prover.lip.prove(&lip_statement, &lip_witness, &mut transcript)?;

        let proof = RlweRelationProof {
            comm_rev: comm_rev.compress(),
            comm_wrho: comm_wrho.compress(),
            comm_y_r: comm_y_r.compress(),
            comm_y_e: comm_y_e.compress(),
            comm_y_vw: comm_y_vw.compress(),
            z_r: z_r.to_vec(),
            z_e: z_e.to_vec(),
            z_vw: z_vw.to_vec(),
            lip_proof,
        };

        let mut verify_transcript = MerlinTranscript::new(transcript_initializer);
        let verify_result = verifier.verify(&statement, &proof, &mut verify_transcript);
        assert!(verify_result
            .err()
            .expect("Proof with cross-round commitment offset should be rejected.")
            .message()
            .contains("final check"));
        Ok(())
    }

    #[gtest]
    #[allow(non_snake_case)]
    fn test_rejects_cross_round_smuggling_into_each_later_commitment() -> googletest::Result<()> {
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum TargetRound {
            Wrho,
            YR,
            YE,
            YVw,
        }

        let qvec = vec![1000_000_009];
        let seed_wrapper = generate_seed()?;
        let ahe_parameters = create_public_parameters(2, 54001, &qvec, 1, 1.0, 1.0, &seed_wrapper)?;
        let context = get_rns_context_ref(&ahe_parameters);
        let n = 4;
        let moduli = get_moduli(&ahe_parameters);

        // Statement with valid witness r = 0, e = [1, 0, 0, 0], v = 0, wrho = 0, y_* = 0.
        // Placing e[0] = 1 into any later round commitment instead of `comm_rev` would pass with
        // unit combination weights, and must be rejected for every later round.
        let a = read_small_rns_polynomial_from_buffer(&[1, 2, 3, 4], n as u64, &moduli)?;
        let c = read_small_rns_polynomial_from_buffer(&[1, 0, 0, 0], n as u64, &moduli)?;
        let statement = RlweRelationProofStatement {
            n,
            context,
            a: &a,
            flip_a: false,
            c: &c,
            bound_e: 16,
            bound_r: 1,
        };
        let transcript_initializer = b"Rlwe Per-Round Smuggling Test";

        let prover = RlweRelationProverVerifier::new(b"42", n);
        let verifier = RlweRelationProverVerifier::new(b"42", n);

        let ValidatedStatementParams { q, samples_required } =
            check_statement_can_be_handled(&statement, n)?;
        let a_unpacked = unpack_rns_polynomial(&statement.context, &a, n)?;
        let c_unpacked = unpack_rns_polynomial(&statement.context, &c, n)?;
        let range_comm_offset = 3 * n + MAX_RHOS;

        let mut smuggled_vec = vec![Scalar::ZERO; range_comm_offset + 384];
        smuggled_vec[n] = Scalar::ONE;
        let signed_e = [1i128, 0, 0, 0];
        let half_loose_bound_e =
            ((statement.bound_e * 2500 * (u128::isqrt(n as u128) + 1)) / 2) as i128;

        for target in [TargetRound::Wrho, TargetRound::YR, TargetRound::YE, TargetRound::YVw] {
            let mut transcript = MerlinTranscript::new(transcript_initializer);
            append_statement(&mut transcript, &statement, q, &a_unpacked, &c_unpacked);

            let delta_rev = Scalar::from(11u64);
            let comm_rev =
                prover.lip.commit_partial(&vec![Scalar::ZERO; 3 * n], delta_rev, 0, 3 * n)?;
            transcript.append_message(b"witness commitment", &comm_rev.compress().to_bytes());

            let rho_vec = sample_rhos(&mut transcript, q, samples_required);

            let delta_w = Scalar::from(13u64);
            let comm_wrho = if target == TargetRound::Wrho {
                prover.lip.commit(&smuggled_vec, delta_w)?.decompress().unwrap()
            } else {
                prover.lip.commit_partial(
                    &vec![Scalar::ZERO; MAX_RHOS],
                    delta_w,
                    3 * n,
                    range_comm_offset,
                )?
            };
            transcript.append_message(b"w(rho) commitment", &comm_wrho.compress().to_bytes());

            let (arho_vec, crho_vec, prho_vec) = evaluate_public_polynomials(
                &rho_vec,
                &a_unpacked,
                &c_unpacked,
                n,
                q,
                samples_required,
            );
            let mut tau_buf = [0u8; 16];
            transcript.challenge_bytes(b"tau", &mut tau_buf);
            let tau = Scalar::from(u128::from_le_bytes(tau_buf));

            let (mut public_vec, mut result) = create_public_vec(
                &rho_vec,
                &arho_vec,
                &crho_vec,
                &prho_vec,
                tau,
                q,
                n,
                samples_required,
            );

            let delta_y_r = Scalar::from(17u64);
            let comm_y_r = if target == TargetRound::YR {
                prover.lip.commit(&smuggled_vec, delta_y_r)?.decompress().unwrap()
            } else {
                prover.lip.commit_partial(
                    &vec![Scalar::ZERO; 128],
                    delta_y_r,
                    range_comm_offset,
                    range_comm_offset + 128,
                )?
            };
            let z_r = [Scalar::ZERO; 128];
            let (R_r, psi_r) = generate_range_product_for_verification_and_verify_z_bound(
                n,
                statement.bound_r,
                comm_y_r,
                &z_r,
                &mut transcript,
                &RANGE_LABELS_R,
            )?;

            let delta_y_e = Scalar::from(19u64);
            let comm_y_e = if target == TargetRound::YE {
                prover.lip.commit(&smuggled_vec, delta_y_e)?.decompress().unwrap()
            } else {
                prover.lip.commit_partial(
                    &vec![Scalar::ZERO; 128],
                    delta_y_e,
                    range_comm_offset + 128,
                    range_comm_offset + 256,
                )?
            };
            transcript.append_message(RANGE_LABELS_E.comm_y, &comm_y_e.compress().to_bytes());
            let R1_e = generate_challenge_matrix(&mut transcript, RANGE_LABELS_E.range_matrix, n);
            let R2_e = generate_challenge_matrix(&mut transcript, RANGE_LABELS_E.range_matrix, n);
            let z_e_i128 = try_matrices_and_compute_z(
                &signed_e,
                &R1_e,
                &R2_e,
                &[0i128; 128],
                half_loose_bound_e,
            )?;
            let z_e: [Scalar; 128] = z_e_i128
                .into_iter()
                .map(|z| {
                    Scalar::from((z + half_loose_bound_e) as u128)
                        - Scalar::from(half_loose_bound_e as u128)
                })
                .collect::<Vec<_>>()
                .try_into()
                .unwrap();
            append_scalar_slice(&mut transcript, RANGE_LABELS_E.z, &z_e);
            let (R_e, psi_e) =
                flatten_challenge_matrix(&mut transcript, R1_e, R2_e, RANGE_LABELS_E.psi)?;

            let delta_y_vw = Scalar::from(23u64);
            let comm_y_vw = if target == TargetRound::YVw {
                prover.lip.commit(&smuggled_vec, delta_y_vw)?.decompress().unwrap()
            } else {
                prover.lip.commit_partial(
                    &vec![Scalar::ZERO; 128],
                    delta_y_vw,
                    range_comm_offset + 256,
                    range_comm_offset + 384,
                )?
            };
            let z_vw = [Scalar::ZERO; 128];
            let (R_vw, psi_vw) = generate_range_product_for_verification_and_verify_z_bound(
                n + MAX_RHOS,
                q * (n as u128),
                comm_y_vw,
                &z_vw,
                &mut transcript,
                &RANGE_LABELS_VW,
            )?;

            update_public_vec_for_range_proof(
                &mut public_vec,
                &mut result,
                &R_r,
                &R_e,
                &R_vw,
                &z_r,
                &z_e,
                &z_vw,
                &psi_r,
                &psi_e,
                &psi_vw,
                n,
                range_comm_offset,
                samples_required,
                &mut transcript,
            );

            // Without round combination weights, the smuggled vector satisfies the inner product.
            verify_eq!(zk_linear_innerproduct::inner_product(&smuggled_vec, &public_vec), result)?;

            let betas = sample_round_combination_scalars(&mut transcript)?;
            let target_beta = match target {
                TargetRound::Wrho => betas.beta_wrho,
                TargetRound::YR => betas.beta_y_r,
                TargetRound::YE => betas.beta_y_e,
                TargetRound::YVw => betas.beta_y_vw,
            };
            scale_public_vec_for_round_combination(&mut public_vec, n, range_comm_offset, &betas);
            let combined_comm = combine_round_commitments(
                comm_rev, comm_wrho, comm_y_r, comm_y_e, comm_y_vw, &betas,
            );
            let combined_opening: Vec<Scalar> =
                smuggled_vec.iter().map(|&entry| target_beta * entry).collect();
            let combined_delta = betas.beta_rev * delta_rev
                + betas.beta_wrho * delta_w
                + betas.beta_y_r * delta_y_r
                + betas.beta_y_e * delta_y_e
                + betas.beta_y_vw * delta_y_vw;
            verify_eq!(
                combined_comm.compress(),
                prover.lip.commit(&combined_opening, combined_delta)?
            )?;
            verify_ne!(
                zk_linear_innerproduct::inner_product(&combined_opening, &public_vec),
                result
            )?;

            let lip_statement = LinearInnerProductProofStatement {
                n: range_comm_offset + 3 * 128,
                b: public_vec,
                c: result,
                comm_a: combined_comm.compress(),
            };
            let lip_witness =
                LinearInnerProductProofWitness { a: combined_opening, delta_a: combined_delta };
            let lip_proof = prover.lip.prove(&lip_statement, &lip_witness, &mut transcript)?;

            let proof = RlweRelationProof {
                comm_rev: comm_rev.compress(),
                comm_wrho: comm_wrho.compress(),
                comm_y_r: comm_y_r.compress(),
                comm_y_e: comm_y_e.compress(),
                comm_y_vw: comm_y_vw.compress(),
                z_r: z_r.to_vec(),
                z_e: z_e.to_vec(),
                z_vw: z_vw.to_vec(),
                lip_proof,
            };

            let mut verify_transcript = MerlinTranscript::new(transcript_initializer);
            let verify_result = verifier.verify(&statement, &proof, &mut verify_transcript);
            assert!(verify_result
                .err()
                .expect("Cross-round smuggling into later commitment should be rejected.")
                .message()
                .contains("final check"));
        }
        Ok(())
    }

    fn build_scaled_witness_and_blinding(
        n: usize,
        range_comm_offset: usize,
        scalar_r: &[Scalar],
        scalar_e: &[Scalar],
        scalar_v: &[Scalar],
        scalar_wrho: &[Scalar],
        y_r: &[Scalar],
        y_e: &[Scalar],
        y_vw: &[Scalar],
        deltas: [Scalar; 5],
        betas: &RoundCombinationScalars,
    ) -> (Vec<Scalar>, Scalar) {
        let mut private_vec = vec![Scalar::ZERO; range_comm_offset + 384];
        for i in 0..n {
            private_vec[i] = betas.beta_rev * scalar_r[i];
            private_vec[i + n] = betas.beta_rev * scalar_e[i];
            private_vec[i + 2 * n] = betas.beta_rev * scalar_v[i];
        }
        for i in 0..MAX_RHOS {
            private_vec[3 * n + i] = betas.beta_wrho * scalar_wrho[i];
        }
        for i in 0..128 {
            private_vec[range_comm_offset + i] = betas.beta_y_r * y_r[i];
            private_vec[range_comm_offset + 128 + i] = betas.beta_y_e * y_e[i];
            private_vec[range_comm_offset + 256 + i] = betas.beta_y_vw * y_vw[i];
        }
        let blinding = betas.beta_rev * deltas[0]
            + betas.beta_wrho * deltas[1]
            + betas.beta_y_r * deltas[2]
            + betas.beta_y_e * deltas[3]
            + betas.beta_y_vw * deltas[4];
        (private_vec, blinding)
    }

    #[gtest]
    #[allow(non_snake_case)]
    fn test_rejects_f_generator_injection_in_comm_rev() -> googletest::Result<()> {
        let qvec = vec![1000_000_009];
        let seed_wrapper = generate_seed()?;
        let ahe_parameters = create_public_parameters(2, 54001, &qvec, 1, 1.0, 1.0, &seed_wrapper)?;
        let context = get_rns_context_ref(&ahe_parameters);
        let n = 4;
        let moduli = get_moduli(&ahe_parameters);

        let seed: &[u8] = b"42";
        let generator_f = RistrettoPoint::hash_from_bytes::<Sha3_512>(&[seed, b"F"].concat());
        let prover = RlweRelationProverVerifier::new(seed, n);
        let verifier = RlweRelationProverVerifier::new(seed, n);
        let range_comm_offset = 3 * n + MAX_RHOS;

        // Constant-term collision (`1` vs `alpha_0`) when `beta_rev = 1`:
        // With `a = c = [1, 2, 3, 4]`, `r = [1, 0, 0, 0]`, `e = v = 0`, the honest wraparound
        // vector is `wrho = 0`. Adding `alpha_0 * F` (`alpha_0 = q`) to `comm_rev` while shifting
        // `w_0` to `-1` would pass `lip.verify` if `comm_rev` were unscaled, and must be rejected
        // under random `beta_rev`.
        let a = read_small_rns_polynomial_from_buffer(&[1, 2, 3, 4], n as u64, &moduli)?;
        let c = read_small_rns_polynomial_from_buffer(&[1, 2, 3, 4], n as u64, &moduli)?;
        let r = read_small_rns_polynomial_from_buffer(&[1, 0, 0, 0], n as u64, &moduli)?;
        let e = read_small_rns_polynomial_from_buffer(&[0, 0, 0, 0], n as u64, &moduli)?;
        let v = read_small_rns_polynomial_from_buffer(&[0, 0, 0, 0], n as u64, &moduli)?;

        let statement = RlweRelationProofStatement {
            n,
            context,
            a: &a,
            flip_a: false,
            c: &c,
            bound_e: 16,
            bound_r: 1,
        };
        let transcript_initializer = b"Rlwe F-Generator Injection CommRev";
        let ValidatedStatementParams { q, samples_required } =
            check_statement_can_be_handled(&statement, n)?;
        let a_unpacked = unpack_rns_polynomial(&statement.context, &a, n)?;
        let c_unpacked = unpack_rns_polynomial(&statement.context, &c, n)?;
        let r_unpacked = unpack_rns_polynomial(&statement.context, &r, n)?;
        let e_unpacked = unpack_rns_polynomial(&statement.context, &e, n)?;
        let v_unpacked = unpack_rns_polynomial(&statement.context, &v, n)?;

        let mut transcript = MerlinTranscript::new(transcript_initializer);
        append_statement(&mut transcript, &statement, q, &a_unpacked, &c_unpacked);

        let scalar_r = scalar_vec_from_u128_vec(&r_unpacked, q);
        let scalar_e = scalar_vec_from_u128_vec(&e_unpacked, q);
        let scalar_v = scalar_vec_from_u128_vec(&v_unpacked, q);
        let delta_rev = Scalar::from(11u64);
        let alpha_0 = Scalar::from(q);
        let comm_rev = prover.lip.commit_partial(&scalar_r, delta_rev, 0, n)?
            + prover.lip.commit_partial(&scalar_e, Scalar::ZERO, n, 2 * n)?
            + prover.lip.commit_partial(&scalar_v, Scalar::ZERO, 2 * n, 3 * n)?
            + alpha_0 * generator_f;
        transcript.append_message(b"witness commitment", &comm_rev.compress().to_bytes());

        let rho_vec = sample_rhos(&mut transcript, q, samples_required);
        let (arho_vec, crho_vec, prho_vec) =
            evaluate_public_polynomials(&rho_vec, &a_unpacked, &c_unpacked, n, q, samples_required);
        let signed_r = i128_vec_from_u128_vec(&r_unpacked, q);
        let signed_e = i128_vec_from_u128_vec(&e_unpacked, q);
        let signed_v = i128_vec_from_u128_vec(&v_unpacked, q);

        // Shift `w_0` from 0 to -1, adding `+q = alpha_0` to `<witness, public_vec>` since
        // `public_vec[3 * n] = -q * tau^0 = -q`.
        let mut wrho_vec = vec![0i128; MAX_RHOS];
        wrho_vec[0] = -1;
        let mut scalar_wrho_vec = vec![Scalar::ZERO; MAX_RHOS];
        scalar_wrho_vec[0] = -Scalar::ONE;
        let delta_w = Scalar::from(13u64);
        let comm_wrho =
            prover.lip.commit_partial(&scalar_wrho_vec, delta_w, 3 * n, range_comm_offset)?;
        transcript.append_message(b"w(rho) commitment", &comm_wrho.compress().to_bytes());

        let mut tau_buf = [0u8; 16];
        transcript.challenge_bytes(b"tau", &mut tau_buf);
        let tau = Scalar::from(u128::from_le_bytes(tau_buf));
        let (mut public_vec, mut result) = create_public_vec(
            &rho_vec,
            &arho_vec,
            &crho_vec,
            &prho_vec,
            tau,
            q,
            n,
            samples_required,
        );

        let mut signed_vw = signed_v;
        signed_vw.extend(&wrho_vec);

        let range_product_r = generate_range_product(
            &signed_r,
            statement.bound_r,
            &prover.lip,
            range_comm_offset,
            &mut transcript,
            &RANGE_LABELS_R,
        )?;
        let range_product_e = generate_range_product(
            &signed_e,
            statement.bound_e,
            &prover.lip,
            range_comm_offset + 128,
            &mut transcript,
            &RANGE_LABELS_E,
        )?;
        let range_product_vw = generate_range_product(
            &signed_vw,
            q * (n as u128),
            &prover.lip,
            range_comm_offset + 256,
            &mut transcript,
            &RANGE_LABELS_VW,
        )?;

        update_public_vec_for_range_proof(
            &mut public_vec,
            &mut result,
            &range_product_r.R,
            &range_product_e.R,
            &range_product_vw.R,
            &range_product_r.z,
            &range_product_e.z,
            &range_product_vw.z,
            &range_product_r.psi,
            &range_product_e.psi,
            &range_product_vw.psi,
            n,
            range_comm_offset,
            samples_required,
            &mut transcript,
        );

        let betas = sample_round_combination_scalars(&mut transcript)?;
        let deltas = [
            delta_rev,
            delta_w,
            range_product_r.delta_y,
            range_product_e.delta_y,
            range_product_vw.delta_y,
        ];

        // Confirm the attack WOULD pass `lip.verify` if `beta_rev` were fixed to 1.
        let unscaled_rev_betas = RoundCombinationScalars { beta_rev: Scalar::ONE, ..betas };
        let mut unscaled_rev_public_vec = public_vec.clone();
        scale_public_vec_for_round_combination(
            &mut unscaled_rev_public_vec,
            n,
            range_comm_offset,
            &unscaled_rev_betas,
        );
        let (unscaled_rev_private_vec, unscaled_rev_delta) = build_scaled_witness_and_blinding(
            n,
            range_comm_offset,
            &scalar_r,
            &scalar_e,
            &scalar_v,
            &scalar_wrho_vec,
            &range_product_r.y,
            &range_product_e.y,
            &range_product_vw.y,
            deltas,
            &unscaled_rev_betas,
        );
        let unscaled_rev_comm = combine_round_commitments(
            comm_rev,
            comm_wrho,
            range_product_r.comm_y,
            range_product_e.comm_y,
            range_product_vw.comm_y,
            &unscaled_rev_betas,
        );
        verify_eq!(
            zk_linear_innerproduct::inner_product(
                &unscaled_rev_private_vec,
                &unscaled_rev_public_vec,
            ),
            result + alpha_0
        )?;
        let unscaled_rev_statement = LinearInnerProductProofStatement {
            n: range_comm_offset + 384,
            b: unscaled_rev_public_vec,
            c: result,
            comm_a: unscaled_rev_comm.compress(),
        };
        let mut unscaled_prove_tx = transcript.clone();
        let mut unscaled_verify_tx = transcript.clone();
        let unscaled_lip_proof = prover.lip.prove(
            &unscaled_rev_statement,
            &LinearInnerProductProofWitness {
                a: unscaled_rev_private_vec,
                delta_a: unscaled_rev_delta,
            },
            &mut unscaled_prove_tx,
        )?;
        verifier.lip.verify(
            &unscaled_rev_statement,
            &unscaled_lip_proof,
            &mut unscaled_verify_tx,
        )?;

        // Under the real 5-scalar combination, `beta_rev * alpha_0 != alpha_0`, so the verifier
        // rejects the proof.
        scale_public_vec_for_round_combination(&mut public_vec, n, range_comm_offset, &betas);
        let (private_vec, combined_delta) = build_scaled_witness_and_blinding(
            n,
            range_comm_offset,
            &scalar_r,
            &scalar_e,
            &scalar_v,
            &scalar_wrho_vec,
            &range_product_r.y,
            &range_product_e.y,
            &range_product_vw.y,
            deltas,
            &betas,
        );
        let combined_comm = combine_round_commitments(
            comm_rev,
            comm_wrho,
            range_product_r.comm_y,
            range_product_e.comm_y,
            range_product_vw.comm_y,
            &betas,
        );
        verify_ne!(
            zk_linear_innerproduct::inner_product(&private_vec, &public_vec),
            result + betas.beta_rev * alpha_0
        )?;

        let lip_proof = prover.lip.prove(
            &LinearInnerProductProofStatement {
                n: range_comm_offset + 384,
                b: public_vec,
                c: result,
                comm_a: combined_comm.compress(),
            },
            &LinearInnerProductProofWitness { a: private_vec, delta_a: combined_delta },
            &mut transcript,
        )?;
        let proof = RlweRelationProof {
            comm_rev: comm_rev.compress(),
            comm_wrho: comm_wrho.compress(),
            comm_y_r: range_product_r.comm_y.compress(),
            comm_y_e: range_product_e.comm_y.compress(),
            comm_y_vw: range_product_vw.comm_y.compress(),
            z_r: range_product_r.z,
            z_e: range_product_e.z,
            z_vw: range_product_vw.z,
            lip_proof,
        };

        let mut verify_transcript = MerlinTranscript::new(transcript_initializer);
        let verify_result = verifier.verify(&statement, &proof, &mut verify_transcript);
        assert!(verify_result
            .err()
            .expect("Proof with F-generator injection in comm_rev should be rejected.")
            .message()
            .contains("final check"));
        Ok(())
    }

    #[gtest]
    #[allow(non_snake_case)]
    fn test_rejects_f_generator_injection_in_comm_y_vw() -> googletest::Result<()> {
        let qvec = vec![1000_000_009];
        let seed_wrapper = generate_seed()?;
        let ahe_parameters = create_public_parameters(2, 54001, &qvec, 1, 1.0, 1.0, &seed_wrapper)?;
        let context = get_rns_context_ref(&ahe_parameters);
        let n = 4;
        let moduli = get_moduli(&ahe_parameters);

        let seed: &[u8] = b"42";
        let generator_f = RistrettoPoint::hash_from_bytes::<Sha3_512>(&[seed, b"F"].concat());
        let prover = RlweRelationProverVerifier::new(seed, n);
        let verifier = RlweRelationProverVerifier::new(seed, n);
        let range_comm_offset = 3 * n + MAX_RHOS;

        // Linear-term collision (`beta_y_vw / 1` vs `beta_y_vw * alpha_4`) when `beta_rev = 1`:
        // Adding `<u_r, G[0..n]> + alpha_4 * F` (with `<u_r, R_r> = 0` and
        // `alpha_4 = <u_r, b_{0,r}^{(0)}>`) to `comm_y_vw` would pass verification with
        // probability 1 if `comm_rev` were unscaled, and must be rejected under random `beta_rev`.
        let a = read_small_rns_polynomial_from_buffer(&[1, 2, 3, 4], n as u64, &moduli)?;
        let c = read_small_rns_polynomial_from_buffer(&[1, 2, 3, 4], n as u64, &moduli)?;
        let r = read_small_rns_polynomial_from_buffer(&[1, 0, 0, 0], n as u64, &moduli)?;
        let e = read_small_rns_polynomial_from_buffer(&[0, 0, 0, 0], n as u64, &moduli)?;
        let v = read_small_rns_polynomial_from_buffer(&[0, 0, 0, 0], n as u64, &moduli)?;

        let statement = RlweRelationProofStatement {
            n,
            context,
            a: &a,
            flip_a: false,
            c: &c,
            bound_e: 16,
            bound_r: 1,
        };
        let transcript_initializer = b"Rlwe F-Generator Injection CommYVw";
        let ValidatedStatementParams { q, samples_required } =
            check_statement_can_be_handled(&statement, n)?;
        let a_unpacked = unpack_rns_polynomial(&statement.context, &a, n)?;
        let c_unpacked = unpack_rns_polynomial(&statement.context, &c, n)?;
        let r_unpacked = unpack_rns_polynomial(&statement.context, &r, n)?;
        let e_unpacked = unpack_rns_polynomial(&statement.context, &e, n)?;
        let v_unpacked = unpack_rns_polynomial(&statement.context, &v, n)?;

        let mut transcript = MerlinTranscript::new(transcript_initializer);
        append_statement(&mut transcript, &statement, q, &a_unpacked, &c_unpacked);

        let scalar_r = scalar_vec_from_u128_vec(&r_unpacked, q);
        let scalar_e = scalar_vec_from_u128_vec(&e_unpacked, q);
        let scalar_v = scalar_vec_from_u128_vec(&v_unpacked, q);
        let scalar_wrho_vec = vec![Scalar::ZERO; MAX_RHOS];
        let zero_y_vw = vec![Scalar::ZERO; 128];
        let delta_rev = Scalar::from(11u64);
        let comm_rev = prover.lip.commit_partial(&scalar_r, delta_rev, 0, n)?
            + prover.lip.commit_partial(&scalar_e, Scalar::ZERO, n, 2 * n)?
            + prover.lip.commit_partial(&scalar_v, Scalar::ZERO, 2 * n, 3 * n)?;
        transcript.append_message(b"witness commitment", &comm_rev.compress().to_bytes());

        let rho_vec = sample_rhos(&mut transcript, q, samples_required);
        let (arho_vec, crho_vec, prho_vec) =
            evaluate_public_polynomials(&rho_vec, &a_unpacked, &c_unpacked, n, q, samples_required);
        let signed_r = i128_vec_from_u128_vec(&r_unpacked, q);
        let signed_e = i128_vec_from_u128_vec(&e_unpacked, q);

        let delta_w = Scalar::from(13u64);
        let comm_wrho =
            prover.lip.commit_partial(&scalar_wrho_vec, delta_w, 3 * n, range_comm_offset)?;
        transcript.append_message(b"w(rho) commitment", &comm_wrho.compress().to_bytes());

        let mut tau_buf = [0u8; 16];
        transcript.challenge_bytes(b"tau", &mut tau_buf);
        let tau = Scalar::from(u128::from_le_bytes(tau_buf));
        let (mut public_vec, mut result) = create_public_vec(
            &rho_vec,
            &arho_vec,
            &crho_vec,
            &prho_vec,
            tau,
            q,
            n,
            samples_required,
        );
        // Save the `phi^0` slice of `public_vec[0..n]` before range terms are folded in.
        let b0_r = public_vec[0..n].to_vec();

        let range_product_r = generate_range_product(
            &signed_r,
            statement.bound_r,
            &prover.lip,
            range_comm_offset,
            &mut transcript,
            &RANGE_LABELS_R,
        )?;
        let range_product_e = generate_range_product(
            &signed_e,
            statement.bound_e,
            &prover.lip,
            range_comm_offset + 128,
            &mut transcript,
            &RANGE_LABELS_E,
        )?;

        // Pick a non-zero `u_r` orthogonal to `R_r` with non-zero `<u_r, b0_r>`.
        let mut u_r = vec![Scalar::ZERO; n];
        let mut alpha_4 = Scalar::ZERO;
        'find_u: for i in 0..n {
            for j in (i + 1)..n {
                let mut candidate = vec![Scalar::ZERO; n];
                candidate[i] = range_product_r.R[j];
                candidate[j] = -range_product_r.R[i];
                let dot = zk_linear_innerproduct::inner_product(&candidate, &b0_r);
                if dot != Scalar::ZERO {
                    u_r = candidate;
                    alpha_4 = dot;
                    break 'find_u;
                }
            }
        }
        verify_eq!(zk_linear_innerproduct::inner_product(&u_r, &range_product_r.R), Scalar::ZERO)?;
        verify_ne!(alpha_4, Scalar::ZERO)?;

        // Since `v = 0` and `wrho = 0`, `y_vw = 0` and `z_vw = 0` satisfy the vw range check.
        // Inject `<u_r, G[0..n]> + alpha_4 * F` into `comm_y_vw`.
        let delta_y_vw = Scalar::from(23u64);
        let comm_y_vw = prover.lip.commit_partial(&u_r, delta_y_vw, 0, n)? + alpha_4 * generator_f;
        let z_vw = [Scalar::ZERO; 128];
        let (R_vw, psi_vw) = generate_range_product_for_verification_and_verify_z_bound(
            n + MAX_RHOS,
            q * (n as u128),
            comm_y_vw,
            &z_vw,
            &mut transcript,
            &RANGE_LABELS_VW,
        )?;

        update_public_vec_for_range_proof(
            &mut public_vec,
            &mut result,
            &range_product_r.R,
            &range_product_e.R,
            &R_vw,
            &range_product_r.z,
            &range_product_e.z,
            &z_vw,
            &range_product_r.psi,
            &range_product_e.psi,
            &psi_vw,
            n,
            range_comm_offset,
            samples_required,
            &mut transcript,
        );

        let betas = sample_round_combination_scalars(&mut transcript)?;
        let deltas =
            [delta_rev, delta_w, range_product_r.delta_y, range_product_e.delta_y, delta_y_vw];

        // Confirm the attack WOULD pass `lip.verify` with probability 1 if `beta_rev = 1`.
        let unscaled_rev_betas = RoundCombinationScalars { beta_rev: Scalar::ONE, ..betas };
        let mut unscaled_rev_public_vec = public_vec.clone();
        scale_public_vec_for_round_combination(
            &mut unscaled_rev_public_vec,
            n,
            range_comm_offset,
            &unscaled_rev_betas,
        );
        let (mut unscaled_rev_private_vec, unscaled_rev_delta) = build_scaled_witness_and_blinding(
            n,
            range_comm_offset,
            &scalar_r,
            &scalar_e,
            &scalar_v,
            &scalar_wrho_vec,
            &range_product_r.y,
            &range_product_e.y,
            &zero_y_vw,
            deltas,
            &unscaled_rev_betas,
        );
        for i in 0..n {
            unscaled_rev_private_vec[i] += betas.beta_y_vw * u_r[i];
        }
        let unscaled_rev_comm = combine_round_commitments(
            comm_rev,
            comm_wrho,
            range_product_r.comm_y,
            range_product_e.comm_y,
            comm_y_vw,
            &unscaled_rev_betas,
        );
        verify_eq!(
            zk_linear_innerproduct::inner_product(
                &unscaled_rev_private_vec,
                &unscaled_rev_public_vec,
            ),
            result + betas.beta_y_vw * alpha_4
        )?;
        let unscaled_rev_statement = LinearInnerProductProofStatement {
            n: range_comm_offset + 384,
            b: unscaled_rev_public_vec,
            c: result,
            comm_a: unscaled_rev_comm.compress(),
        };
        let mut unscaled_prove_tx = transcript.clone();
        let mut unscaled_verify_tx = transcript.clone();
        let unscaled_lip_proof = prover.lip.prove(
            &unscaled_rev_statement,
            &LinearInnerProductProofWitness {
                a: unscaled_rev_private_vec,
                delta_a: unscaled_rev_delta,
            },
            &mut unscaled_prove_tx,
        )?;
        verifier.lip.verify(
            &unscaled_rev_statement,
            &unscaled_lip_proof,
            &mut unscaled_verify_tx,
        )?;

        // Under the real 5-scalar combination, `(beta_y_vw / beta_rev) * alpha_4 !=
        // beta_y_vw * alpha_4`, so the verifier rejects the proof.
        scale_public_vec_for_round_combination(&mut public_vec, n, range_comm_offset, &betas);
        let (mut private_vec, combined_delta) = build_scaled_witness_and_blinding(
            n,
            range_comm_offset,
            &scalar_r,
            &scalar_e,
            &scalar_v,
            &scalar_wrho_vec,
            &range_product_r.y,
            &range_product_e.y,
            &zero_y_vw,
            deltas,
            &betas,
        );
        for i in 0..n {
            private_vec[i] += betas.beta_y_vw * u_r[i];
        }
        let combined_comm = combine_round_commitments(
            comm_rev,
            comm_wrho,
            range_product_r.comm_y,
            range_product_e.comm_y,
            comm_y_vw,
            &betas,
        );
        verify_ne!(
            zk_linear_innerproduct::inner_product(&private_vec, &public_vec),
            result + betas.beta_y_vw * alpha_4
        )?;

        let lip_proof = prover.lip.prove(
            &LinearInnerProductProofStatement {
                n: range_comm_offset + 384,
                b: public_vec,
                c: result,
                comm_a: combined_comm.compress(),
            },
            &LinearInnerProductProofWitness { a: private_vec, delta_a: combined_delta },
            &mut transcript,
        )?;
        let proof = RlweRelationProof {
            comm_rev: comm_rev.compress(),
            comm_wrho: comm_wrho.compress(),
            comm_y_r: range_product_r.comm_y.compress(),
            comm_y_e: range_product_e.comm_y.compress(),
            comm_y_vw: comm_y_vw.compress(),
            z_r: range_product_r.z,
            z_e: range_product_e.z,
            z_vw: z_vw.to_vec(),
            lip_proof,
        };

        let mut verify_transcript = MerlinTranscript::new(transcript_initializer);
        let verify_result = verifier.verify(&statement, &proof, &mut verify_transcript);
        assert!(verify_result
            .err()
            .expect("Proof with F-generator injection in comm_y_vw should be rejected.")
            .message()
            .contains("final check"));
        Ok(())
    }
}
