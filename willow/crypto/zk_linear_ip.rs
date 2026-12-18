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
use curve25519_dalek::traits::{IsIdentity, VartimeMultiscalarMul};
use rand;
use std::iter;
use zk_traits::{
    LinearInnerProductProofStatement, LinearInnerProductProofWitness, Transcript,
    ZeroKnowledgeProver, ZeroKnowledgeVerifier,
};

// Inner product proof for <a,b> = c, with public b,c with O(|a|) proof size.
#[derive(Clone)]
#[allow(non_snake_case)]
pub struct LinearInnerProductProof {
    pub a_: Vec<Scalar>,
    pub delta_: Scalar,
    pub c_: Scalar,
    pub R: CompressedRistretto,
}

#[allow(non_snake_case)]
pub struct LinearInnerProductParameters {
    n: usize,
    F: RistrettoPoint,
    F_: RistrettoPoint,
    G: Vec<RistrettoPoint>,
    seed: Vec<u8>,
}

pub fn inner_product(a: &[Scalar], b: &[Scalar]) -> Scalar {
    let mut out = Scalar::ZERO;
    for i in 0..a.len() {
        out += a[i] * b[i];
    }
    out
}

fn generate_params(length: usize, parameter_seed: &[u8]) -> LinearInnerProductParameters {
    use sha3::Sha3_512;
    LinearInnerProductParameters {
        n: length,
        F: RistrettoPoint::hash_from_bytes::<Sha3_512>(&[parameter_seed, b"F"].concat()),
        F_: RistrettoPoint::hash_from_bytes::<Sha3_512>(&[parameter_seed, b"F_"].concat()),
        G: (0..length)
            .map(|i| {
                RistrettoPoint::hash_from_bytes::<Sha3_512>(
                    &[parameter_seed, format!("G{}", i).as_bytes()].concat(),
                )
            })
            .collect(),
        seed: parameter_seed.to_vec(),
    }
}

fn append_params_to_transcript(
    transcript: &mut impl Transcript,
    params: &LinearInnerProductParameters,
) {
    transcript.append_u64(b"n", params.n as u64);
    // We append the seed not the resulting params themselves because appending that many params
    // more than doubles the run time of both prove and verify.
    transcript.append_message(b"seed", &params.seed);
}

fn validate_and_append_point(
    transcript: &mut impl Transcript,
    label: &'static [u8],
    point: &CompressedRistretto,
    error_context: &str,
) -> status::Status {
    if point.is_identity() {
        return Err(status::permission_denied(&format!(
            "{error_context}: identity point is not allowed"
        )));
    }
    transcript.append_message(label, point.as_bytes());
    Ok(())
}

pub struct LinearInnerProductProverVerifier {
    pub params: LinearInnerProductParameters,
}

impl LinearInnerProductProverVerifier {
    pub fn new(parameter_seed: &[u8], length: usize) -> Self {
        let params = generate_params(length, parameter_seed);
        Self { params }
    }

    #[allow(non_snake_case)]
    pub fn commit(
        &self,
        a: &[Scalar],
        randomness: Scalar,
    ) -> Result<CompressedRistretto, status::StatusError> {
        if a.len() != self.params.G.len() {
            return Err(status::permission_denied(
                "Length of a doesnt match length specified at prover construction.",
            ));
        }
        let C = RistrettoPoint::vartime_multiscalar_mul(
            a.iter().chain(iter::once(&randomness)),
            self.params.G.iter().chain(iter::once(&self.params.F_)),
        );
        Ok(C.compress())
    }

    #[allow(non_snake_case)]
    pub fn commit_partial(
        &self,
        a: &[Scalar],
        randomness: Scalar,
        start: usize,
        end: usize,
    ) -> Result<RistrettoPoint, status::StatusError> {
        if end > self.params.G.len() {
            return Err(status::permission_denied(
                "End of range is beyond the size speicified at prover construction.",
            ));
        }
        if (end - start) != a.len() {
            return Err(status::permission_denied(
                "Length of a doesnt match the length of the specified range of generators.",
            ));
        }
        let C = RistrettoPoint::vartime_multiscalar_mul(
            a.iter().chain(iter::once(&randomness)),
            self.params.G[start..end].iter().chain(iter::once(&self.params.F_)),
        );
        Ok(C)
    }

    /// Validates `statement.comm_a`, absorbs the public statement into `transcript`, derives a
    /// non-zero challenge `u` to scale `F` (`f_u = u * F`), and returns `(f_u, c_point)` where
    /// `c_point = f_u * statement.c + comm_a`.
    ///
    /// By two-level rewinding (first on `x`, then on `u`), absorbing `comm_a` and `c` before
    /// deriving `u` ensures that any opening of `c_point` across distinct `u` forces `comm_a` to
    /// have zero `F`-component and `<a, b> = c` under the discrete-log relation assumption.
    fn bind_statement_and_compute_c(
        &self,
        statement: &LinearInnerProductProofStatement<Scalar>,
        transcript: &mut impl Transcript,
        error_context: &str,
    ) -> Result<(RistrettoPoint, RistrettoPoint), status::StatusError> {
        let comm_a = statement.comm_a.decompress().ok_or_else(|| {
            status::permission_denied(&format!("{error_context}: failed to decompress comm_a"))
        })?;
        if comm_a.is_identity() {
            return Err(status::permission_denied(&format!(
                "{error_context}: comm_a must not be the identity point"
            )));
        }

        transcript.append_message(b"dom-sep", b"LinearInnerProductProof");
        // Append all public data to the transcript.
        append_params_to_transcript(transcript, &self.params);
        for b_i in &statement.b {
            transcript.append_message(b"b_i", b_i.as_bytes());
        }
        transcript.append_message(b"comm_a", statement.comm_a.as_bytes());
        transcript.append_message(b"c", statement.c.as_bytes());

        // Derive a non-zero challenge to scale generator F after binding comm_a and c.
        let mut u_buf = [0u8; 64];
        transcript.challenge_bytes(b"u", &mut u_buf);
        let u = Scalar::from_bytes_mod_order_wide(&u_buf);
        if u == Scalar::ZERO {
            return Err(status::permission_denied(&format!(
                "{error_context}: derived zero challenge u"
            )));
        }
        let f_u = self.params.F * u;

        // Combine witness commitment with its claimed inner product.
        let c_point = f_u * statement.c + comm_a;
        validate_and_append_point(transcript, b"C", &c_point.compress(), error_context)?;

        Ok((f_u, c_point))
    }
}

impl
    ZeroKnowledgeProver<
        LinearInnerProductProofStatement<Scalar>,
        LinearInnerProductProofWitness<Scalar>,
    > for LinearInnerProductProverVerifier
{
    type Proof = LinearInnerProductProof;

    #[allow(non_snake_case)]
    fn prove(
        &self,
        statement: &LinearInnerProductProofStatement<Scalar>,
        witness: &LinearInnerProductProofWitness<Scalar>,
        transcript: &mut impl Transcript,
    ) -> Result<Self::Proof, status::StatusError> {
        if self.params.n != statement.n {
            return Err(status::permission_denied(
                "Number of generators doesnt match length in statement",
            ));
        }

        if witness.a.len() != statement.n {
            return Err(status::permission_denied(
                "Length of witness doesnt match length in statement",
            ));
        }
        if statement.b.len() != statement.n {
            return Err(status::permission_denied(
                "Length of vector b in statement doesnt match value for length in statement",
            ));
        }

        let (f_u, _c_point) =
            self.bind_statement_and_compute_c(statement, transcript, "Proof generation failed")?;

        // Sample mask and compute commitment to it and its inner product with public b
        let mut rng = rand::rng();
        let r: Vec<_> = (0..witness.a.len()).map(|_| Scalar::random(&mut rng)).collect();
        let delta_r = Scalar::random(&mut rng);
        let comm_r = self.commit(&r, delta_r)?;

        let c_ = inner_product(&r, &statement.b);
        let R = f_u * c_
            + comm_r
                .decompress()
                .ok_or(status::permission_denied("Failed to decompress comm_r"))?;

        validate_and_append_point(transcript, b"R", &R.compress(), "Proof generation failed")?;

        let mut buf = [0u8; 64];
        transcript.challenge_bytes(b"x", &mut buf);
        let x = Scalar::from_bytes_mod_order_wide(&buf);
        let a_ =
            witness.a.iter().zip(r.iter().map(|ri| ri * x)).map(|(ai, rix)| ai + rix).collect();
        let delta_ = witness.delta_a + delta_r * x;
        Ok(LinearInnerProductProof { a_: a_, delta_: delta_, c_: c_, R: R.compress() })
    }
}

impl ZeroKnowledgeVerifier<LinearInnerProductProofStatement<Scalar>, LinearInnerProductProof>
    for LinearInnerProductProverVerifier
{
    #[allow(non_snake_case)]
    fn verify(
        &self,
        statement: &LinearInnerProductProofStatement<Scalar>,
        proof: &LinearInnerProductProof,
        transcript: &mut impl Transcript,
    ) -> status::Status {
        if self.params.G.len() != statement.n {
            return Err(status::permission_denied(
                "Number of generators doesnt match length in statement",
            ));
        }

        if proof.a_.len() != statement.n {
            return Err(status::permission_denied(
                "Length of vector a in statement doesnt match value for length in statement",
            ));
        }

        if statement.b.len() != statement.n {
            return Err(status::permission_denied(
                "Length of vector b in statement doesnt match value for length in statement",
            ));
        }

        let (f_u, C) =
            self.bind_statement_and_compute_c(statement, transcript, "Proof verification failed")?;

        // "Receive" proof from prover
        let R =
            proof.R.decompress().ok_or(status::permission_denied("Proof verification failed"))?;
        validate_and_append_point(transcript, b"R", &proof.R, "Proof verification failed")?;

        let mut buf = [0u8; 64];
        transcript.challenge_bytes(b"x", &mut buf);
        let x = Scalar::from_bytes_mod_order_wide(&buf);
        let expected_C = RistrettoPoint::vartime_multiscalar_mul(
            proof
                .a_
                .iter()
                .chain(iter::once(&inner_product(&proof.a_, &statement.b)))
                .chain(iter::once(&proof.delta_))
                .chain(iter::once(&(-x))),
            self.params
                .G
                .iter()
                .chain(iter::once(&f_u))
                .chain(iter::once(&self.params.F_))
                .chain(iter::once(&R)),
        );
        if C != expected_C {
            return Err(status::permission_denied("Proof verification failed at final check"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use googletest::{gtest, verify_eq, verify_lt, verify_ne, verify_that, verify_true};
    use merlin::Transcript as MerlinTranscript;
    use status_matchers_rs::status_is;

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
                TranscriptEvent::Append { label: l, .. }
                | TranscriptEvent::AppendU64 { label: l, .. } => !is_challenge && *l == label,
                TranscriptEvent::Challenge { label: l, .. } => is_challenge && *l == label,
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

        fn append_payloads(&self, label: &[u8]) -> Vec<&[u8]> {
            self.events
                .iter()
                .filter_map(|e| match e {
                    TranscriptEvent::Append { label: l, message } if *l == label => {
                        Some(message.as_slice())
                    }
                    _ => None,
                })
                .collect()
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

    #[derive(Clone)]
    struct ZeroChallengeTranscript;

    impl Transcript for ZeroChallengeTranscript {
        fn append_message(&mut self, _label: &'static [u8], _message: &[u8]) {}

        fn append_u64(&mut self, _label: &'static [u8], _message: u64) {}

        fn challenge_bytes(&mut self, _label: &'static [u8], dest: &mut [u8]) {
            dest.fill(0);
        }
    }

    #[gtest]
    fn test_valid_linear_zk_inner_product_proof() -> googletest::Result<()> {
        let a: Vec<Scalar> = (1..5).map(|x| Scalar::from(x as u64)).collect();
        let mut rng = rand::rng();

        let prover = LinearInnerProductProverVerifier::new(b"42", a.len());
        let delta_a = Scalar::random(&mut rng);
        let comm_a = prover.commit(&a, delta_a)?;
        let b: Vec<Scalar> = (5..9).map(|x| Scalar::from(x as u64)).collect();
        let c: Scalar = Scalar::from(5 + 12 + 21 + 32 as u64);
        let mut transcript = MerlinTranscript::new(b"linear_ip_zkp_test");

        let verifier = LinearInnerProductProverVerifier::new(b"42", a.len());
        verify_eq!(prover.params.F, verifier.params.F)?;
        verify_eq!(prover.params.F_, verifier.params.F_)?;
        verify_eq!(prover.params.G, verifier.params.G)?;
        let statement = LinearInnerProductProofStatement { n: a.len(), b: b, c: c, comm_a: comm_a };
        let proof = prover.prove(
            &statement,
            &LinearInnerProductProofWitness { a: a, delta_a: delta_a },
            &mut transcript,
        )?;

        let mut transcript = MerlinTranscript::new(b"linear_ip_zkp_test");
        verifier.verify(&statement, &proof, &mut transcript)?;
        Ok(())
    }

    #[gtest]
    fn test_invalid_linear_zk_inner_product_proof() -> googletest::Result<()> {
        let a: Vec<Scalar> = (1..5).map(|x| Scalar::from(x as u64)).collect();
        let mut rng = rand::rng();
        let mut transcript = MerlinTranscript::new(b"linear_ip_zkp_test");

        let prover = LinearInnerProductProverVerifier::new(b"42", a.len());
        let delta_a = Scalar::random(&mut rng);
        let comm_a = prover.commit(&a, delta_a)?;
        let b: Vec<Scalar> = (5..9).map(|x| Scalar::from(x as u64)).collect();

        // Proof is invalid, since c = <a, b> + 1.
        let c: Scalar = Scalar::from(5 + 12 + 21 + 32 + 1 as u64);

        let verifier = LinearInnerProductProverVerifier::new(b"42", a.len());
        let statement = LinearInnerProductProofStatement { n: a.len(), b: b, c: c, comm_a: comm_a };
        let proof = prover.prove(
            &statement,
            &LinearInnerProductProofWitness { a: a, delta_a: delta_a },
            &mut transcript,
        )?;

        let mut transcript = MerlinTranscript::new(b"linear_ip_zkp_test");
        verify_that!(
            verifier.verify(&statement, &proof, &mut transcript),
            status_is(status::StatusErrorCode::PERMISSION_DENIED)
        )
    }

    #[gtest]
    fn test_rejects_commitment_with_generator_f_component() -> googletest::Result<()> {
        let mut rng = rand::rng();
        let a: Vec<Scalar> = (1..5).map(|x| Scalar::from(x as u64)).collect();
        let b: Vec<Scalar> = (5..9).map(|x| Scalar::from(x as u64)).collect();
        let true_c = inner_product(&a, &b);
        let c_other = true_c + Scalar::from(17u64);

        let prover = LinearInnerProductProverVerifier::new(b"42", a.len());
        let verifier = LinearInnerProductProverVerifier::new(b"42", a.len());

        // Case 1: comm_a = <a, G> + delta_a * F_ + (<a, b> - c_other) * F with c_other != <a, b>.
        let delta_a = Scalar::random(&mut rng);
        let base_comm = prover.commit(&a, delta_a)?.decompress().unwrap();
        let comm_with_f = (base_comm + prover.params.F * (true_c - c_other)).compress();
        let statement = LinearInnerProductProofStatement {
            n: a.len(),
            b: b.clone(),
            c: c_other,
            comm_a: comm_with_f,
        };
        let mut prover_transcript = MerlinTranscript::new(b"linear_ip_zkp_test");
        let proof = prover.prove(
            &statement,
            &LinearInnerProductProofWitness { a: a.clone(), delta_a },
            &mut prover_transcript,
        )?;
        let mut verifier_transcript = MerlinTranscript::new(b"linear_ip_zkp_test");
        verify_that!(
            verifier.verify(&statement, &proof, &mut verifier_transcript),
            status_is(status::StatusErrorCode::PERMISSION_DENIED)
        )?;

        // Case 2: comm_a = -c_other * F + delta_a * F_ with zero witness and non-zero c_other.
        let zero_a = vec![Scalar::ZERO; b.len()];
        let zero_delta = Scalar::random(&mut rng);
        let nonzero_c = Scalar::from(42u64);
        let comm_neg_f = (prover.params.F_ * zero_delta - prover.params.F * nonzero_c).compress();
        let zero_statement = LinearInnerProductProofStatement {
            n: zero_a.len(),
            b: b.clone(),
            c: nonzero_c,
            comm_a: comm_neg_f,
        };
        let mut prover_transcript = MerlinTranscript::new(b"linear_ip_zkp_test");
        let zero_proof = prover.prove(
            &zero_statement,
            &LinearInnerProductProofWitness { a: zero_a, delta_a: zero_delta },
            &mut prover_transcript,
        )?;
        let mut verifier_transcript = MerlinTranscript::new(b"linear_ip_zkp_test");
        verify_that!(
            verifier.verify(&zero_statement, &zero_proof, &mut verifier_transcript),
            status_is(status::StatusErrorCode::PERMISSION_DENIED)
        )?;

        // Case 3: Adaptive comm_a precomputing u from (dom-sep, n, seed, b) before comm_a.
        let mut pre_comm_a_tx = MerlinTranscript::new(b"linear_ip_zkp_test");
        pre_comm_a_tx.append_message(b"dom-sep", b"LinearInnerProductProof");
        append_params_to_transcript(&mut pre_comm_a_tx, &prover.params);
        for b_i in &b {
            pre_comm_a_tx.append_message(b"b_i", b_i.as_bytes());
        }
        let mut u_pre_comm_buf = [0u8; 64];
        pre_comm_a_tx.challenge_bytes(b"u", &mut u_pre_comm_buf);
        let u_pre_comm = Scalar::from_bytes_mod_order_wide(&u_pre_comm_buf);
        let comm_adaptive_pre_comm =
            (base_comm + prover.params.F * (u_pre_comm * (true_c - c_other))).compress();
        let adaptive_comm_statement = LinearInnerProductProofStatement {
            n: a.len(),
            b: b.clone(),
            c: c_other,
            comm_a: comm_adaptive_pre_comm,
        };
        let mut prover_transcript = MerlinTranscript::new(b"linear_ip_zkp_test");
        let adaptive_comm_proof = prover.prove(
            &adaptive_comm_statement,
            &LinearInnerProductProofWitness { a: a.clone(), delta_a },
            &mut prover_transcript,
        )?;
        let mut verifier_transcript = MerlinTranscript::new(b"linear_ip_zkp_test");
        verify_that!(
            verifier.verify(
                &adaptive_comm_statement,
                &adaptive_comm_proof,
                &mut verifier_transcript,
            ),
            status_is(status::StatusErrorCode::PERMISSION_DENIED)
        )?;

        // Case 4: Adaptive c precomputing u from (dom-sep, n, seed, b, comm_a) before c.
        let gamma = Scalar::from(17u64);
        let comm_gamma = (base_comm + prover.params.F * gamma).compress();
        let mut pre_c_tx = MerlinTranscript::new(b"linear_ip_zkp_test");
        pre_c_tx.append_message(b"dom-sep", b"LinearInnerProductProof");
        append_params_to_transcript(&mut pre_c_tx, &prover.params);
        for b_i in &b {
            pre_c_tx.append_message(b"b_i", b_i.as_bytes());
        }
        pre_c_tx.append_message(b"comm_a", comm_gamma.as_bytes());
        let mut u_pre_c_buf = [0u8; 64];
        pre_c_tx.challenge_bytes(b"u", &mut u_pre_c_buf);
        let u_pre_c = Scalar::from_bytes_mod_order_wide(&u_pre_c_buf);
        verify_ne!(u_pre_c, Scalar::ZERO)?;
        let c_forged = true_c - gamma * u_pre_c.invert();
        let adaptive_c_statement =
            LinearInnerProductProofStatement { n: a.len(), b, c: c_forged, comm_a: comm_gamma };
        let mut prover_transcript = MerlinTranscript::new(b"linear_ip_zkp_test");
        let adaptive_c_proof = prover.prove(
            &adaptive_c_statement,
            &LinearInnerProductProofWitness { a, delta_a },
            &mut prover_transcript,
        )?;
        let mut verifier_transcript = MerlinTranscript::new(b"linear_ip_zkp_test");
        verify_that!(
            verifier.verify(&adaptive_c_statement, &adaptive_c_proof, &mut verifier_transcript),
            status_is(status::StatusErrorCode::PERMISSION_DENIED)
        )
    }

    #[gtest]
    fn test_transcript_binds_comm_a_and_c_before_u() -> googletest::Result<()> {
        let mut rng = rand::rng();
        let a: Vec<Scalar> = (1..5).map(|x| Scalar::from(x as u64)).collect();
        let b: Vec<Scalar> = (5..9).map(|x| Scalar::from(x as u64)).collect();
        let c = inner_product(&a, &b);

        let prover = LinearInnerProductProverVerifier::new(b"42", a.len());
        let verifier = LinearInnerProductProverVerifier::new(b"42", a.len());
        let delta_a = Scalar::random(&mut rng);
        let comm_a = prover.commit(&a, delta_a)?;
        let statement = LinearInnerProductProofStatement { n: a.len(), b: b.clone(), c, comm_a };

        let mut prover_tx = RecordingTranscript::new(b"linear_ip_zkp_test");
        let proof = prover.prove(
            &statement,
            &LinearInnerProductProofWitness { a: a.clone(), delta_a },
            &mut prover_tx,
        )?;

        let mut verifier_tx = RecordingTranscript::new(b"linear_ip_zkp_test");
        verifier.verify(&statement, &proof, &mut verifier_tx)?;

        verify_eq!(prover_tx.events, verifier_tx.events)?;
        let expected_b_bytes: Vec<&[u8]> = b.iter().map(|b_i| b_i.as_bytes().as_slice()).collect();
        for tx in [&prover_tx, &verifier_tx] {
            let idx_dom_sep = tx
                .first_index_of(false, b"dom-sep")
                .expect("dom-sep must be absorbed into transcript");
            let idx_n = tx.first_index_of(false, b"n").expect("n must be absorbed into transcript");
            let idx_seed =
                tx.first_index_of(false, b"seed").expect("seed must be absorbed into transcript");
            let idx_b =
                tx.first_index_of(false, b"b_i").expect("b_i must be absorbed into transcript");
            let idx_comm_a = tx
                .first_index_of(false, b"comm_a")
                .expect("comm_a must be absorbed into transcript");
            let idx_c = tx.first_index_of(false, b"c").expect("c must be absorbed into transcript");
            let idx_u = tx.first_index_of(true, b"u").expect("u challenge must be squeezed");
            let idx_c_point =
                tx.first_index_of(false, b"C").expect("C must be absorbed into transcript");
            let idx_r = tx.first_index_of(false, b"R").expect("R must be absorbed into transcript");
            let idx_x = tx.first_index_of(true, b"x").expect("x challenge must be squeezed");

            verify_lt!(idx_dom_sep, idx_u)?;
            verify_lt!(idx_n, idx_u)?;
            verify_lt!(idx_seed, idx_u)?;
            verify_lt!(idx_b, idx_u)?;
            verify_lt!(idx_comm_a, idx_u)?;
            verify_lt!(idx_c, idx_u)?;
            verify_lt!(idx_u, idx_c_point)?;
            verify_lt!(idx_c_point, idx_r)?;
            verify_lt!(idx_r, idx_x)?;
            verify_eq!(tx.append_payload(b"dom-sep"), Some(b"LinearInnerProductProof".as_slice()))?;
            verify_eq!(tx.append_payload(b"seed"), Some(b"42".as_slice()))?;
            verify_eq!(tx.append_payloads(b"b_i"), expected_b_bytes)?;
            verify_eq!(tx.append_payload(b"comm_a"), Some(comm_a.as_bytes().as_slice()))?;
            verify_eq!(tx.append_payload(b"c"), Some(c.as_bytes().as_slice()))?;
        }

        // Mutating b must change challenge u and fail verification.
        let mut mutated_b = b.clone();
        mutated_b[0] += Scalar::ONE;
        let mutated_b_statement =
            LinearInnerProductProofStatement { n: a.len(), b: mutated_b, c, comm_a };
        let mut mutated_b_tx = RecordingTranscript::new(b"linear_ip_zkp_test");
        verify_that!(
            verifier.verify(&mutated_b_statement, &proof, &mut mutated_b_tx),
            status_is(status::StatusErrorCode::PERMISSION_DENIED)
        )?;
        verify_ne!(mutated_b_tx.challenge_outputs(b"u"), verifier_tx.challenge_outputs(b"u"))?;

        // Mutating comm_a must change challenge u and fail verification.
        let other_comm_a = prover.commit(&a, delta_a + Scalar::ONE)?;
        let mutated_comm_statement =
            LinearInnerProductProofStatement { n: a.len(), b: b.clone(), c, comm_a: other_comm_a };
        let mut mutated_comm_tx = RecordingTranscript::new(b"linear_ip_zkp_test");
        verify_that!(
            verifier.verify(&mutated_comm_statement, &proof, &mut mutated_comm_tx),
            status_is(status::StatusErrorCode::PERMISSION_DENIED)
        )?;
        verify_ne!(mutated_comm_tx.challenge_outputs(b"u"), verifier_tx.challenge_outputs(b"u"))?;

        // Mutating c must change challenge u and fail verification.
        let mutated_c_statement =
            LinearInnerProductProofStatement { n: a.len(), b, c: c + Scalar::ONE, comm_a };
        let mut mutated_c_tx = RecordingTranscript::new(b"linear_ip_zkp_test");
        verify_that!(
            verifier.verify(&mutated_c_statement, &proof, &mut mutated_c_tx),
            status_is(status::StatusErrorCode::PERMISSION_DENIED)
        )?;
        verify_ne!(mutated_c_tx.challenge_outputs(b"u"), verifier_tx.challenge_outputs(b"u"))
    }

    #[gtest]
    fn test_rejects_zero_challenge_u() -> googletest::Result<()> {
        let mut rng = rand::rng();
        let a: Vec<Scalar> = (1..5).map(|x| Scalar::from(x as u64)).collect();
        let b: Vec<Scalar> = (5..9).map(|x| Scalar::from(x as u64)).collect();
        let c = inner_product(&a, &b);

        let prover = LinearInnerProductProverVerifier::new(b"42", a.len());
        let verifier = LinearInnerProductProverVerifier::new(b"42", a.len());
        let delta_a = Scalar::random(&mut rng);
        let comm_a = prover.commit(&a, delta_a)?;
        let statement = LinearInnerProductProofStatement { n: a.len(), b, c, comm_a };

        let mut valid_tx = MerlinTranscript::new(b"linear_ip_zkp_test");
        let valid_proof = prover.prove(
            &statement,
            &LinearInnerProductProofWitness { a: a.clone(), delta_a },
            &mut valid_tx,
        )?;

        let mut zero_prover_tx = ZeroChallengeTranscript;
        verify_that!(
            prover
                .prove(
                    &statement,
                    &LinearInnerProductProofWitness { a, delta_a },
                    &mut zero_prover_tx,
                )
                .map(|_| ()),
            status_is(status::StatusErrorCode::PERMISSION_DENIED)
        )?;

        let mut zero_verifier_tx = ZeroChallengeTranscript;
        verify_that!(
            verifier.verify(&statement, &valid_proof, &mut zero_verifier_tx),
            status_is(status::StatusErrorCode::PERMISSION_DENIED)
        )
    }

    #[gtest]
    fn test_rejects_identity_and_invalid_comm_a() -> googletest::Result<()> {
        use curve25519_dalek::traits::Identity;

        let mut rng = rand::rng();
        let a: Vec<Scalar> = (1..5).map(|x| Scalar::from(x as u64)).collect();
        let b: Vec<Scalar> = (5..9).map(|x| Scalar::from(x as u64)).collect();
        let c = inner_product(&a, &b);

        let prover = LinearInnerProductProverVerifier::new(b"42", a.len());
        let verifier = LinearInnerProductProverVerifier::new(b"42", a.len());
        let delta_a = Scalar::random(&mut rng);
        let valid_comm_a = prover.commit(&a, delta_a)?;
        let valid_statement =
            LinearInnerProductProofStatement { n: a.len(), b: b.clone(), c, comm_a: valid_comm_a };
        let mut transcript = MerlinTranscript::new(b"linear_ip_zkp_test");
        let valid_proof = prover.prove(
            &valid_statement,
            &LinearInnerProductProofWitness { a: a.clone(), delta_a },
            &mut transcript,
        )?;

        for bad_comm_a in [RistrettoPoint::identity().compress(), CompressedRistretto([0xff; 32])] {
            let bad_statement = LinearInnerProductProofStatement {
                n: a.len(),
                b: b.clone(),
                c,
                comm_a: bad_comm_a,
            };
            let mut prover_transcript = RecordingTranscript::new(b"linear_ip_zkp_test");
            verify_that!(
                prover
                    .prove(
                        &bad_statement,
                        &LinearInnerProductProofWitness { a: a.clone(), delta_a },
                        &mut prover_transcript,
                    )
                    .map(|_| ()),
                status_is(status::StatusErrorCode::PERMISSION_DENIED)
            )?;
            verify_true!(prover_transcript.events.is_empty())?;
            let mut verifier_transcript = RecordingTranscript::new(b"linear_ip_zkp_test");
            verify_that!(
                verifier.verify(&bad_statement, &valid_proof, &mut verifier_transcript),
                status_is(status::StatusErrorCode::PERMISSION_DENIED)
            )?;
            verify_true!(verifier_transcript.events.is_empty())?;
        }
        Ok(())
    }
}
