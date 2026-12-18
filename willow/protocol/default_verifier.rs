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

use messages::{DecryptionRequestContribution, PartialDecryptionRequest};
use messages_rust_proto::VerifierState as VerifierStateProto;
use proto_serialization_traits::{FromProto, ToProto};
use protobuf::{proto, AsView};
use shell_ciphertexts_rust_proto::ShellAhePartialDecCiphertext;
use status::StatusError;
use std::fmt::Debug;
use std::rc::Rc;
use vahe_traits::{EncryptVerify, HasVahe, VaheBase};
use verifier_traits::Verifier;

/// Size in bytes of the leading timestamp prefix stripped from nonces when
/// partitioning ranges and tracking `VerifierState` nonce bounds.
pub const TIMESTAMP_PREFIX_SIZE: usize = 4;

/// Returns the nonce suffix used for range partitioning and `VerifierState`
/// nonce-bound tracking.
///
/// Nonces longer than `TIMESTAMP_PREFIX_SIZE` have their leading timestamp
/// prefix stripped; shorter nonces are returned unchanged.
pub fn strip_timestamp_prefix(nonce: &[u8]) -> &[u8] {
    if nonce.len() > TIMESTAMP_PREFIX_SIZE {
        &nonce[TIMESTAMP_PREFIX_SIZE..]
    } else {
        nonce
    }
}

/// The verifier struct, containing a WillowCommon instance.
pub struct DefaultVerifier<Vahe: VaheBase> {
    pub vahe: Rc<Vahe>,
    /// Optional expected AHE plaintext length (for example, `kahe.secret_key_plaintext_len()`).
    /// When set, `verify_and_include`, `merge_states`, and `create_partial_decryption_request`
    /// enforce the exact expected ciphertext polynomial count in addition to non-empty and NTT checks.
    pub expected_plaintext_len: Option<usize>,
}

impl<Vahe: VaheBase> HasVahe for DefaultVerifier<Vahe> {
    type Vahe = Vahe;
    fn vahe(&self) -> &Self::Vahe {
        &self.vahe
    }
}

// State for the verifier after the first contribution is received.
struct NonemptyVerifierState<Vahe: VaheBase> {
    partial_dec_ciphertext_sum: Vahe::PartialDecCiphertext,
    nonce_bounds: (Vec<u8>, Vec<u8>),
}

impl<Vahe: VaheBase> NonemptyVerifierState<Vahe> {
    /// Ensures that the nonce bounds are valid.
    pub fn validate(&self) -> status::Status {
        if self.nonce_bounds.0 > self.nonce_bounds.1 {
            return Err(status::invalid_argument(
                "`nonce_bounds.0` must be less than or equal to `nonce_bounds.1`",
            ));
        }
        Ok(())
    }
}

impl<Vahe: VaheBase> Clone for NonemptyVerifierState<Vahe> {
    fn clone(&self) -> Self {
        Self {
            partial_dec_ciphertext_sum: self.partial_dec_ciphertext_sum.clone(),
            nonce_bounds: self.nonce_bounds.clone(),
        }
    }
}

impl<Vahe: VaheBase> Debug for NonemptyVerifierState<Vahe> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> Result<(), std::fmt::Error> {
        f.debug_struct("NonemptyVerifierState")
            .field("partial_dec_ciphertext_sum", &"(OMITTED)")
            .field("nonce_bounds", &self.nonce_bounds)
            .finish()
    }
}

/// State for the verifier.
pub struct VerifierState<Vahe: VaheBase>(Option<NonemptyVerifierState<Vahe>>);

impl<Vahe: VaheBase> Debug for VerifierState<Vahe> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> Result<(), std::fmt::Error> {
        f.debug_tuple("VerifierState").field(&self.0).finish()
    }
}

impl<Vahe: VaheBase> VerifierState<Vahe> {
    /// Ensures that the wrapped state is valid, if it exists.
    pub fn validate(&self) -> status::Status {
        if let Some(state) = &self.0 {
            state.validate()
        } else {
            Ok(())
        }
    }

    /// Ensures that the wrapped state and its accumulated ciphertext are valid for `vahe`.
    pub fn validate_with(
        &self,
        vahe: &Vahe,
        expected_plaintext_len: Option<usize>,
    ) -> status::Status {
        if let Some(state) = &self.0 {
            state.validate()?;
            vahe.validate_pd_ciphertext(&state.partial_dec_ciphertext_sum, expected_plaintext_len)?;
        }
        Ok(())
    }
}

impl<Vahe: VaheBase> Default for VerifierState<Vahe> {
    fn default() -> Self {
        Self(None)
    }
}

impl<Vahe: VaheBase> Clone for VerifierState<Vahe> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<'a, C, Vahe> ToProto<&'a C> for VerifierState<Vahe>
where
    C: HasVahe<Vahe = Vahe>,
    Vahe: VaheBase + 'a,
    Vahe::PartialDecCiphertext: ToProto<&'a Vahe, Proto = ShellAhePartialDecCiphertext>,
{
    type Proto = VerifierStateProto;

    fn to_proto(&self, context: &'a C) -> Result<Self::Proto, StatusError> {
        if let Some(state) = &self.0 {
            Ok(proto!(VerifierStateProto {
                partial_dec_ciphertext_sum: state
                    .partial_dec_ciphertext_sum
                    .to_proto(context.vahe())?,
                nonce_lower_bound: state.nonce_bounds.0.clone(),
                nonce_upper_bound: state.nonce_bounds.1.clone(),
            }))
        } else {
            Ok(proto!(VerifierStateProto {}))
        }
    }
}

impl<'a, C, Vahe> FromProto<&'a C> for VerifierState<Vahe>
where
    C: HasVahe<Vahe = Vahe>,
    Vahe: VaheBase + 'a,
    Vahe::PartialDecCiphertext: FromProto<&'a Vahe, Proto = ShellAhePartialDecCiphertext>,
{
    type Proto = VerifierStateProto;

    fn from_proto(
        proto: impl AsView<Proxied = Self::Proto>,
        context: &'a C,
    ) -> Result<Self, StatusError> {
        let proto = proto.as_view();
        if proto.has_partial_dec_ciphertext_sum() {
            let state = VerifierState(Some(NonemptyVerifierState {
                partial_dec_ciphertext_sum: Vahe::PartialDecCiphertext::from_proto(
                    proto.partial_dec_ciphertext_sum(),
                    context.vahe(),
                )?,
                nonce_bounds: (
                    proto.nonce_lower_bound().to_vec(),
                    proto.nonce_upper_bound().to_vec(),
                ),
            }));
            state.validate_with(context.vahe(), None)?;
            Ok(state)
        } else {
            Ok(VerifierState(None))
        }
    }
}

impl<Vahe> Verifier for DefaultVerifier<Vahe>
where
    Vahe: EncryptVerify,
{
    type VerifierState = VerifierState<Vahe>;

    /// Verifies the proof against the full `contribution.nonce` and if verification succeeds, adds
    /// the partial decryption ciphertext to the sum. If verification fails, returns a
    /// PermissionDenied error and does not modify the state.
    /// On success, expands the interval `state.nonce_bounds` to include the prefix-stripped nonce
    /// (`strip_timestamp_prefix(&contribution.nonce)`). Fails if `state.nonce_bounds` already
    /// contains that key.
    /// It is therefore best to call this function on contributions sorted by
    /// `strip_timestamp_prefix(&contribution.nonce)`.
    fn verify_and_include(
        &self,
        contribution: DecryptionRequestContribution<Vahe>,
        state: &mut Self::VerifierState,
    ) -> Result<(), status::StatusError> {
        self.vahe.validate_pd_ciphertext(
            &contribution.partial_dec_ciphertext,
            self.expected_plaintext_len,
        )?;
        self.vahe.verify_encrypt(
            &contribution.proof,
            &contribution.partial_dec_ciphertext,
            &contribution.nonce,
        )?;
        let bounds_nonce = strip_timestamp_prefix(&contribution.nonce);
        if let Some(ref mut state) = state.0 {
            state.validate()?;
            self.vahe.validate_pd_ciphertext(
                &state.partial_dec_ciphertext_sum,
                self.expected_plaintext_len,
            )?;
            let smaller_than_left = bounds_nonce < state.nonce_bounds.0.as_slice();
            let larger_than_right = bounds_nonce > state.nonce_bounds.1.as_slice();
            if !smaller_than_left && !larger_than_right {
                return Err(status::failed_precondition("`contribution.nonce` lies within the interval of nonces already processed. To avoid this, sort contributions by nonce."))?;
            }
            self.vahe.add_pd_ciphertexts_in_place(
                &contribution.partial_dec_ciphertext,
                &mut state.partial_dec_ciphertext_sum,
            )?;
            if smaller_than_left {
                state.nonce_bounds.0 = bounds_nonce.to_vec();
            } else {
                state.nonce_bounds.1 = bounds_nonce.to_vec();
            }
        } else {
            let bounds_nonce = bounds_nonce.to_vec();
            state.0 = Some(NonemptyVerifierState {
                partial_dec_ciphertext_sum: contribution.partial_dec_ciphertext,
                nonce_bounds: (bounds_nonce.clone(), bounds_nonce),
            });
        }
        Ok(())
    }

    /// Merges two states into one. Fails if the intervals in the two states overlap.
    fn merge_states(
        &self,
        state1: Self::VerifierState,
        state2: Self::VerifierState,
    ) -> Result<Self::VerifierState, status::StatusError> {
        state1.validate_with(&self.vahe, self.expected_plaintext_len)?;
        state2.validate_with(&self.vahe, self.expected_plaintext_len)?;
        match (&state1.0, &state2.0) {
            (Some(state1), Some(state2)) => {
                // Check for overlap between nonce intervals. Overlap occurs if
                // state1.nonce_bounds.0 <= state2.nonce_bounds.1 AND state2.nonce_bounds.0 <= state1.nonce_bounds.1.
                if state1.nonce_bounds.0 <= state2.nonce_bounds.1
                    && state2.nonce_bounds.0 <= state1.nonce_bounds.1
                {
                    return Err(status::failed_precondition(
                        "The nonce intervals of the two states overlap. Cannot merge states with overlapping nonce ranges.",
                    ))?;
                }
                let bounds = if state1.nonce_bounds.0 < state2.nonce_bounds.0 {
                    (state1.nonce_bounds.0.clone(), state2.nonce_bounds.1.clone())
                } else {
                    (state2.nonce_bounds.0.clone(), state1.nonce_bounds.1.clone())
                };
                let mut sum = state1.partial_dec_ciphertext_sum.clone();
                self.vahe
                    .add_pd_ciphertexts_in_place(&state2.partial_dec_ciphertext_sum, &mut sum)?;
                Ok(VerifierState(Some(NonemptyVerifierState {
                    partial_dec_ciphertext_sum: sum,
                    nonce_bounds: bounds,
                })))
            }
            (None, Some(state)) | (Some(state), None) => Ok(VerifierState(Some((*state).clone()))),
            (None, None) => Ok(VerifierState(None)),
        }
    }

    /// Returns a partial decryption request for the sum of the contributions, consumes the state.
    fn create_partial_decryption_request(
        &self,
        state: Self::VerifierState,
    ) -> Result<PartialDecryptionRequest<Vahe>, status::StatusError> {
        state.validate_with(&self.vahe, self.expected_plaintext_len)?;
        if let Some(state) = state.0 {
            Ok(PartialDecryptionRequest {
                partial_dec_ciphertext: state.partial_dec_ciphertext_sum,
                aggregation_config: None,
            })
        } else {
            Err(status::failed_precondition(
                "Must handle at least one client message before requesting partial decryption",
            ))?
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use accumulator_traits::CiphertextAccumulator;
    use ahe_traits::AheBase;
    use client_traits::Client;
    use decryptor::DecryptorState;
    use default_accumulator::DefaultCiphertextAccumulator;
    use default_client::DefaultClient;
    use googletest::prelude::{
        contains_substring, eq, err, gtest, verify_eq, verify_that, verify_true,
    };
    use kahe_traits::KaheBase;
    use proto_serialization_traits::{FromProto, ToProto};
    use shell_kahe::ShellKahe;
    use shell_parameters::{create_shell_ahe_config, create_shell_kahe_config};
    use shell_vahe::ShellVahe;
    use single_decryptor::SingleDecryptor;
    use status_matchers_rs::status_is;
    use std::collections::HashMap;
    use testing_utils::{generate_aggregation_config, generate_random_nonce};

    const CONTEXT_STRING: &[u8] = b"testing_context_string";
    const DEFAULT_VECTOR_ID: &str = "default";

    struct VerifierTestSetup {
        verifier: DefaultVerifier<ShellVahe>,
        decryption_request_contribution: DecryptionRequestContribution<ShellVahe>,
    }

    fn setup() -> Result<VerifierTestSetup, status::StatusError> {
        let aggregation_config =
            generate_aggregation_config(DEFAULT_VECTOR_ID.to_string(), 16, 10, 1, 1);
        let max_number_of_decryptors = aggregation_config.max_number_of_decryptors;

        // Create common KAHE/VAHE instances.
        let kahe = Rc::new(ShellKahe::new(
            create_shell_kahe_config(&aggregation_config)?,
            CONTEXT_STRING,
        )?);
        let vahe = Rc::new(ShellVahe::new(
            create_shell_ahe_config(max_number_of_decryptors)?,
            CONTEXT_STRING,
        )?);

        // Create client.
        let client =
            DefaultClient::new_with_randomly_generated_seed(Rc::clone(&kahe), Rc::clone(&vahe))?;

        // Create decryptor.
        let mut decryptor_state = DecryptorState::default();
        let decryptor = SingleDecryptor::new_with_randomly_generated_seed(Rc::clone(&vahe))?;

        // Create accumulator.
        let accumulator =
            DefaultCiphertextAccumulator { kahe: Rc::clone(&kahe), vahe: Rc::clone(&vahe) };

        // Create verifier.
        let verifier = DefaultVerifier {
            vahe: Rc::clone(&vahe),
            expected_plaintext_len: kahe.secret_key_plaintext_len(),
        };

        // Decryptor generates public key.
        let public_key = decryptor.create_public_key(&mut decryptor_state)?;

        // Client encrypts.
        let client_plaintext = HashMap::from([(
            DEFAULT_VECTOR_ID,
            [1, 2, 3, 4, 5, 6, 7, 8, 7, 6, 5, 4, 3, 2, 1].as_slice(),
        )]);
        let nonce = generate_random_nonce();
        let client_message =
            client.create_client_message(&client_plaintext, &public_key, &nonce)?;

        // The client message is split and handled by the accumulator and verifier.
        let (_, decryption_request_contribution) =
            accumulator.split_client_message(client_message)?;

        Ok(VerifierTestSetup { verifier, decryption_request_contribution })
    }

    fn setup_with_nonces(
        nonces: &[&[u8]],
    ) -> Result<
        (DefaultVerifier<ShellVahe>, Vec<DecryptionRequestContribution<ShellVahe>>),
        status::StatusError,
    > {
        let max_number_of_clients = nonces.len().max(1) as i64;
        let aggregation_config = generate_aggregation_config(
            DEFAULT_VECTOR_ID.to_string(),
            16,
            10,
            1,
            max_number_of_clients,
        );
        let max_number_of_decryptors = aggregation_config.max_number_of_decryptors;

        let kahe = Rc::new(ShellKahe::new(
            create_shell_kahe_config(&aggregation_config)?,
            CONTEXT_STRING,
        )?);
        let vahe = Rc::new(ShellVahe::new(
            create_shell_ahe_config(max_number_of_decryptors)?,
            CONTEXT_STRING,
        )?);

        let client =
            DefaultClient::new_with_randomly_generated_seed(Rc::clone(&kahe), Rc::clone(&vahe))?;
        let mut decryptor_state = DecryptorState::default();
        let decryptor = SingleDecryptor::new_with_randomly_generated_seed(Rc::clone(&vahe))?;
        let accumulator =
            DefaultCiphertextAccumulator { kahe: Rc::clone(&kahe), vahe: Rc::clone(&vahe) };
        let verifier = DefaultVerifier {
            vahe: Rc::clone(&vahe),
            expected_plaintext_len: kahe.secret_key_plaintext_len(),
        };
        let public_key = decryptor.create_public_key(&mut decryptor_state)?;

        let client_plaintext = HashMap::from([(
            DEFAULT_VECTOR_ID,
            [1, 2, 3, 4, 5, 6, 7, 8, 7, 6, 5, 4, 3, 2, 1].as_slice(),
        )]);
        let mut contributions = Vec::with_capacity(nonces.len());
        for nonce in nonces {
            let client_message =
                client.create_client_message(&client_plaintext, &public_key, nonce)?;
            let (_, decryption_request_contribution) =
                accumulator.split_client_message(client_message)?;
            contributions.push(decryption_request_contribution);
        }

        Ok((verifier, contributions))
    }

    #[gtest]
    fn verify_and_include_fails_if_nonce_already_processed() -> googletest::Result<()> {
        let setup = setup()?;
        let mut verifier_state = VerifierState::default();
        setup.verifier.verify_and_include(
            setup.decryption_request_contribution.clone(),
            &mut verifier_state,
        )?;

        // Verify again, should fail.
        verify_that!(
            setup
                .verifier
                .verify_and_include(setup.decryption_request_contribution, &mut verifier_state,),
            status_is(status::StatusErrorCode::FAILED_PRECONDITION)
                .with_message(contains_substring("already processed."))
        )
    }

    #[gtest]
    fn verify_and_include_fails_if_state_is_invalid() -> googletest::Result<()> {
        let setup = setup()?;
        let mut verifier_state = VerifierState::default();
        setup.verifier.verify_and_include(
            setup.decryption_request_contribution.clone(),
            &mut verifier_state,
        )?;

        verifier_state.0.as_mut().unwrap().nonce_bounds.0 = b"2222".to_vec();
        verifier_state.0.as_mut().unwrap().nonce_bounds.1 = b"1111".to_vec();

        // Verify again, should fail.
        verify_that!(
            setup
                .verifier
                .verify_and_include(setup.decryption_request_contribution, &mut verifier_state,),
            status_is(status::StatusErrorCode::INVALID_ARGUMENT).with_message(eq(
                "`nonce_bounds.0` must be less than or equal to `nonce_bounds.1`"
            ))
        )
    }

    #[gtest]
    fn merge_states_fails_if_state_is_invalid() -> googletest::Result<()> {
        let setup = setup()?;
        let mut verifier_state_1 = VerifierState::default();
        let verifier_state_2 = VerifierState::default();
        setup.verifier.verify_and_include(
            setup.decryption_request_contribution.clone(),
            &mut verifier_state_1,
        )?;

        verifier_state_1.0.as_mut().unwrap().nonce_bounds.0 = b"2222".to_vec();
        verifier_state_1.0.as_mut().unwrap().nonce_bounds.1 = b"1111".to_vec();

        // Try to merge the states, should fail.
        verify_that!(
            setup.verifier.merge_states(verifier_state_1, verifier_state_2),
            err(status_is(status::StatusErrorCode::INVALID_ARGUMENT).with_message(eq(
                "`nonce_bounds.0` must be less than or equal to `nonce_bounds.1`"
            )))
        )
    }

    #[gtest]
    fn merge_with_empty_state_preserves_nonce_bounds() -> googletest::Result<()> {
        let setup = setup()?;
        let mut verifier_state_1 = VerifierState::default();
        let verifier_state_2 = VerifierState::default();
        setup.verifier.verify_and_include(
            setup.decryption_request_contribution.clone(),
            &mut verifier_state_1,
        )?;

        // Merge with empty state, should preserve nonce bounds.
        let verifier_state_3 =
            setup.verifier.merge_states(verifier_state_1.clone(), verifier_state_2.clone())?;
        let verifier_state_4 =
            setup.verifier.merge_states(verifier_state_2.clone(), verifier_state_1.clone())?;

        // Nonce bounds should be the same as in verifier_state_1.
        verify_true!(verifier_state_3.0.is_some())?;
        verify_eq!(
            verifier_state_3.0.as_ref().unwrap().nonce_bounds,
            verifier_state_1.0.as_ref().unwrap().nonce_bounds
        )?;
        verify_true!(verifier_state_4.0.is_some())?;
        verify_eq!(
            verifier_state_4.0.as_ref().unwrap().nonce_bounds,
            verifier_state_1.0.as_ref().unwrap().nonce_bounds
        )
    }

    #[gtest]
    fn merge_empty_states_returns_empty_state() -> googletest::Result<()> {
        let setup = setup()?;
        let verifier_state_1 = VerifierState::default();
        let verifier_state_2 = VerifierState::default();

        let verifier_state_3 = setup.verifier.merge_states(verifier_state_1, verifier_state_2)?;
        verify_true!(verifier_state_3.0.is_none())
    }

    #[gtest]
    fn create_partial_decryption_request_fails_if_no_contributions() -> googletest::Result<()> {
        let setup = setup()?;
        let verifier_state = VerifierState::default();

        verify_that!(
            &setup.verifier.create_partial_decryption_request(verifier_state),
            err(status_is(status::StatusErrorCode::FAILED_PRECONDITION)
                .with_message(contains_substring("at least one client message ")))
        )
    }

    #[gtest]
    fn verifier_state_serialization_roundtrip() -> googletest::Result<()> {
        let setup = setup()?;
        let mut verifier_state = VerifierState::default();

        // Check empty state serialization
        let verifier_state_proto = verifier_state.to_proto(&setup.verifier)?;
        let verifier_state_roundtrip =
            VerifierState::from_proto(verifier_state_proto, &setup.verifier)?;
        verify_true!(verifier_state_roundtrip.0.is_none())?;

        // Check populated state serialization
        setup.verifier.verify_and_include(
            setup.decryption_request_contribution.clone(),
            &mut verifier_state,
        )?;
        let nonce_bounds_before = verifier_state.0.as_ref().unwrap().nonce_bounds.clone();
        let verifier_state_proto = verifier_state.to_proto(&setup.verifier)?;
        let verifier_state_roundtrip =
            VerifierState::from_proto(verifier_state_proto, &setup.verifier)?;
        verify_true!(verifier_state_roundtrip.0.is_some())?;
        verify_eq!(verifier_state_roundtrip.0.as_ref().unwrap().nonce_bounds, nonce_bounds_before)?;

        Ok(())
    }

    #[gtest]
    fn strip_timestamp_prefix_handles_prefixed_and_short_nonces() -> googletest::Result<()> {
        verify_eq!(strip_timestamp_prefix(b""), b"")?;
        verify_eq!(strip_timestamp_prefix(b"a"), b"a")?;
        verify_eq!(strip_timestamp_prefix(b"abcd"), b"abcd")?;
        verify_eq!(strip_timestamp_prefix(b"abcde"), b"e")?;
        verify_eq!(strip_timestamp_prefix(b"\x00\x00\x00\x01nonce1"), b"nonce1")
    }

    #[gtest]
    fn verify_and_include_tracks_prefix_stripped_nonce_bounds_and_merges() -> googletest::Result<()>
    {
        let nonces: &[&[u8]] =
            &[b"\x00\x00\x00\x00a1", b"\xff\xff\xff\xffa2", b"\x55\x55\x55\x55b1"];
        let (verifier, mut contributions) = setup_with_nonces(nonces)?;
        let c3 = contributions.pop().unwrap();
        let c2 = contributions.pop().unwrap();
        let c1 = contributions.pop().unwrap();

        let mut state_1 = VerifierState::default();
        verifier.verify_and_include(c1, &mut state_1)?;
        verifier.verify_and_include(c2, &mut state_1)?;
        verify_eq!(state_1.0.as_ref().unwrap().nonce_bounds, (b"a1".to_vec(), b"a2".to_vec()))?;

        let mut state_2 = VerifierState::default();
        verifier.verify_and_include(c3, &mut state_2)?;
        verify_eq!(state_2.0.as_ref().unwrap().nonce_bounds, (b"b1".to_vec(), b"b1".to_vec()))?;

        let merged = verifier.merge_states(state_1, state_2)?;
        verify_eq!(merged.0.as_ref().unwrap().nonce_bounds, (b"a1".to_vec(), b"b1".to_vec()))
    }

    #[gtest]
    fn verify_and_include_rejects_duplicate_or_in_range_suffix_with_different_prefix(
    ) -> googletest::Result<()> {
        let nonces: &[&[u8]] = &[
            b"\x00\x00\x00\x00s1",
            b"\xff\xff\xff\xffs1",
            b"\x00\x00\x00\x01s3",
            b"\x80\x00\x00\x00s2",
        ];
        let (verifier, mut contributions) = setup_with_nonces(nonces)?;
        let c_mid = contributions.pop().unwrap();
        let c_high = contributions.pop().unwrap();
        let c_dup = contributions.pop().unwrap();
        let c_low = contributions.pop().unwrap();

        let mut state = VerifierState::default();
        verifier.verify_and_include(c_low, &mut state)?;
        verify_that!(
            verifier.verify_and_include(c_dup, &mut state),
            status_is(status::StatusErrorCode::FAILED_PRECONDITION)
                .with_message(contains_substring("already processed."))
        )?;

        verifier.verify_and_include(c_high, &mut state)?;
        verify_eq!(state.0.as_ref().unwrap().nonce_bounds, (b"s1".to_vec(), b"s3".to_vec()))?;

        verify_that!(
            verifier.verify_and_include(c_mid, &mut state),
            status_is(status::StatusErrorCode::FAILED_PRECONDITION)
                .with_message(contains_substring("already processed."))
        )
    }

    #[gtest]
    fn verify_and_include_handles_short_nonces() -> googletest::Result<()> {
        let nonces: &[&[u8]] = &[b"a", b"abcd", b"\x00\x00\x00\x01a", b"b"];
        let (verifier, mut contributions) = setup_with_nonces(nonces)?;
        let c_b = contributions.pop().unwrap();
        let c_prefixed_a = contributions.pop().unwrap();
        let c_abcd = contributions.pop().unwrap();
        let c_a = contributions.pop().unwrap();

        let mut state_1 = VerifierState::default();
        verifier.verify_and_include(c_a, &mut state_1)?;
        verifier.verify_and_include(c_abcd, &mut state_1)?;
        verify_eq!(state_1.0.as_ref().unwrap().nonce_bounds, (b"a".to_vec(), b"abcd".to_vec()))?;

        // A prefixed nonce with suffix "a" collides with the short nonce "a".
        verify_that!(
            verifier.verify_and_include(c_prefixed_a, &mut state_1),
            status_is(status::StatusErrorCode::FAILED_PRECONDITION)
                .with_message(contains_substring("already processed."))
        )?;

        let mut state_2 = VerifierState::default();
        verifier.verify_and_include(c_b, &mut state_2)?;
        let merged = verifier.merge_states(state_1, state_2)?;
        verify_eq!(merged.0.as_ref().unwrap().nonce_bounds, (b"a".to_vec(), b"b".to_vec()))
    }

    #[gtest]
    fn verify_and_include_binds_proof_to_full_nonce() -> googletest::Result<()> {
        let (verifier, mut contributions) = setup_with_nonces(&[b"\x00\x00\x00\x00s1"])?;
        let mut contribution = contributions.pop().unwrap();
        contribution.nonce = b"\x00\x00\x00\x01s1".to_vec();

        let mut state = VerifierState::default();
        verify_that!(
            verifier.verify_and_include(contribution, &mut state),
            status_is(status::StatusErrorCode::PERMISSION_DENIED)
        )
    }

    #[gtest]
    fn verify_and_include_rejects_empty_and_non_ntt_ciphertext() -> googletest::Result<()> {
        let setup = setup()?;
        let mut state = VerifierState::default();

        // Empty partial decryption ciphertext with empty proof fails without mutating state.
        let mut empty_contribution = setup.decryption_request_contribution.clone();
        empty_contribution.partial_dec_ciphertext.0.clear();
        empty_contribution.proof.0.clear();
        verify_that!(
            setup.verifier.verify_and_include(empty_contribution, &mut state),
            status_is(status::StatusErrorCode::INVALID_ARGUMENT)
        )?;
        verify_true!(state.0.is_none())?;

        // Non-NTT partial decryption ciphertext fails without mutating state.
        let mut ct_proto = setup
            .decryption_request_contribution
            .partial_dec_ciphertext
            .to_proto(setup.verifier.vahe())?;
        ct_proto.poly_mut().get_mut(0).unwrap().set_is_ntt(false);
        let non_ntt_ct = <ShellVahe as AheBase>::PartialDecCiphertext::from_proto(
            ct_proto,
            setup.verifier.vahe(),
        )?;
        let non_ntt_contribution = DecryptionRequestContribution {
            partial_dec_ciphertext: non_ntt_ct,
            proof: setup.decryption_request_contribution.proof.clone(),
            nonce: setup.decryption_request_contribution.nonce.clone(),
        };
        verify_that!(
            setup.verifier.verify_and_include(non_ntt_contribution, &mut state),
            status_is(status::StatusErrorCode::INVALID_ARGUMENT)
        )?;
        verify_true!(state.0.is_none())
    }

    #[gtest]
    fn verify_and_include_preserves_nonce_bounds_on_mismatched_poly_count() -> googletest::Result<()>
    {
        use prng_traits::SecurePrng;
        use single_thread_hkdf::SingleThreadHkdfPrng;
        use vahe_traits::VerifiableEncrypt;

        let vahe = Rc::new(ShellVahe::new(create_shell_ahe_config(1)?, CONTEXT_STRING)?);
        let verifier = DefaultVerifier { vahe: Rc::clone(&vahe), expected_plaintext_len: None };
        let decryptor = SingleDecryptor::new_with_randomly_generated_seed(Rc::clone(&vahe))?;
        let mut decryptor_state = DecryptorState::default();
        let public_key = decryptor.create_public_key(&mut decryptor_state)?;

        let seed = SingleThreadHkdfPrng::generate_seed()?;
        let mut prng = SingleThreadHkdfPrng::create(&seed)?;

        let nonce1 = b"\x00\x00\x00\x01a1";
        let (ct1, proof1) =
            vahe.verifiable_encrypt(&vec![1i64; 8], &public_key, nonce1, &mut prng)?;
        let contrib1 = DecryptionRequestContribution {
            partial_dec_ciphertext: ct1.component_a,
            proof: proof1,
            nonce: nonce1.to_vec(),
        };

        // Valid 2-polynomial ciphertext with valid 2-element proof for a later nonce.
        let nonce2 = b"\x00\x00\x00\x01a2";
        let (ct2, proof2) =
            vahe.verifiable_encrypt(&vec![1i64; 5000], &public_key, nonce2, &mut prng)?;
        let contrib2 = DecryptionRequestContribution {
            partial_dec_ciphertext: ct2.component_a,
            proof: proof2,
            nonce: nonce2.to_vec(),
        };

        let mut state = VerifierState::default();
        verifier.verify_and_include(contrib1, &mut state)?;
        verify_eq!(state.0.as_ref().unwrap().nonce_bounds, (b"a1".to_vec(), b"a1".to_vec()))?;

        verify_that!(
            verifier.verify_and_include(contrib2, &mut state),
            status_is(status::StatusErrorCode::INVALID_ARGUMENT)
        )?;
        // Nonce bounds must remain unchanged when ciphertext addition fails.
        verify_eq!(state.0.as_ref().unwrap().nonce_bounds, (b"a1".to_vec(), b"a1".to_vec()))
    }

    #[gtest]
    fn verify_and_include_rejects_mismatched_first_contribution_when_expected_len_set(
    ) -> googletest::Result<()> {
        use prng_traits::SecurePrng;
        use single_thread_hkdf::SingleThreadHkdfPrng;
        use vahe_traits::VerifiableEncrypt;

        let vahe = Rc::new(ShellVahe::new(create_shell_ahe_config(1)?, CONTEXT_STRING)?);
        let verifier =
            DefaultVerifier { vahe: Rc::clone(&vahe), expected_plaintext_len: Some(4096) };
        let decryptor = SingleDecryptor::new_with_randomly_generated_seed(Rc::clone(&vahe))?;
        let mut decryptor_state = DecryptorState::default();
        let public_key = decryptor.create_public_key(&mut decryptor_state)?;

        let seed = SingleThreadHkdfPrng::generate_seed()?;
        let mut prng = SingleThreadHkdfPrng::create(&seed)?;

        // Valid 2-polynomial ciphertext with valid proof when verifier expects 1 polynomial.
        let nonce = b"\x00\x00\x00\x01a1";
        let (ct_two_poly, proof_two_poly) =
            vahe.verifiable_encrypt(&vec![1i64; 5000], &public_key, nonce, &mut prng)?;
        let contrib = DecryptionRequestContribution {
            partial_dec_ciphertext: ct_two_poly.component_a,
            proof: proof_two_poly,
            nonce: nonce.to_vec(),
        };

        let mut state = VerifierState::default();
        verify_that!(
            verifier.verify_and_include(contrib, &mut state),
            status_is(status::StatusErrorCode::INVALID_ARGUMENT)
        )?;
        verify_true!(state.0.is_none())
    }

    #[gtest]
    fn from_proto_merge_and_create_request_reject_malformed_states() -> googletest::Result<()> {
        let setup = setup()?;
        let mut valid_state = VerifierState::default();
        setup
            .verifier
            .verify_and_include(setup.decryption_request_contribution.clone(), &mut valid_state)?;
        let valid_proto = valid_state.to_proto(&setup.verifier)?;

        // from_proto rejects empty and non-NTT partial_dec_ciphertext_sum.
        let mut empty_proto = valid_proto.clone();
        empty_proto.partial_dec_ciphertext_sum_mut().poly_mut().clear();
        verify_that!(
            VerifierState::from_proto(empty_proto, &setup.verifier),
            err(status_is(status::StatusErrorCode::INVALID_ARGUMENT))
        )?;

        let mut non_ntt_proto = valid_proto.clone();
        non_ntt_proto
            .partial_dec_ciphertext_sum_mut()
            .poly_mut()
            .get_mut(0)
            .unwrap()
            .set_is_ntt(false);
        verify_that!(
            VerifierState::from_proto(non_ntt_proto, &setup.verifier),
            err(status_is(status::StatusErrorCode::INVALID_ARGUMENT))
        )?;

        // Single-sided merge_states and create_partial_decryption_request reject non-NTT and
        // wrong-poly-count states.
        let mut bad_ct_proto = valid_proto.partial_dec_ciphertext_sum().to_owned();
        bad_ct_proto.poly_mut().get_mut(0).unwrap().set_is_ntt(false);
        let non_ntt_ct = <ShellVahe as AheBase>::PartialDecCiphertext::from_proto(
            bad_ct_proto,
            setup.verifier.vahe(),
        )?;
        let non_ntt_state = VerifierState(Some(NonemptyVerifierState {
            partial_dec_ciphertext_sum: non_ntt_ct,
            nonce_bounds: (b"a1".to_vec(), b"a1".to_vec()),
        }));
        verify_that!(
            setup.verifier.merge_states(non_ntt_state.clone(), VerifierState::default()),
            err(status_is(status::StatusErrorCode::INVALID_ARGUMENT))
        )?;
        verify_that!(
            setup.verifier.merge_states(VerifierState::default(), non_ntt_state.clone()),
            err(status_is(status::StatusErrorCode::INVALID_ARGUMENT))
        )?;
        verify_that!(
            setup.verifier.create_partial_decryption_request(non_ntt_state),
            err(status_is(status::StatusErrorCode::INVALID_ARGUMENT))
        )?;

        // Wrong polynomial count (2 polys when verifier expects 1 poly) is rejected on merge and
        // create_partial_decryption_request.
        let mut extra_ct_proto = valid_proto.partial_dec_ciphertext_sum().to_owned();
        let first_poly = extra_ct_proto.poly().get(0).unwrap().to_owned();
        extra_ct_proto.poly_mut().push(first_poly);
        let extra_ct = <ShellVahe as AheBase>::PartialDecCiphertext::from_proto(
            extra_ct_proto,
            setup.verifier.vahe(),
        )?;
        let extra_state = VerifierState(Some(NonemptyVerifierState {
            partial_dec_ciphertext_sum: extra_ct,
            nonce_bounds: (b"a1".to_vec(), b"a1".to_vec()),
        }));
        verify_that!(
            setup.verifier.merge_states(extra_state.clone(), VerifierState::default()),
            err(status_is(status::StatusErrorCode::INVALID_ARGUMENT))
        )?;
        verify_that!(
            setup.verifier.create_partial_decryption_request(extra_state),
            err(status_is(status::StatusErrorCode::INVALID_ARGUMENT))
        )
    }
}
