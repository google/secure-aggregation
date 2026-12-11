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

use aggregation_config::AggregationConfig;
use ahe_traits::{AheKeygen, PartialDec};
use kahe_traits::KaheBase;
use messages::{
    DecryptorPublicKey, KeyContribution, PartialDecryptionRequest, PartialDecryptionResponse,
    RecoveryRequest, RecoveryResponse, SetupContribution, VerifyKeyContributionsRequest,
};
use messages_rust_proto::DecryptorState as DecryptorStateProto;
use prng_traits::SecurePrng;
use proto_serialization_traits::{FromProto, ToProto};
use protobuf::{prelude::*, AsView};
use shell_ciphertexts_rust_proto::{ShellAhePublicKeyShare, ShellAheSecretKeyShare};
use shell_kahe::ShellKahe;
use status::StatusError;
use std::cell::RefCell;
use std::collections::HashSet;
use std::rc::Rc;
use vahe_traits::{HasVahe, KeyGenVerify, VaheBase, VerifiableKeyGen};

/// Implementation of Decryptor directly exposing VAHE types.
///
/// This struct supports multi-decryptor committee mode via inherent methods
/// (`create_setup_contribution`, `handle_partial_decryption_request`,
/// `verify_and_aggregate_key_contributions`, `handle_recovery_request`).
pub struct Decryptor<Vahe: VaheBase> {
    pub vahe: Rc<Vahe>,
    pub prng: RefCell<Vahe::Rng>,
}

impl<Vahe: VaheBase> HasVahe for Decryptor<Vahe> {
    type Vahe = Vahe;
    fn vahe(&self) -> &Self::Vahe {
        &self.vahe
    }
}

impl<Vahe: VaheBase> Decryptor<Vahe> {
    pub fn new_with_randomly_generated_seed(vahe: Rc<Vahe>) -> Result<Self, status::StatusError> {
        let seed = Vahe::Rng::generate_seed()?;
        let prng = RefCell::new(Vahe::Rng::create(&seed)?);
        Ok(Self { vahe, prng })
    }
}

pub struct DecryptorState<Vahe: VaheBase> {
    pub sk_share: Option<Vahe::SecretKeyShare>,
    pub kahe: Option<Rc<ShellKahe>>,
    pub aggregation_config: Option<AggregationConfig>,
}

impl<Vahe: VaheBase> Default for DecryptorState<Vahe> {
    fn default() -> Self {
        Self { sk_share: None, kahe: None, aggregation_config: None }
    }
}

impl<'a, C, Vahe> ToProto<&'a C> for DecryptorState<Vahe>
where
    C: HasVahe<Vahe = Vahe>,
    Vahe: VaheBase + 'a,
    Vahe::SecretKeyShare: ToProto<&'a Vahe, Proto = ShellAheSecretKeyShare>,
{
    type Proto = DecryptorStateProto;

    fn to_proto(&self, context: &'a C) -> Result<Self::Proto, StatusError> {
        let mut proto = DecryptorStateProto::new();
        if let Some(sk) = &self.sk_share {
            proto.set_sk_share(sk.to_proto(context.vahe())?);
        }
        if let Some(config) = &self.aggregation_config {
            proto.set_aggregation_config(config.to_proto(())?);
        }
        Ok(proto)
    }
}

impl<'a, C, Vahe> FromProto<&'a C> for DecryptorState<Vahe>
where
    C: HasVahe<Vahe = Vahe>,
    Vahe: VaheBase + 'a,
    Vahe::SecretKeyShare: FromProto<&'a Vahe, Proto = ShellAheSecretKeyShare>,
{
    type Proto = DecryptorStateProto;

    fn from_proto(
        proto: impl AsView<Proxied = Self::Proto>,
        context: &'a C,
    ) -> Result<Self, StatusError> {
        let proto = proto.as_view();
        let sk_share = if proto.has_sk_share() {
            Some(Vahe::SecretKeyShare::from_proto(proto.sk_share(), context.vahe())?)
        } else {
            None
        };
        let aggregation_config = if proto.has_aggregation_config() {
            Some(AggregationConfig::from_proto(proto.aggregation_config(), ())?)
        } else {
            None
        };
        let kahe = if let Some(config) = &aggregation_config {
            use shell_parameters::create_shell_configs;
            let (kahe_config, _) = create_shell_configs(config)?;
            Some(Rc::new(ShellKahe::new(kahe_config, &config.key_id)?))
        } else {
            None
        };
        Ok(DecryptorState { sk_share, kahe, aggregation_config })
    }
}

impl<Vahe> Decryptor<Vahe>
where
    Vahe: VaheBase + VerifiableKeyGen + KeyGenVerify + PartialDec + AheKeygen,
{
    /// Creates a public key share, a ZK proof of knowledge of the secret key,
    /// and encrypted shares of the randomness used for key generation.
    ///
    /// The randomness shares are encrypted for other committee members.
    pub fn create_setup_contribution(
        &self,
        decryptor_state: &mut DecryptorState<Vahe>,
    ) -> Result<SetupContribution<Vahe>, StatusError> {
        let (sk_share, pk_share, key_gen_proof) =
            self.vahe.verifiable_key_gen(&mut self.prng.borrow_mut())?;

        decryptor_state.sk_share = Some(sk_share);

        Ok(SetupContribution {
            key_contribution: KeyContribution {
                public_key_share: pk_share,
                proof: Some(key_gen_proof),
            },
            dp_setup: None,
            encrypted_randomness_shares: None,
        })
    }

    /// Verifies the ZK proofs of knowledge of the secret key for all public key
    /// shares, and returns the aggregated public key. Calling code should sign
    /// the aggregated public key for the aggregation.
    ///
    /// Note: This method fails if any single contribution has an invalid proof,
    /// aborting the entire key generation. This is acceptable because the
    /// protocol does not guarantee output delivery against malicious decryptors
    /// or a malicious coordinator — a malicious participant could equally cause
    /// failure by refusing to provide partial decryptions and secret-sharing an
    /// invalid state in the setup contribution.
    pub fn verify_and_aggregate_key_contributions(
        &self,
        request: VerifyKeyContributionsRequest<Vahe>,
    ) -> Result<DecryptorPublicKey<Vahe>, StatusError>
    where
        for<'a> Vahe::PublicKeyShare: ToProto<&'a Vahe, Proto = ShellAhePublicKeyShare>,
    {
        if request.key_contributions.is_empty() {
            return Err(status::invalid_argument("key_contributions list is empty"));
        }

        // Verify all proofs and ensure each public key share is in canonical NTT form and unique.
        let mut seen_shares: HashSet<Vec<u8>> =
            HashSet::with_capacity(request.key_contributions.len());
        for key_contribution in &request.key_contributions {
            let proof = key_contribution.proof.as_ref().ok_or_else(|| {
                status::invalid_argument(
                    "Missing key generation proof in VerifyKeyContributionsRequest",
                )
            })?;
            let share_proto = key_contribution.public_key_share.to_proto(&*self.vahe)?;
            if !share_proto.poly().is_ntt() {
                return Err(status::invalid_argument("public_key_share must be in NTT form"));
            }
            let share_bytes = share_proto.serialize().map_err(|e| {
                status::internal(&format!("Failed to serialize public_key_share: {e}"))
            })?;
            if !seen_shares.insert(share_bytes) {
                return Err(status::invalid_argument(
                    "Duplicate public_key_share in VerifyKeyContributionsRequest",
                ));
            }
            self.vahe.verify_key_gen(proof, &key_contribution.public_key_share)?;
        }

        // Aggregate all public key shares into the final public key.
        let public_key_shares: Vec<_> =
            request.key_contributions.iter().map(|kc| &kc.public_key_share).collect();

        self.vahe.aggregate_public_key_shares(public_key_shares.into_iter())
    }

    /// Handles a partial decryption request received from the Server. Returns a
    /// partial decryption to the Server.
    pub fn handle_partial_decryption_request<Kahe: KaheBase>(
        &self,
        partial_decryption_request: PartialDecryptionRequest<Vahe>,
        _kahe: Option<&Kahe>,
        decryptor_state: &mut DecryptorState<Vahe>,
    ) -> Result<PartialDecryptionResponse<Kahe, Vahe>, StatusError> {
        let sk_share = decryptor_state.sk_share.as_ref().ok_or_else(|| {
            status::failed_precondition("decryptor_state does not contain a secret key share")
        })?;
        // `borrow_mut()` will not panic here because `self.prng` is not
        // borrowed anywhere else in this call.
        let pd = self.vahe.partial_decrypt(
            &partial_decryption_request.partial_dec_ciphertext,
            sk_share,
            &mut self.prng.borrow_mut(),
        )?;
        Ok(PartialDecryptionResponse { partial_decryption: pd, dp_ciphertext_contribution: None })
    }

    /// Handles a request to decrypt shares of dropped decryptors.
    ///
    /// The decryptor should verify they are not being asked to decrypt more than
    /// the allowed threshold of shares.
    pub fn handle_recovery_request(
        &self,
        _recovery_request: RecoveryRequest,
        _decryptor_state: &mut DecryptorState<Vahe>,
    ) -> Result<RecoveryResponse, StatusError> {
        // Secret sharing / dropout recovery is not yet implemented.
        Err(status::unimplemented("Dropout recovery is not yet implemented"))
    }
}

#[cfg(test)]
mod tests {
    use crate::{Decryptor, DecryptorState};
    use ahe_traits::AheBase;
    use googletest::{gtest, verify_true};
    use proto_serialization_traits::{FromProto, ToProto};
    use shell_parameters::create_shell_ahe_config;
    use shell_vahe::ShellVahe;
    use std::rc::Rc;

    const CONTEXT_STRING: &[u8] = b"testing_context_string";

    #[gtest]
    fn decryptor_state_serialization_roundtrip() -> googletest::Result<()> {
        let vahe = Rc::new(ShellVahe::new(create_shell_ahe_config(1)?, CONTEXT_STRING)?);
        let decryptor = Decryptor::new_with_randomly_generated_seed(vahe)?;
        let mut decryptor_state = DecryptorState::default();

        // Check empty state serialization.
        let decryptor_state_proto = decryptor_state.to_proto(&decryptor)?;
        let decryptor_state_roundtrip =
            DecryptorState::from_proto(decryptor_state_proto, &decryptor)?;
        verify_true!(decryptor_state_roundtrip.sk_share.is_none())?;

        // Check populated state serialization.
        decryptor.create_setup_contribution(&mut decryptor_state)?;
        verify_true!(decryptor_state.sk_share.is_some())?;
        let decryptor_state_proto = decryptor_state.to_proto(&decryptor)?;
        let decryptor_state_roundtrip =
            DecryptorState::from_proto(decryptor_state_proto, &decryptor)?;
        verify_true!(decryptor_state_roundtrip.sk_share.is_some())?;

        Ok(())
    }

    #[gtest]
    fn decryptor_state_with_config_roundtrip() -> googletest::Result<()> {
        use kahe_traits::KaheBase;
        use shell_kahe::ShellKahe;
        use shell_parameters::create_shell_kahe_config;
        use testing_utils::generate_aggregation_config;

        let vahe = Rc::new(ShellVahe::new(create_shell_ahe_config(1)?, CONTEXT_STRING)?);
        let decryptor = Decryptor::new_with_randomly_generated_seed(vahe)?;

        let config = generate_aggregation_config("default".to_string(), 16, 10, 1, 1);
        let kahe_config = create_shell_kahe_config(&config)?;
        let kahe = Rc::new(ShellKahe::new(kahe_config, &config.key_id)?);

        let mut decryptor_state = DecryptorState::default();
        decryptor.create_setup_contribution(&mut decryptor_state)?;
        decryptor_state.kahe = Some(kahe);
        decryptor_state.aggregation_config = Some(config);

        verify_true!(decryptor_state.kahe.is_some())?;
        verify_true!(decryptor_state.aggregation_config.is_some())?;

        let decryptor_state_proto = decryptor_state.to_proto(&decryptor)?;
        let decryptor_state_roundtrip =
            DecryptorState::from_proto(decryptor_state_proto, &decryptor)?;

        verify_true!(decryptor_state_roundtrip.sk_share.is_some())?;
        verify_true!(decryptor_state_roundtrip.kahe.is_some())?;
        verify_true!(decryptor_state_roundtrip.aggregation_config.is_some())?;

        Ok(())
    }

    // --- Multi-decryptor tests ---

    #[gtest]
    fn create_setup_contribution_generates_key_share_and_proof() -> googletest::Result<()> {
        let vahe = Rc::new(ShellVahe::new(create_shell_ahe_config(1)?, CONTEXT_STRING)?);
        let decryptor = Decryptor::new_with_randomly_generated_seed(vahe)?;
        let mut state = DecryptorState::default();

        let contribution = decryptor.create_setup_contribution(&mut state)?;

        verify_true!(contribution.key_contribution.proof.is_some())?;
        verify_true!(state.sk_share.is_some())?;
        verify_true!(contribution.encrypted_randomness_shares.is_none())?;
        verify_true!(contribution.dp_setup.is_none())?;

        Ok(())
    }

    #[gtest]
    fn verify_and_aggregate_key_contributions_succeeds() -> googletest::Result<()> {
        use messages::VerifyKeyContributionsRequest;

        let vahe = Rc::new(ShellVahe::new(create_shell_ahe_config(1)?, CONTEXT_STRING)?);
        let decryptor1 = Decryptor::new_with_randomly_generated_seed(vahe.clone())?;
        let decryptor2 = Decryptor::new_with_randomly_generated_seed(vahe.clone())?;

        let mut state1 = DecryptorState::default();
        let mut state2 = DecryptorState::default();
        let contribution1 = decryptor1.create_setup_contribution(&mut state1)?;
        let contribution2 = decryptor2.create_setup_contribution(&mut state2)?;

        let request = VerifyKeyContributionsRequest {
            key_contributions: vec![contribution1.key_contribution, contribution2.key_contribution],
            aggregation_config: None,
        };
        let result = decryptor1.verify_and_aggregate_key_contributions(request);
        verify_true!(result.is_ok())?;

        Ok(())
    }

    #[gtest]
    fn verify_key_contributions_fails_with_missing_proof() -> googletest::Result<()> {
        use messages::VerifyKeyContributionsRequest;

        let vahe = Rc::new(ShellVahe::new(create_shell_ahe_config(1)?, CONTEXT_STRING)?);
        let decryptor = Decryptor::new_with_randomly_generated_seed(vahe.clone())?;

        let mut state = DecryptorState::default();
        let mut contribution = decryptor.create_setup_contribution(&mut state)?;
        contribution.key_contribution.proof = None;

        let request = VerifyKeyContributionsRequest {
            key_contributions: vec![contribution.key_contribution],
            aggregation_config: None,
        };
        let result = decryptor.verify_and_aggregate_key_contributions(request);
        verify_true!(result.is_err())?;

        Ok(())
    }

    #[gtest]
    fn verify_key_contributions_fails_with_empty_list() -> googletest::Result<()> {
        use messages::VerifyKeyContributionsRequest;

        let vahe = Rc::new(ShellVahe::new(create_shell_ahe_config(1)?, CONTEXT_STRING)?);
        let decryptor = Decryptor::new_with_randomly_generated_seed(vahe)?;

        let request =
            VerifyKeyContributionsRequest { key_contributions: vec![], aggregation_config: None };
        let result = decryptor.verify_and_aggregate_key_contributions(request);
        verify_true!(result.is_err())?;

        Ok(())
    }

    #[gtest]
    fn verify_and_aggregate_key_contributions_rejects_duplicate_share() -> googletest::Result<()> {
        use messages::{KeyContribution, VerifyKeyContributionsRequest};
        use status::StatusErrorCode;

        let vahe = Rc::new(ShellVahe::new(create_shell_ahe_config(1)?, CONTEXT_STRING)?);
        let decryptor = Decryptor::new_with_randomly_generated_seed(vahe)?;
        let mut state = DecryptorState::default();
        let contribution = decryptor.create_setup_contribution(&mut state)?;

        let duplicate = KeyContribution {
            public_key_share: contribution.key_contribution.public_key_share.clone(),
            proof: contribution.key_contribution.proof.clone(),
        };
        let request = VerifyKeyContributionsRequest {
            key_contributions: vec![contribution.key_contribution, duplicate],
            aggregation_config: None,
        };
        let result = decryptor.verify_and_aggregate_key_contributions(request);
        verify_true!(matches!(
            result.map_err(|e| e.code()),
            Err(StatusErrorCode::INVALID_ARGUMENT)
        ))?;

        Ok(())
    }

    #[gtest]
    fn verify_and_aggregate_key_contributions_rejects_duplicate_among_distinct_shares(
    ) -> googletest::Result<()> {
        use messages::{KeyContribution, VerifyKeyContributionsRequest};
        use status::StatusErrorCode;

        let vahe = Rc::new(ShellVahe::new(create_shell_ahe_config(1)?, CONTEXT_STRING)?);
        let decryptor1 = Decryptor::new_with_randomly_generated_seed(vahe.clone())?;
        let decryptor2 = Decryptor::new_with_randomly_generated_seed(vahe)?;

        let mut state1 = DecryptorState::default();
        let mut state2 = DecryptorState::default();
        let contribution1 = decryptor1.create_setup_contribution(&mut state1)?;
        let contribution2 = decryptor2.create_setup_contribution(&mut state2)?;

        let duplicate1 = KeyContribution {
            public_key_share: contribution1.key_contribution.public_key_share.clone(),
            proof: contribution1.key_contribution.proof.clone(),
        };
        let request = VerifyKeyContributionsRequest {
            key_contributions: vec![
                contribution1.key_contribution,
                contribution2.key_contribution,
                duplicate1,
            ],
            aggregation_config: None,
        };
        let result = decryptor1.verify_and_aggregate_key_contributions(request);
        verify_true!(matches!(
            result.map_err(|e| e.code()),
            Err(StatusErrorCode::INVALID_ARGUMENT)
        ))?;

        Ok(())
    }

    #[gtest]
    fn verify_and_aggregate_key_contributions_rejects_non_ntt_share() -> googletest::Result<()> {
        use messages::{KeyContribution, VerifyKeyContributionsRequest};
        use status::StatusErrorCode;

        let vahe = Rc::new(ShellVahe::new(create_shell_ahe_config(1)?, CONTEXT_STRING)?);
        let decryptor = Decryptor::new_with_randomly_generated_seed(vahe.clone())?;
        let mut state = DecryptorState::default();
        let contribution = decryptor.create_setup_contribution(&mut state)?;

        let mut share_proto =
            contribution.key_contribution.public_key_share.to_proto(vahe.as_ref())?;
        share_proto.poly_mut().set_is_ntt(false);
        let non_ntt_share =
            <ShellVahe as AheBase>::PublicKeyShare::from_proto(share_proto, vahe.as_ref())?;

        let request = VerifyKeyContributionsRequest {
            key_contributions: vec![KeyContribution {
                public_key_share: non_ntt_share,
                proof: contribution.key_contribution.proof,
            }],
            aggregation_config: None,
        };
        let result = decryptor.verify_and_aggregate_key_contributions(request);
        verify_true!(matches!(
            result.map_err(|e| e.code()),
            Err(StatusErrorCode::INVALID_ARGUMENT)
        ))?;

        Ok(())
    }

    #[gtest]
    fn verify_and_aggregate_key_contributions_distinct_shares_decrypt() -> googletest::Result<()> {
        use messages::{
            PartialDecryptionRequest, PartialDecryptionResponse, VerifyKeyContributionsRequest,
        };
        use prng_traits::SecurePrng;
        use shell_kahe::ShellKahe;
        use single_thread_hkdf::SingleThreadHkdfPrng;
        use vahe_traits::{Recover, VerifiableEncrypt};

        let vahe = Rc::new(ShellVahe::new(create_shell_ahe_config(1)?, CONTEXT_STRING)?);
        let decryptor1 = Decryptor::new_with_randomly_generated_seed(vahe.clone())?;
        let decryptor2 = Decryptor::new_with_randomly_generated_seed(vahe.clone())?;

        let mut state1 = DecryptorState::default();
        let mut state2 = DecryptorState::default();
        let contribution1 = decryptor1.create_setup_contribution(&mut state1)?;
        let contribution2 = decryptor2.create_setup_contribution(&mut state2)?;

        let request = VerifyKeyContributionsRequest {
            key_contributions: vec![contribution1.key_contribution, contribution2.key_contribution],
            aggregation_config: None,
        };
        let public_key = decryptor1.verify_and_aggregate_key_contributions(request)?;

        let seed = SingleThreadHkdfPrng::generate_seed()?;
        let mut prng = SingleThreadHkdfPrng::create(&seed)?;
        let plaintext = vec![42i64, 7, 13, 99, 1, 2, 3, 4];
        let nonce = b"0123456789ABCDEF";
        let (ciphertext, _proof) =
            vahe.verifiable_encrypt(&plaintext, &public_key, nonce, &mut prng)?;
        let partial_dec_ciphertext = vahe.get_partial_dec_ciphertext(&ciphertext)?;

        let pd_request =
            PartialDecryptionRequest { partial_dec_ciphertext, aggregation_config: None };
        let pd1: PartialDecryptionResponse<ShellKahe, ShellVahe> =
            decryptor1.handle_partial_decryption_request(pd_request.clone(), None, &mut state1)?;
        let pd2: PartialDecryptionResponse<ShellKahe, ShellVahe> =
            decryptor2.handle_partial_decryption_request(pd_request, None, &mut state2)?;

        let mut pd_sum = pd1.partial_decryption;
        vahe.add_partial_decryptions_in_place(&pd2.partial_decryption, &mut pd_sum)?;

        let recover_ciphertext = vahe.get_recover_ciphertext(&ciphertext)?;
        let recovered = vahe.recover(&pd_sum, &recover_ciphertext, Some(plaintext.len()))?;
        verify_true!(recovered == plaintext)?;

        Ok(())
    }

    #[gtest]
    fn verify_key_contributions_request_roundtrips_aggregation_config() -> googletest::Result<()> {
        use messages::VerifyKeyContributionsRequest;
        use testing_utils::generate_aggregation_config;

        let vahe = Rc::new(ShellVahe::new(create_shell_ahe_config(1)?, CONTEXT_STRING)?);
        let decryptor = Decryptor::new_with_randomly_generated_seed(vahe)?;
        let mut state = DecryptorState::default();
        let contribution = decryptor.create_setup_contribution(&mut state)?;
        let config = generate_aggregation_config("default".to_string(), 16, 10, 1, 1);

        let request = VerifyKeyContributionsRequest {
            key_contributions: vec![contribution.key_contribution],
            aggregation_config: Some(config.clone()),
        };
        let proto = request.to_proto(&decryptor)?;
        let roundtripped = VerifyKeyContributionsRequest::from_proto(proto, &decryptor)?;
        verify_true!(roundtripped.aggregation_config == Some(config))?;

        Ok(())
    }

    #[gtest]
    fn multi_decryptor_partial_decryption_works() -> googletest::Result<()> {
        use messages::PartialDecryptionResponse;
        use prng_traits::SecurePrng;
        use shell_kahe::ShellKahe;
        use single_thread_hkdf::SingleThreadHkdfPrng;
        use vahe_traits::{Recover, VerifiableEncrypt};

        let vahe = Rc::new(ShellVahe::new(create_shell_ahe_config(1)?, CONTEXT_STRING)?);

        let decryptor = Decryptor::new_with_randomly_generated_seed(vahe.clone())?;
        let mut state = DecryptorState::default();
        let contribution = decryptor.create_setup_contribution(&mut state)?;

        // Create a public key from the contribution.
        let public_key = vahe.aggregate_public_key_shares(std::iter::once(
            &contribution.key_contribution.public_key_share,
        ))?;

        // Create a ciphertext.
        let seed = SingleThreadHkdfPrng::generate_seed()?;
        let mut prng = SingleThreadHkdfPrng::create(&seed)?;
        let plaintext = vec![42i64; 8];
        let nonce = b"0123456789ABCDEF";
        let (ciphertext, _proof) =
            vahe.verifiable_encrypt(&plaintext, &public_key, nonce, &mut prng)?;
        let partial_dec_ciphertext = vahe.get_partial_dec_ciphertext(&ciphertext)?;

        let config =
            testing_utils::generate_aggregation_config("default".to_string(), 16, 10, 1, 1);
        let pd_request = messages::PartialDecryptionRequest {
            partial_dec_ciphertext,
            aggregation_config: Some(config),
        };

        let pd_response: PartialDecryptionResponse<ShellKahe, ShellVahe> =
            decryptor.handle_partial_decryption_request(pd_request, None, &mut state)?;
        // Carrying aggregation_config does not trigger unused KAHE setup while DP is disabled.
        verify_true!(state.kahe.is_none())?;

        // Verify we can recover from the partial decryption.
        let recover_ciphertext = vahe.get_recover_ciphertext(&ciphertext)?;
        let recovered = vahe.recover(
            &pd_response.partial_decryption,
            &recover_ciphertext,
            Some(plaintext.len()),
        )?;
        verify_true!(recovered == plaintext)?;

        Ok(())
    }
}
