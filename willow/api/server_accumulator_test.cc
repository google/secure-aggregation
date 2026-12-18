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

#include "willow/api/server_accumulator.h"

#include <memory>
#include <string>
#include <utility>

#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "ffi_utils/status_matchers.h"
#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "shell_encryption/rns/rns_serialization.pb.h"
#include "willow/api/client.h"
#include "willow/input_encoding/codec.h"
#include "willow/proto/shell/ciphertexts.pb.h"
#include "willow/proto/willow/aggregation_config.pb.h"
#include "willow/proto/willow/messages.pb.h"
#include "willow/proto/willow/server_accumulator.pb.h"
#include "willow/testing_utils/shell_testing_decryptor.h"

namespace secure_aggregation {
namespace willow {
namespace {

using ::secure_aggregation::secagg_internal::StatusIs;
using ::testing::HasSubstr;

// Fixed 4-byte timestamp prefix used for all test nonces. The value is
// arbitrary since the accumulator ignores the prefix when checking ranges.
constexpr char kTimestampPrefix[] = "\x00\x00\x00\x01";
constexpr int kTimestampPrefixSize = 4;

// Creates a nonce with the 4-byte timestamp prefix followed by the suffix.
std::string PrefixedNonce(const std::string& suffix) {
  return std::string(kTimestampPrefix, kTimestampPrefixSize) + suffix;
}

// Creates a nonce with the given 4-byte prefix followed by the suffix.
std::string PrefixedNonceWithPrefix(
    const char (&prefix)[kTimestampPrefixSize + 1], const std::string& suffix) {
  return std::string(prefix, kTimestampPrefixSize) + suffix;
}

AggregationConfigProto CreateValidConfig() {
  AggregationConfigProto config;
  VectorConfig vector_config;
  vector_config.set_length(10);
  vector_config.set_bound(100);
  (*config.mutable_vector_configs())["test_vector"] = vector_config;
  config.set_max_number_of_decryptors(1);
  config.set_max_number_of_clients(10);
  config.set_key_id("test_key");
  return config;
}

TEST(BasicServerAccumulatorTest, CreateSucceedsWithValidConfig) {
  AggregationConfigProto config = CreateValidConfig();
  auto accumulator_or = ServerAccumulator::Create(config);
  ASSERT_TRUE(accumulator_or.ok()) << accumulator_or.status();
  EXPECT_NE(*accumulator_or, nullptr);
}

TEST(BasicServerAccumulatorTest, ToSerializedStateHasCorrectConfig) {
  AggregationConfigProto config = CreateValidConfig();
  SECAGG_ASSERT_OK_AND_ASSIGN(auto accumulator,
                              ServerAccumulator::Create(config));
  auto serialized_state_or = accumulator->ToSerializedState();
  ASSERT_TRUE(serialized_state_or.ok()) << serialized_state_or.status();

  ServerAccumulatorState state;
  ASSERT_TRUE(state.ParseFromString(*serialized_state_or));
  // Check if the config matches. We serialize and deserialize to compare protos
  // easily or check fields.
  EXPECT_EQ(state.aggregation_config().key_id(), config.key_id());
  EXPECT_EQ(state.aggregation_config().max_number_of_clients(),
            config.max_number_of_clients());
}

TEST(BasicServerAccumulatorTest, CreateFromSerializedStateRoundTrip) {
  AggregationConfigProto config = CreateValidConfig();
  SECAGG_ASSERT_OK_AND_ASSIGN(auto accumulator,
                              ServerAccumulator::Create(config));
  auto serialized_state_or = accumulator->ToSerializedState();
  ASSERT_TRUE(serialized_state_or.ok()) << serialized_state_or.status();

  auto accumulator2_or =
      ServerAccumulator::CreateFromSerializedState(*serialized_state_or);
  ASSERT_TRUE(accumulator2_or.ok()) << accumulator2_or.status();
  EXPECT_NE(*accumulator2_or, nullptr);

  auto serialized_state2_or = (*accumulator2_or)->ToSerializedState();
  ASSERT_TRUE(serialized_state2_or.ok()) << serialized_state2_or.status();
  EXPECT_EQ(*serialized_state_or, *serialized_state2_or);
}

TEST(BasicServerAccumulatorTest, MergeSucceedsWithEmptyAccumulators) {
  AggregationConfigProto config = CreateValidConfig();
  SECAGG_ASSERT_OK_AND_ASSIGN(auto accumulator1,
                              ServerAccumulator::Create(config));
  SECAGG_ASSERT_OK_AND_ASSIGN(auto accumulator2,
                              ServerAccumulator::Create(config));
  SECAGG_ASSERT_OK_AND_ASSIGN([[maybe_unused]] auto serialized_1,
                              accumulator1->ToSerializedState());
  SECAGG_ASSERT_OK_AND_ASSIGN([[maybe_unused]] auto serialized_2,
                              accumulator2->ToSerializedState());

  EXPECT_TRUE(accumulator1->Merge(std::move(accumulator2)).ok());
}

TEST(BasicServerAccumulatorTest, ProcessClientMessagesWithEmptyList) {
  AggregationConfigProto config = CreateValidConfig();
  auto accumulator = *ServerAccumulator::Create(config);
  ClientMessageRange empty_list;
  EXPECT_TRUE(accumulator->ProcessClientMessages(empty_list).ok());
}

class ServerAccumulatorTest : public ::testing::Test {
 protected:
  void SetUp() override {
    config_ = CreateValidConfig();
    SECAGG_ASSERT_OK_AND_ASSIGN(accumulator_,
                                ServerAccumulator::Create(config_));
    SECAGG_ASSERT_OK_AND_ASSIGN(
        decryptor_, testing::ShellTestingDecryptor::Create(config_));
    SECAGG_ASSERT_OK_AND_ASSIGN(public_key_, decryptor_->GeneratePublicKey());
  }

  AggregationConfigProto config_;
  std::unique_ptr<ServerAccumulator> accumulator_;
  std::unique_ptr<testing::ShellTestingDecryptor> decryptor_;
  willow::ShellAhePublicKey public_key_;
};

TEST_F(ServerAccumulatorTest, ProcessSingleMessageSucceeds) {
  willow::EncodedData encoded_data = {
      {"test_vector", {0, 1, 2, 3, 4, 5, 6, 7, 8, 9}}};
  std::string nonce = PrefixedNonce("nonce1");
  SECAGG_ASSERT_OK_AND_ASSIGN(
      auto client_message,
      GenerateClientContribution(config_, encoded_data, public_key_, nonce));
  ClientMessageRange messages;
  *messages.add_client_messages() = client_message;
  messages.mutable_nonce_range()->set_start("nonce1");
  messages.mutable_nonce_range()->set_end("nonce2");

  EXPECT_TRUE(accumulator_->ProcessClientMessages(messages).ok());
  SECAGG_ASSERT_OK_AND_ASSIGN(auto serialized_state,
                              accumulator_->ToSerializedState());
  ServerAccumulatorState state;
  ASSERT_TRUE(state.ParseFromString(serialized_state));
  ASSERT_EQ(state.processed_nonce_ranges_size(), 1);
  EXPECT_EQ(state.processed_nonce_ranges_size(), state.verifier_states_size());
  EXPECT_EQ(state.processed_nonce_ranges(0).start(), "nonce1");
  EXPECT_EQ(state.processed_nonce_ranges(0).end(), "nonce2");
}

TEST_F(ServerAccumulatorTest, ProcessClientMessagesSkipsOutOfRangeMessage) {
  willow::EncodedData encoded_data = {
      {"test_vector", {0, 1, 2, 3, 4, 5, 6, 7, 8, 9}}};
  std::string nonce = PrefixedNonce("nonce1");
  SECAGG_ASSERT_OK_AND_ASSIGN(
      auto client_message,
      GenerateClientContribution(config_, encoded_data, public_key_, nonce));
  ClientMessageRange messages;
  *messages.add_client_messages() = client_message;
  messages.mutable_nonce_range()->set_start("nonce2");
  messages.mutable_nonce_range()->set_end("nonce3");

  // Out-of-range client messages are skipped rather than failing the batch.
  SECAGG_ASSERT_OK(accumulator_->ProcessClientMessages(messages));
  EXPECT_THAT(std::move(*accumulator_).Finalize(),
              StatusIs(absl::StatusCode::kFailedPrecondition,
                       HasSubstr("Must handle at least one client message")));
}

TEST_F(ServerAccumulatorTest,
       ProcessClientMessagesSkipsOutOfRangeAndKeepsValidMessages) {
  willow::EncodedData valid_data = {
      {"test_vector", {1, 2, 3, 4, 5, 6, 7, 8, 9, 10}}};
  willow::EncodedData skipped_data = {
      {"test_vector", {5, 5, 5, 5, 5, 5, 5, 5, 5, 5}}};

  SECAGG_ASSERT_OK_AND_ASSIGN(
      ClientMessage below_start_msg,
      GenerateClientContribution(config_, skipped_data, public_key_,
                                 PrefixedNonce("nonce0")));
  SECAGG_ASSERT_OK_AND_ASSIGN(
      ClientMessage in_range_msg1,
      GenerateClientContribution(config_, valid_data, public_key_,
                                 PrefixedNonce("nonce1")));
  SECAGG_ASSERT_OK_AND_ASSIGN(
      ClientMessage in_range_msg2,
      GenerateClientContribution(config_, valid_data, public_key_,
                                 PrefixedNonce("nonce2")));
  // Half-open range [nonce1, nonce3) excludes nonce3.
  SECAGG_ASSERT_OK_AND_ASSIGN(
      ClientMessage at_end_msg,
      GenerateClientContribution(config_, skipped_data, public_key_,
                                 PrefixedNonce("nonce3")));

  ClientMessageRange messages;
  *messages.add_client_messages() = below_start_msg;
  *messages.add_client_messages() = in_range_msg1;
  *messages.add_client_messages() = at_end_msg;
  *messages.add_client_messages() = in_range_msg2;
  messages.mutable_nonce_range()->set_start("nonce1");
  messages.mutable_nonce_range()->set_end("nonce3");

  SECAGG_ASSERT_OK(accumulator_->ProcessClientMessages(messages));

  SECAGG_ASSERT_OK_AND_ASSIGN(FinalizedAccumulatorResult finalized_result,
                              std::move(*accumulator_).Finalize());
  SECAGG_ASSERT_OK_AND_ASSIGN(
      std::string partial_decryption_response,
      decryptor_->GenerateSerializedPartialDecryptionResponse(
          finalized_result.decryption_request()));
  SECAGG_ASSERT_OK_AND_ASSIGN(
      std::unique_ptr<FinalResultDecryptor> final_result_decryptor,
      FinalResultDecryptor::CreateFromSerialized(
          finalized_result.final_result_decryptor_state()));
  SECAGG_ASSERT_OK_AND_ASSIGN(
      willow::EncodedData result,
      final_result_decryptor->Decrypt(partial_decryption_response));

  willow::EncodedData expected_data = {
      {"test_vector", {2, 4, 6, 8, 10, 12, 14, 16, 18, 20}}};
  EXPECT_EQ(result, expected_data);
}

TEST_F(ServerAccumulatorTest, ProcessRangeTwiceFails) {
  willow::EncodedData encoded_data = {
      {"test_vector", {0, 1, 2, 3, 4, 5, 6, 7, 8, 9}}};
  std::string nonce = PrefixedNonce("nonce1");
  SECAGG_ASSERT_OK_AND_ASSIGN(
      auto client_message,
      GenerateClientContribution(config_, encoded_data, public_key_, nonce));
  ClientMessageRange messages;
  *messages.add_client_messages() = client_message;
  messages.mutable_nonce_range()->set_start("nonce1");
  messages.mutable_nonce_range()->set_end("nonce2");

  EXPECT_TRUE(accumulator_->ProcessClientMessages(messages).ok());
  EXPECT_THAT(accumulator_->ProcessClientMessages(messages),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       HasSubstr("already processed")));
}

TEST_F(ServerAccumulatorTest, ProcessMultipleMessagesSucceeds) {
  willow::EncodedData encoded_data = {
      {"test_vector", {0, 1, 2, 3, 4, 5, 6, 7, 8, 9}}};
  SECAGG_ASSERT_OK_AND_ASSIGN(
      auto client_message1,
      GenerateClientContribution(config_, encoded_data, public_key_,
                                 PrefixedNonce("nonce1")));
  SECAGG_ASSERT_OK_AND_ASSIGN(
      auto client_message2,
      GenerateClientContribution(config_, encoded_data, public_key_,
                                 PrefixedNonce("nonce2")));

  ClientMessageRange messages;
  *messages.add_client_messages() = client_message1;
  *messages.add_client_messages() = client_message2;
  messages.mutable_nonce_range()->set_start("nonce1");
  messages.mutable_nonce_range()->set_end("nonce3");

  EXPECT_TRUE(accumulator_->ProcessClientMessages(messages).ok());

  SECAGG_ASSERT_OK_AND_ASSIGN(auto serialized_state,
                              accumulator_->ToSerializedState());
  ServerAccumulatorState state;
  ASSERT_TRUE(state.ParseFromString(serialized_state));
  ASSERT_EQ(state.processed_nonce_ranges_size(), 1);
  EXPECT_EQ(state.processed_nonce_ranges_size(), state.verifier_states_size());
  EXPECT_EQ(state.processed_nonce_ranges(0).start(), "nonce1");
  EXPECT_EQ(state.processed_nonce_ranges(0).end(), "nonce3");
}

TEST_F(ServerAccumulatorTest, ProcessClientMessagesIgnoresInvalidMessage) {
  willow::EncodedData encoded_data = {
      {"test_vector", {0, 1, 2, 3, 4, 5, 6, 7, 8, 9}}};
  SECAGG_ASSERT_OK_AND_ASSIGN(
      auto client_message1,
      GenerateClientContribution(config_, encoded_data, public_key_,
                                 PrefixedNonce("nonce1")));

  // Use a valid message for nonce1, but change nonce to nonce2.
  // This invalidates the proof which is bound to the nonce.
  auto client_message2 = client_message1;
  client_message2.set_nonce(PrefixedNonce("nonce2"));

  ClientMessageRange messages;
  *messages.add_client_messages() = client_message1;
  *messages.add_client_messages() = client_message2;
  messages.mutable_nonce_range()->set_start("nonce1");
  messages.mutable_nonce_range()->set_end("nonce3");

  EXPECT_TRUE(accumulator_->ProcessClientMessages(messages).ok());

  // We expect the range to be processed despite the invalid message.
  SECAGG_ASSERT_OK_AND_ASSIGN(auto serialized_state,
                              accumulator_->ToSerializedState());
  ServerAccumulatorState state;
  ASSERT_TRUE(state.ParseFromString(serialized_state));
  ASSERT_EQ(state.processed_nonce_ranges_size(), 1);
  EXPECT_EQ(state.processed_nonce_ranges_size(), state.verifier_states_size());
  EXPECT_EQ(state.processed_nonce_ranges(0).start(), "nonce1");
  EXPECT_EQ(state.processed_nonce_ranges(0).end(), "nonce3");
}

TEST_F(ServerAccumulatorTest,
       ProcessClientMessagesIgnoresMalformedKaheCiphertext) {
  willow::EncodedData encoded_data = {
      {"test_vector", {0, 1, 2, 3, 4, 5, 6, 7, 8, 9}}};
  SECAGG_ASSERT_OK_AND_ASSIGN(
      ClientMessage honest_message,
      GenerateClientContribution(config_, encoded_data, public_key_,
                                 PrefixedNonce("nonce2")));

  // Construct a message with an unparseable KAHE polynomial before the honest
  // message to ensure a single malformed proto does not abort the batch.
  ClientMessage malformed_message;
  malformed_message.set_nonce(PrefixedNonce("nonce1"));
  malformed_message.mutable_kahe_ciphertext()->add_poly();

  ClientMessageRange messages;
  *messages.add_client_messages() = malformed_message;
  *messages.add_client_messages() = honest_message;
  messages.mutable_nonce_range()->set_start("nonce1");
  messages.mutable_nonce_range()->set_end("nonce3");

  SECAGG_ASSERT_OK(accumulator_->ProcessClientMessages(messages));

  SECAGG_ASSERT_OK_AND_ASSIGN(FinalizedAccumulatorResult finalized_result,
                              std::move(*accumulator_).Finalize());
  SECAGG_ASSERT_OK_AND_ASSIGN(
      std::string partial_decryption_response,
      decryptor_->GenerateSerializedPartialDecryptionResponse(
          finalized_result.decryption_request()));
  SECAGG_ASSERT_OK_AND_ASSIGN(
      std::unique_ptr<FinalResultDecryptor> final_result_decryptor,
      FinalResultDecryptor::CreateFromSerialized(
          finalized_result.final_result_decryptor_state()));
  SECAGG_ASSERT_OK_AND_ASSIGN(
      willow::EncodedData result,
      final_result_decryptor->Decrypt(partial_decryption_response));
  EXPECT_EQ(result, encoded_data);
}

TEST_F(ServerAccumulatorTest,
       ProcessClientMessagesIgnoresMalformedAheCiphertext) {
  willow::EncodedData encoded_data = {
      {"test_vector", {0, 1, 2, 3, 4, 5, 6, 7, 8, 9}}};
  SECAGG_ASSERT_OK_AND_ASSIGN(
      ClientMessage honest_message,
      GenerateClientContribution(config_, encoded_data, public_key_,
                                 PrefixedNonce("nonce1")));

  ClientMessage malformed_message;
  malformed_message.set_nonce(PrefixedNonce("nonce2"));
  malformed_message.mutable_ahe_ciphertext()->mutable_component_a()->add_poly();

  ClientMessageRange messages;
  *messages.add_client_messages() = honest_message;
  *messages.add_client_messages() = malformed_message;
  messages.mutable_nonce_range()->set_start("nonce1");
  messages.mutable_nonce_range()->set_end("nonce3");

  SECAGG_ASSERT_OK(accumulator_->ProcessClientMessages(messages));

  SECAGG_ASSERT_OK_AND_ASSIGN(FinalizedAccumulatorResult finalized_result,
                              std::move(*accumulator_).Finalize());
  SECAGG_ASSERT_OK_AND_ASSIGN(
      std::string partial_decryption_response,
      decryptor_->GenerateSerializedPartialDecryptionResponse(
          finalized_result.decryption_request()));
  SECAGG_ASSERT_OK_AND_ASSIGN(
      std::unique_ptr<FinalResultDecryptor> final_result_decryptor,
      FinalResultDecryptor::CreateFromSerialized(
          finalized_result.final_result_decryptor_state()));
  SECAGG_ASSERT_OK_AND_ASSIGN(
      willow::EncodedData result,
      final_result_decryptor->Decrypt(partial_decryption_response));
  EXPECT_EQ(result, encoded_data);
}

TEST_F(ServerAccumulatorTest,
       ProcessClientMessagesAllMalformedBatchMergesWithValidRange) {
  ClientMessage malformed_message;
  malformed_message.set_nonce(PrefixedNonce("nonce1"));
  malformed_message.mutable_kahe_ciphertext()->add_poly();

  ClientMessageRange malformed_range;
  *malformed_range.add_client_messages() = malformed_message;
  malformed_range.mutable_nonce_range()->set_start("nonce1");
  malformed_range.mutable_nonce_range()->set_end("nonce2");
  SECAGG_ASSERT_OK(accumulator_->ProcessClientMessages(malformed_range));

  willow::EncodedData encoded_data = {
      {"test_vector", {0, 1, 2, 3, 4, 5, 6, 7, 8, 9}}};
  SECAGG_ASSERT_OK_AND_ASSIGN(
      ClientMessage honest_message,
      GenerateClientContribution(config_, encoded_data, public_key_,
                                 PrefixedNonce("nonce2")));
  ClientMessageRange valid_range;
  *valid_range.add_client_messages() = honest_message;
  valid_range.mutable_nonce_range()->set_start("nonce2");
  valid_range.mutable_nonce_range()->set_end("nonce3");
  SECAGG_ASSERT_OK(accumulator_->ProcessClientMessages(valid_range));

  SECAGG_ASSERT_OK_AND_ASSIGN(std::string serialized_state,
                              accumulator_->ToSerializedState());
  ServerAccumulatorState state;
  ASSERT_TRUE(state.ParseFromString(serialized_state));
  ASSERT_EQ(state.processed_nonce_ranges_size(), 1);
  EXPECT_EQ(state.processed_nonce_ranges(0).start(), "nonce1");
  EXPECT_EQ(state.processed_nonce_ranges(0).end(), "nonce3");

  SECAGG_ASSERT_OK_AND_ASSIGN(FinalizedAccumulatorResult finalized_result,
                              std::move(*accumulator_).Finalize());
  SECAGG_ASSERT_OK_AND_ASSIGN(
      std::string partial_decryption_response,
      decryptor_->GenerateSerializedPartialDecryptionResponse(
          finalized_result.decryption_request()));
  SECAGG_ASSERT_OK_AND_ASSIGN(
      std::unique_ptr<FinalResultDecryptor> final_result_decryptor,
      FinalResultDecryptor::CreateFromSerialized(
          finalized_result.final_result_decryptor_state()));
  SECAGG_ASSERT_OK_AND_ASSIGN(
      willow::EncodedData result,
      final_result_decryptor->Decrypt(partial_decryption_response));
  EXPECT_EQ(result, encoded_data);
}

TEST_F(ServerAccumulatorTest, ProcessClientMessagesMergesAdjacentRanges) {
  willow::EncodedData encoded_data = {
      {"test_vector", {0, 1, 2, 3, 4, 5, 6, 7, 8, 9}}};

  SECAGG_ASSERT_OK_AND_ASSIGN(
      auto client_message1,
      GenerateClientContribution(config_, encoded_data, public_key_,
                                 PrefixedNonce("nonce1")));
  ClientMessageRange messages1;
  *messages1.add_client_messages() = client_message1;
  messages1.mutable_nonce_range()->set_start("nonce1");
  messages1.mutable_nonce_range()->set_end("nonce2");
  EXPECT_TRUE(accumulator_->ProcessClientMessages(messages1).ok());

  SECAGG_ASSERT_OK_AND_ASSIGN(
      auto client_message2,
      GenerateClientContribution(config_, encoded_data, public_key_,
                                 PrefixedNonce("nonce2")));
  ClientMessageRange messages2;
  *messages2.add_client_messages() = client_message2;
  messages2.mutable_nonce_range()->set_start("nonce2");
  messages2.mutable_nonce_range()->set_end("nonce3");
  EXPECT_TRUE(accumulator_->ProcessClientMessages(messages2).ok());

  SECAGG_ASSERT_OK_AND_ASSIGN(auto serialized_state,
                              accumulator_->ToSerializedState());
  ServerAccumulatorState state;
  ASSERT_TRUE(state.ParseFromString(serialized_state));
  ASSERT_EQ(state.processed_nonce_ranges_size(), 1);
  EXPECT_EQ(state.processed_nonce_ranges_size(), state.verifier_states_size());
  EXPECT_EQ(state.processed_nonce_ranges(0).start(), "nonce1");
  EXPECT_EQ(state.processed_nonce_ranges(0).end(), "nonce3");
}

TEST_F(ServerAccumulatorTest, MergeSucceedsWithNonEmptyAccumulators) {
  SECAGG_ASSERT_OK_AND_ASSIGN(auto accumulator2,
                              ServerAccumulator::Create(config_));
  willow::EncodedData encoded_data = {
      {"test_vector", {0, 1, 2, 3, 4, 5, 6, 7, 8, 9}}};

  SECAGG_ASSERT_OK_AND_ASSIGN(
      auto client_message1,
      GenerateClientContribution(config_, encoded_data, public_key_,
                                 PrefixedNonce("nonce1")));
  ClientMessageRange messages1;
  *messages1.add_client_messages() = client_message1;
  messages1.mutable_nonce_range()->set_start("nonce1");
  messages1.mutable_nonce_range()->set_end("nonce2");
  EXPECT_TRUE(accumulator_->ProcessClientMessages(messages1).ok());

  SECAGG_ASSERT_OK_AND_ASSIGN(
      auto client_message2,
      GenerateClientContribution(config_, encoded_data, public_key_,
                                 PrefixedNonce("nonce3")));
  ClientMessageRange messages2;
  *messages2.add_client_messages() = client_message2;
  messages2.mutable_nonce_range()->set_start("nonce3");
  messages2.mutable_nonce_range()->set_end("nonce4");
  EXPECT_TRUE(accumulator2->ProcessClientMessages(messages2).ok());

  EXPECT_TRUE(accumulator_->Merge(std::move(accumulator2)).ok());

  SECAGG_ASSERT_OK_AND_ASSIGN(auto serialized_state,
                              accumulator_->ToSerializedState());
  ServerAccumulatorState state;
  ASSERT_TRUE(state.ParseFromString(serialized_state));
  ASSERT_EQ(state.processed_nonce_ranges_size(), 2);
  EXPECT_EQ(state.processed_nonce_ranges_size(), state.verifier_states_size());
  // Ranges should be sorted.
  EXPECT_EQ(state.processed_nonce_ranges(0).start(), "nonce1");
  EXPECT_EQ(state.processed_nonce_ranges(0).end(), "nonce2");
  EXPECT_EQ(state.processed_nonce_ranges(1).start(), "nonce3");
  EXPECT_EQ(state.processed_nonce_ranges(1).end(), "nonce4");
}

TEST_F(ServerAccumulatorTest, MergeSucceedsAndMergesAdjacentRanges) {
  SECAGG_ASSERT_OK_AND_ASSIGN(auto accumulator2,
                              ServerAccumulator::Create(config_));
  willow::EncodedData encoded_data = {
      {"test_vector", {0, 1, 2, 3, 4, 5, 6, 7, 8, 9}}};

  SECAGG_ASSERT_OK_AND_ASSIGN(
      auto client_message1,
      GenerateClientContribution(config_, encoded_data, public_key_,
                                 PrefixedNonce("nonce1")));
  ClientMessageRange messages1;
  *messages1.add_client_messages() = client_message1;
  messages1.mutable_nonce_range()->set_start("nonce1");
  messages1.mutable_nonce_range()->set_end("nonce2");
  EXPECT_TRUE(accumulator_->ProcessClientMessages(messages1).ok());

  SECAGG_ASSERT_OK_AND_ASSIGN(
      auto client_message2,
      GenerateClientContribution(config_, encoded_data, public_key_,
                                 PrefixedNonce("nonce2")));
  ClientMessageRange messages2;
  *messages2.add_client_messages() = client_message2;
  messages2.mutable_nonce_range()->set_start("nonce2");
  messages2.mutable_nonce_range()->set_end("nonce3");
  EXPECT_TRUE(accumulator2->ProcessClientMessages(messages2).ok());

  EXPECT_TRUE(accumulator_->Merge(std::move(accumulator2)).ok());

  SECAGG_ASSERT_OK_AND_ASSIGN(auto serialized_state,
                              accumulator_->ToSerializedState());
  ServerAccumulatorState state;
  ASSERT_TRUE(state.ParseFromString(serialized_state));
  ASSERT_EQ(state.processed_nonce_ranges_size(), 1);
  EXPECT_EQ(state.processed_nonce_ranges_size(), state.verifier_states_size());
  EXPECT_EQ(state.processed_nonce_ranges(0).start(), "nonce1");
  EXPECT_EQ(state.processed_nonce_ranges(0).end(), "nonce3");
}

TEST_F(ServerAccumulatorTest, MergeFailsWithOverlappingRanges) {
  SECAGG_ASSERT_OK_AND_ASSIGN(auto accumulator2,
                              ServerAccumulator::Create(config_));
  willow::EncodedData encoded_data = {
      {"test_vector", {0, 1, 2, 3, 4, 5, 6, 7, 8, 9}}};

  SECAGG_ASSERT_OK_AND_ASSIGN(
      auto client_message1,
      GenerateClientContribution(config_, encoded_data, public_key_,
                                 PrefixedNonce("nonce1")));
  ClientMessageRange messages1;
  *messages1.add_client_messages() = client_message1;
  messages1.mutable_nonce_range()->set_start("nonce1");
  messages1.mutable_nonce_range()->set_end("nonce3");
  EXPECT_TRUE(accumulator_->ProcessClientMessages(messages1).ok());

  SECAGG_ASSERT_OK_AND_ASSIGN(
      auto client_message2,
      GenerateClientContribution(config_, encoded_data, public_key_,
                                 PrefixedNonce("nonce2")));
  ClientMessageRange messages2;
  *messages2.add_client_messages() = client_message2;
  messages2.mutable_nonce_range()->set_start("nonce2");
  messages2.mutable_nonce_range()->set_end("nonce4");
  EXPECT_TRUE(accumulator2->ProcessClientMessages(messages2).ok());

  EXPECT_THAT(
      accumulator_->Merge(std::move(accumulator2)),
      StatusIs(absl::StatusCode::kInvalidArgument, HasSubstr("overlaps")));
}

TEST_F(ServerAccumulatorTest, MergeFailsWithConfigMismatch) {
  AggregationConfigProto config2 = config_;
  config2.set_key_id("other_key");
  SECAGG_ASSERT_OK_AND_ASSIGN(auto accumulator2,
                              ServerAccumulator::Create(config2));

  EXPECT_THAT(accumulator_->Merge(std::move(accumulator2)),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       HasSubstr("config mismatch")));
}

TEST_F(ServerAccumulatorTest, ProcessClientMessagesMergesThreeRanges) {
  willow::EncodedData encoded_data = {
      {"test_vector", {0, 1, 2, 3, 4, 5, 6, 7, 8, 9}}};

  // Create messages for 3 ranges.
  SECAGG_ASSERT_OK_AND_ASSIGN(
      auto client_message1,
      GenerateClientContribution(config_, encoded_data, public_key_,
                                 PrefixedNonce("nonce1")));
  ClientMessageRange messages1;
  *messages1.add_client_messages() = client_message1;
  messages1.mutable_nonce_range()->set_start("nonce1");
  messages1.mutable_nonce_range()->set_end("nonce2");

  SECAGG_ASSERT_OK_AND_ASSIGN(
      auto client_message2,
      GenerateClientContribution(config_, encoded_data, public_key_,
                                 PrefixedNonce("nonce2")));
  ClientMessageRange messages2;
  *messages2.add_client_messages() = client_message2;
  messages2.mutable_nonce_range()->set_start("nonce2");
  messages2.mutable_nonce_range()->set_end("nonce3");

  SECAGG_ASSERT_OK_AND_ASSIGN(
      auto client_message3,
      GenerateClientContribution(config_, encoded_data, public_key_,
                                 PrefixedNonce("nonce3")));
  ClientMessageRange messages3;
  *messages3.add_client_messages() = client_message3;
  messages3.mutable_nonce_range()->set_start("nonce3");
  messages3.mutable_nonce_range()->set_end("nonce4");

  // Process range 1 and 3.
  EXPECT_TRUE(accumulator_->ProcessClientMessages(messages1).ok());
  EXPECT_TRUE(accumulator_->ProcessClientMessages(messages3).ok());

  // Check state: should have 2 ranges.
  {
    SECAGG_ASSERT_OK_AND_ASSIGN(auto serialized_state,
                                accumulator_->ToSerializedState());
    ServerAccumulatorState state;
    ASSERT_TRUE(state.ParseFromString(serialized_state));
    ASSERT_EQ(state.processed_nonce_ranges_size(), 2);
    EXPECT_EQ(state.processed_nonce_ranges_size(),
              state.verifier_states_size());
    EXPECT_EQ(state.processed_nonce_ranges(0).start(), "nonce1");
    EXPECT_EQ(state.processed_nonce_ranges(0).end(), "nonce2");
    EXPECT_EQ(state.processed_nonce_ranges(1).start(), "nonce3");
    EXPECT_EQ(state.processed_nonce_ranges(1).end(), "nonce4");
  }

  // Process range 2 (filling the gap).
  EXPECT_TRUE(accumulator_->ProcessClientMessages(messages2).ok());

  // Check state: should have 1 range [nonce1, nonce4).
  {
    SECAGG_ASSERT_OK_AND_ASSIGN(auto serialized_state,
                                accumulator_->ToSerializedState());
    ServerAccumulatorState state;
    ASSERT_TRUE(state.ParseFromString(serialized_state));
    ASSERT_EQ(state.processed_nonce_ranges_size(), 1);
    EXPECT_EQ(state.processed_nonce_ranges_size(),
              state.verifier_states_size());
    EXPECT_EQ(state.processed_nonce_ranges(0).start(), "nonce1");
    EXPECT_EQ(state.processed_nonce_ranges(0).end(), "nonce4");
  }
}

TEST_F(ServerAccumulatorTest, VerifiesCorrectly) {
  willow::EncodedData encoded_data = {
      {"test_vector", {0, 1, 2, 3, 4, 5, 6, 7, 8, 9}}};
  std::string nonce = PrefixedNonce("nonce1");
  SECAGG_ASSERT_OK_AND_ASSIGN(
      auto client_message,
      GenerateClientContribution(config_, encoded_data, public_key_, nonce));
  ClientMessageRange messages;
  *messages.add_client_messages() = client_message;
  messages.mutable_nonce_range()->set_start("nonce1");
  messages.mutable_nonce_range()->set_end("nonce2");

  SECAGG_ASSERT_OK(accumulator_->ProcessClientMessages(messages));

  SECAGG_ASSERT_OK_AND_ASSIGN(auto serialized_state,
                              accumulator_->ToSerializedState());
  ServerAccumulatorState state;
  ASSERT_TRUE(state.ParseFromString(serialized_state));

  ASSERT_EQ(state.verifier_states_size(), 1);
  willow::VerifierState verifier_state = state.verifier_states(0);

  // Proto should be non-empty, i.e. the underlying Rust Option should be Some.
  ASSERT_GE(verifier_state.ByteSizeLong(), 1);
}

TEST_F(ServerAccumulatorTest, FinalizeSucceeds) {
  willow::EncodedData encoded_data = {
      {"test_vector", {0, 1, 2, 3, 4, 5, 6, 7, 8, 9}}};
  std::string nonce = PrefixedNonce("nonce1");
  SECAGG_ASSERT_OK_AND_ASSIGN(
      auto client_message,
      GenerateClientContribution(config_, encoded_data, public_key_, nonce));
  ClientMessageRange messages;
  *messages.add_client_messages() = client_message;
  messages.mutable_nonce_range()->set_start("nonce1");
  messages.mutable_nonce_range()->set_end("nonce2");

  SECAGG_ASSERT_OK(accumulator_->ProcessClientMessages(messages));

  SECAGG_ASSERT_OK_AND_ASSIGN(auto finalized_accumulator_result,
                              std::move(*accumulator_).Finalize());
}

TEST_F(ServerAccumulatorTest, FinalizeFailsWithEmptyAccumulator) {
  EXPECT_THAT(std::move(*accumulator_).Finalize(),
              StatusIs(absl::StatusCode::kFailedPrecondition,
                       HasSubstr("Must handle at least one client message")));
}

TEST_F(ServerAccumulatorTest, FinalizesAndDecryptsCorrectly) {
  willow::EncodedData encoded_data = {
      {"test_vector", {0, 1, 2, 3, 4, 5, 6, 7, 8, 9}}};
  std::string nonce = PrefixedNonce("nonce1");
  SECAGG_ASSERT_OK_AND_ASSIGN(
      auto client_message,
      GenerateClientContribution(config_, encoded_data, public_key_, nonce));
  ClientMessageRange messages;
  *messages.add_client_messages() = client_message;
  messages.mutable_nonce_range()->set_start("nonce1");
  messages.mutable_nonce_range()->set_end("nonce2");

  SECAGG_ASSERT_OK(accumulator_->ProcessClientMessages(messages));

  SECAGG_ASSERT_OK_AND_ASSIGN(auto finalized_result,
                              std::move(*accumulator_).Finalize());

  std::string partial_decryption_request =
      finalized_result.decryption_request();

  SECAGG_ASSERT_OK_AND_ASSIGN(
      std::string partial_decryption_response,
      decryptor_->GenerateSerializedPartialDecryptionResponse(
          partial_decryption_request));

  SECAGG_ASSERT_OK_AND_ASSIGN(
      auto final_result_decryptor,
      FinalResultDecryptor::CreateFromSerialized(
          finalized_result.final_result_decryptor_state()));

  SECAGG_ASSERT_OK_AND_ASSIGN(auto result, final_result_decryptor->Decrypt(
                                               partial_decryption_response));

  EXPECT_EQ(result, encoded_data);
}

TEST_F(ServerAccumulatorTest,
       ProcessClientMessagesWithVaryingPrefixesMergesAndFinalizes) {
  willow::EncodedData encoded_data = {
      {"test_vector", {1, 2, 3, 4, 5, 6, 7, 8, 9, 10}}};

  // Batch 1 contains extreme 4-byte prefixes and a suffix ("nonce15") ordered
  // between "nonce1" and "nonce2" whose prefix sorts after both.
  SECAGG_ASSERT_OK_AND_ASSIGN(
      auto msg1, GenerateClientContribution(
                     config_, encoded_data, public_key_,
                     PrefixedNonceWithPrefix("\x00\x00\x00\x00", "nonce1")));
  SECAGG_ASSERT_OK_AND_ASSIGN(
      auto msg2, GenerateClientContribution(
                     config_, encoded_data, public_key_,
                     PrefixedNonceWithPrefix("\x00\x00\x00\x01", "nonce2")));
  SECAGG_ASSERT_OK_AND_ASSIGN(
      auto msg3, GenerateClientContribution(
                     config_, encoded_data, public_key_,
                     PrefixedNonceWithPrefix("\xff\xff\xff\xff", "nonce15")));

  ClientMessageRange batch1;
  *batch1.add_client_messages() = msg2;
  *batch1.add_client_messages() = msg3;
  *batch1.add_client_messages() = msg1;
  batch1.mutable_nonce_range()->set_start("nonce1");
  batch1.mutable_nonce_range()->set_end("nonce3");
  SECAGG_ASSERT_OK(accumulator_->ProcessClientMessages(batch1));

  // Batch 2 is adjacent to batch 1 and processed in a separate accumulator.
  SECAGG_ASSERT_OK_AND_ASSIGN(auto accumulator2,
                              ServerAccumulator::Create(config_));
  SECAGG_ASSERT_OK_AND_ASSIGN(
      auto msg4, GenerateClientContribution(
                     config_, encoded_data, public_key_,
                     PrefixedNonceWithPrefix("\x7f\x00\x00\x00", "nonce3")));
  ClientMessageRange batch2;
  *batch2.add_client_messages() = msg4;
  batch2.mutable_nonce_range()->set_start("nonce3");
  batch2.mutable_nonce_range()->set_end("nonce4");
  SECAGG_ASSERT_OK(accumulator2->ProcessClientMessages(batch2));

  SECAGG_ASSERT_OK(accumulator_->Merge(std::move(accumulator2)));

  // Batch 3 is non-adjacent and merged during Finalize().
  SECAGG_ASSERT_OK_AND_ASSIGN(
      auto msg5, GenerateClientContribution(
                     config_, encoded_data, public_key_,
                     PrefixedNonceWithPrefix("\x40\x00\x00\x00", "nonce5")));
  ClientMessageRange batch3;
  *batch3.add_client_messages() = msg5;
  batch3.mutable_nonce_range()->set_start("nonce5");
  batch3.mutable_nonce_range()->set_end("nonce6");
  SECAGG_ASSERT_OK(accumulator_->ProcessClientMessages(batch3));

  SECAGG_ASSERT_OK_AND_ASSIGN(auto serialized_state,
                              accumulator_->ToSerializedState());
  ServerAccumulatorState state;
  ASSERT_TRUE(state.ParseFromString(serialized_state));
  ASSERT_EQ(state.verifier_states_size(), 2);
  EXPECT_EQ(state.verifier_states(0).nonce_lower_bound(), "nonce1");
  EXPECT_EQ(state.verifier_states(0).nonce_upper_bound(), "nonce3");
  EXPECT_EQ(state.verifier_states(1).nonce_lower_bound(), "nonce5");
  EXPECT_EQ(state.verifier_states(1).nonce_upper_bound(), "nonce5");

  SECAGG_ASSERT_OK_AND_ASSIGN(auto finalized_result,
                              std::move(*accumulator_).Finalize());
  SECAGG_ASSERT_OK_AND_ASSIGN(
      std::string partial_decryption_response,
      decryptor_->GenerateSerializedPartialDecryptionResponse(
          finalized_result.decryption_request()));
  SECAGG_ASSERT_OK_AND_ASSIGN(
      auto final_result_decryptor,
      FinalResultDecryptor::CreateFromSerialized(
          finalized_result.final_result_decryptor_state()));
  SECAGG_ASSERT_OK_AND_ASSIGN(auto result, final_result_decryptor->Decrypt(
                                               partial_decryption_response));

  willow::EncodedData expected_data = {
      {"test_vector", {5, 10, 15, 20, 25, 30, 35, 40, 45, 50}}};
  EXPECT_EQ(result, expected_data);
}

TEST_F(ServerAccumulatorTest,
       ProcessClientMessagesSkipsDuplicateSuffixWithDifferentPrefix) {
  willow::EncodedData encoded_data = {
      {"test_vector", {1, 2, 3, 4, 5, 6, 7, 8, 9, 10}}};
  SECAGG_ASSERT_OK_AND_ASSIGN(
      auto msg1, GenerateClientContribution(
                     config_, encoded_data, public_key_,
                     PrefixedNonceWithPrefix("\x00\x00\x00\x00", "nonce1")));
  SECAGG_ASSERT_OK_AND_ASSIGN(
      auto msg2, GenerateClientContribution(
                     config_, encoded_data, public_key_,
                     PrefixedNonceWithPrefix("\xff\xff\xff\xff", "nonce1")));

  ClientMessageRange messages;
  *messages.add_client_messages() = msg1;
  *messages.add_client_messages() = msg2;
  messages.mutable_nonce_range()->set_start("nonce1");
  messages.mutable_nonce_range()->set_end("nonce2");
  SECAGG_ASSERT_OK(accumulator_->ProcessClientMessages(messages));

  SECAGG_ASSERT_OK_AND_ASSIGN(auto finalized_result,
                              std::move(*accumulator_).Finalize());
  SECAGG_ASSERT_OK_AND_ASSIGN(
      std::string partial_decryption_response,
      decryptor_->GenerateSerializedPartialDecryptionResponse(
          finalized_result.decryption_request()));
  SECAGG_ASSERT_OK_AND_ASSIGN(
      auto final_result_decryptor,
      FinalResultDecryptor::CreateFromSerialized(
          finalized_result.final_result_decryptor_state()));
  SECAGG_ASSERT_OK_AND_ASSIGN(auto result, final_result_decryptor->Decrypt(
                                               partial_decryption_response));

  // Only one contribution with suffix "nonce1" should be included.
  EXPECT_EQ(result, encoded_data);
}

TEST_F(ServerAccumulatorTest,
       ProcessClientMessagesWithShortNoncesMergesAndFinalizes) {
  willow::EncodedData encoded_data = {
      {"test_vector", {1, 1, 1, 1, 1, 1, 1, 1, 1, 1}}};
  SECAGG_ASSERT_OK_AND_ASSIGN(
      auto msg1,
      GenerateClientContribution(config_, encoded_data, public_key_, "a"));
  SECAGG_ASSERT_OK_AND_ASSIGN(
      auto msg2,
      GenerateClientContribution(config_, encoded_data, public_key_, "b123"));
  SECAGG_ASSERT_OK_AND_ASSIGN(
      auto msg3,
      GenerateClientContribution(config_, encoded_data, public_key_, "c"));
  SECAGG_ASSERT_OK_AND_ASSIGN(
      auto msg4, GenerateClientContribution(
                     config_, encoded_data, public_key_,
                     PrefixedNonceWithPrefix("\xff\xff\xff\xff", "d")));

  ClientMessageRange batch1;
  *batch1.add_client_messages() = msg2;
  *batch1.add_client_messages() = msg1;
  batch1.mutable_nonce_range()->set_start("a");
  batch1.mutable_nonce_range()->set_end("c");
  SECAGG_ASSERT_OK(accumulator_->ProcessClientMessages(batch1));

  ClientMessageRange batch2;
  *batch2.add_client_messages() = msg4;
  *batch2.add_client_messages() = msg3;
  batch2.mutable_nonce_range()->set_start("c");
  batch2.mutable_nonce_range()->set_end("e");
  SECAGG_ASSERT_OK(accumulator_->ProcessClientMessages(batch2));

  SECAGG_ASSERT_OK_AND_ASSIGN(auto finalized_result,
                              std::move(*accumulator_).Finalize());
  SECAGG_ASSERT_OK_AND_ASSIGN(
      std::string partial_decryption_response,
      decryptor_->GenerateSerializedPartialDecryptionResponse(
          finalized_result.decryption_request()));
  SECAGG_ASSERT_OK_AND_ASSIGN(
      auto final_result_decryptor,
      FinalResultDecryptor::CreateFromSerialized(
          finalized_result.final_result_decryptor_state()));
  SECAGG_ASSERT_OK_AND_ASSIGN(auto result, final_result_decryptor->Decrypt(
                                               partial_decryption_response));

  willow::EncodedData expected_data = {
      {"test_vector", {4, 4, 4, 4, 4, 4, 4, 4, 4, 4}}};
  EXPECT_EQ(result, expected_data);
}

TEST_F(ServerAccumulatorTest,
       MergeSuffixShardedAccumulatorsWithOverlappingTimestamps) {
  willow::EncodedData encoded_data = {
      {"test_vector", {1, 2, 3, 4, 5, 6, 7, 8, 9, 10}}};

  // Use 16-byte [4B big-endian timestamp][12B suffix] nonces across two
  // suffix-sharded accumulators whose timestamps span multiple seconds and
  // overlap across shards (shard 1: t=100s and t=105s; shard 2: t=102s and
  // t=103s).
  std::string suffix_a1(12, '\x10');
  std::string suffix_a2(12, '\x40');
  std::string suffix_b1(12, '\x90');
  std::string suffix_b2(12, '\xc0');
  std::string range_start_1(12, '\x00');
  std::string range_mid(12, '\x80');
  std::string range_end_2(12, '\xff');

  SECAGG_ASSERT_OK_AND_ASSIGN(
      ClientMessage msg_a1,
      GenerateClientContribution(
          config_, encoded_data, public_key_,
          PrefixedNonceWithPrefix("\x00\x00\x00\x64", suffix_a1)));
  SECAGG_ASSERT_OK_AND_ASSIGN(
      ClientMessage msg_a2,
      GenerateClientContribution(
          config_, encoded_data, public_key_,
          PrefixedNonceWithPrefix("\x00\x00\x00\x69", suffix_a2)));
  SECAGG_ASSERT_OK_AND_ASSIGN(
      ClientMessage msg_b1,
      GenerateClientContribution(
          config_, encoded_data, public_key_,
          PrefixedNonceWithPrefix("\x00\x00\x00\x66", suffix_b1)));
  SECAGG_ASSERT_OK_AND_ASSIGN(
      ClientMessage msg_b2,
      GenerateClientContribution(
          config_, encoded_data, public_key_,
          PrefixedNonceWithPrefix("\x00\x00\x00\x67", suffix_b2)));

  ClientMessageRange shard1;
  *shard1.add_client_messages() = msg_a2;
  *shard1.add_client_messages() = msg_a1;
  shard1.mutable_nonce_range()->set_start(range_start_1);
  shard1.mutable_nonce_range()->set_end(range_mid);
  SECAGG_ASSERT_OK(accumulator_->ProcessClientMessages(shard1));

  SECAGG_ASSERT_OK_AND_ASSIGN(auto accumulator2,
                              ServerAccumulator::Create(config_));
  ClientMessageRange shard2;
  *shard2.add_client_messages() = msg_b2;
  *shard2.add_client_messages() = msg_b1;
  shard2.mutable_nonce_range()->set_start(range_mid);
  shard2.mutable_nonce_range()->set_end(range_end_2);
  SECAGG_ASSERT_OK(accumulator2->ProcessClientMessages(shard2));

  SECAGG_ASSERT_OK(accumulator_->Merge(std::move(accumulator2)));

  SECAGG_ASSERT_OK_AND_ASSIGN(FinalizedAccumulatorResult finalized_result,
                              std::move(*accumulator_).Finalize());
  SECAGG_ASSERT_OK_AND_ASSIGN(
      std::string partial_decryption_response,
      decryptor_->GenerateSerializedPartialDecryptionResponse(
          finalized_result.decryption_request()));
  SECAGG_ASSERT_OK_AND_ASSIGN(
      std::unique_ptr<FinalResultDecryptor> final_result_decryptor,
      FinalResultDecryptor::CreateFromSerialized(
          finalized_result.final_result_decryptor_state()));
  SECAGG_ASSERT_OK_AND_ASSIGN(
      willow::EncodedData result,
      final_result_decryptor->Decrypt(partial_decryption_response));

  willow::EncodedData expected_data = {
      {"test_vector", {4, 8, 12, 16, 20, 24, 28, 32, 36, 40}}};
  EXPECT_EQ(result, expected_data);
}

TEST_F(ServerAccumulatorTest,
       ProcessClientMessagesSkipsEmptyMismatchedAndNonNttCiphertexts) {
  willow::EncodedData valid_data = {
      {"test_vector", {1, 2, 3, 4, 5, 6, 7, 8, 9, 10}}};
  auto make_valid_msg = [&](const std::string& suffix) {
    return GenerateClientContribution(config_, valid_data, public_key_,
                                      PrefixedNonce(suffix));
  };

  // Generate each message with a valid proof for its own nonce before mutating
  // only the targeted ciphertext component, so rejection depends on shape/NTT
  // validation rather than nonce-mismatch proof failure.

  // 1. Empty AHE ciphertext (0 polynomials) with 0 proofs.
  SECAGG_ASSERT_OK_AND_ASSIGN(ClientMessage empty_ahe,
                              make_valid_msg("nonce1"));
  empty_ahe.mutable_ahe_ciphertext()->mutable_component_a()->clear_poly();
  empty_ahe.mutable_ahe_ciphertext()->mutable_component_b()->clear_poly();
  empty_ahe.clear_proof();

  // 2. Empty KAHE ciphertext (0 polynomials).
  SECAGG_ASSERT_OK_AND_ASSIGN(ClientMessage empty_kahe,
                              make_valid_msg("nonce2"));
  empty_kahe.mutable_kahe_ciphertext()->clear_poly();

  // 3. Mismatched KAHE polynomial count (2 polynomials when config expects 1).
  SECAGG_ASSERT_OK_AND_ASSIGN(ClientMessage extra_kahe,
                              make_valid_msg("nonce3"));
  *extra_kahe.mutable_kahe_ciphertext()->add_poly() =
      extra_kahe.kahe_ciphertext().poly(0);

  // 4. Mismatched AHE component_b polynomial count (2 polynomials when 1
  // expected).
  SECAGG_ASSERT_OK_AND_ASSIGN(ClientMessage extra_ahe_b,
                              make_valid_msg("nonce4"));
  *extra_ahe_b.mutable_ahe_ciphertext()->mutable_component_b()->add_poly() =
      extra_ahe_b.ahe_ciphertext().component_b().poly(0);

  // 5. Non-NTT KAHE ciphertext polynomial.
  SECAGG_ASSERT_OK_AND_ASSIGN(ClientMessage non_ntt_kahe,
                              make_valid_msg("nonce5"));
  non_ntt_kahe.mutable_kahe_ciphertext()->mutable_poly(0)->set_is_ntt(false);

  // 6. Non-NTT AHE component_b polynomial.
  SECAGG_ASSERT_OK_AND_ASSIGN(ClientMessage non_ntt_ahe_b,
                              make_valid_msg("nonce6"));
  non_ntt_ahe_b.mutable_ahe_ciphertext()
      ->mutable_component_b()
      ->mutable_poly(0)
      ->set_is_ntt(false);

  // 7. Non-NTT AHE component_a polynomial.
  SECAGG_ASSERT_OK_AND_ASSIGN(ClientMessage non_ntt_ahe_a,
                              make_valid_msg("nonce7"));
  non_ntt_ahe_a.mutable_ahe_ciphertext()
      ->mutable_component_a()
      ->mutable_poly(0)
      ->set_is_ntt(false);

  SECAGG_ASSERT_OK_AND_ASSIGN(ClientMessage valid_message,
                              make_valid_msg("nonce9"));

  // All invalid messages have smaller nonce suffixes than `valid_message` so
  // they are evaluated before the accumulator/verifier states are initialized.
  ClientMessageRange messages;
  *messages.add_client_messages() = empty_ahe;
  *messages.add_client_messages() = empty_kahe;
  *messages.add_client_messages() = extra_kahe;
  *messages.add_client_messages() = extra_ahe_b;
  *messages.add_client_messages() = non_ntt_kahe;
  *messages.add_client_messages() = non_ntt_ahe_b;
  *messages.add_client_messages() = non_ntt_ahe_a;
  *messages.add_client_messages() = valid_message;
  messages.mutable_nonce_range()->set_start("nonce1");
  messages.mutable_nonce_range()->set_end("nonce:");

  SECAGG_ASSERT_OK(accumulator_->ProcessClientMessages(messages));

  SECAGG_ASSERT_OK_AND_ASSIGN(FinalizedAccumulatorResult finalized_result,
                              std::move(*accumulator_).Finalize());
  SECAGG_ASSERT_OK_AND_ASSIGN(
      std::string partial_decryption_response,
      decryptor_->GenerateSerializedPartialDecryptionResponse(
          finalized_result.decryption_request()));
  SECAGG_ASSERT_OK_AND_ASSIGN(
      std::unique_ptr<FinalResultDecryptor> final_result_decryptor,
      FinalResultDecryptor::CreateFromSerialized(
          finalized_result.final_result_decryptor_state()));
  SECAGG_ASSERT_OK_AND_ASSIGN(
      willow::EncodedData result,
      final_result_decryptor->Decrypt(partial_decryption_response));

  // Only `valid_message` should be included in the aggregation result.
  EXPECT_EQ(result, valid_data);
}

TEST_F(ServerAccumulatorTest, ProcessClientMessagesRejectsInvalidNonceRange) {
  willow::EncodedData valid_data = {
      {"test_vector", {1, 2, 3, 4, 5, 6, 7, 8, 9, 10}}};
  SECAGG_ASSERT_OK_AND_ASSIGN(
      ClientMessage msg,
      GenerateClientContribution(config_, valid_data, public_key_,
                                 PrefixedNonce("nonce1")));

  ClientMessageRange empty_range;
  *empty_range.add_client_messages() = msg;
  empty_range.mutable_nonce_range()->set_start("nonce1");
  empty_range.mutable_nonce_range()->set_end("nonce1");
  EXPECT_THAT(accumulator_->ProcessClientMessages(empty_range),
              StatusIs(absl::StatusCode::kInvalidArgument));

  ClientMessageRange inverted_range;
  *inverted_range.add_client_messages() = msg;
  inverted_range.mutable_nonce_range()->set_start("nonce2");
  inverted_range.mutable_nonce_range()->set_end("nonce1");
  EXPECT_THAT(accumulator_->ProcessClientMessages(inverted_range),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST_F(ServerAccumulatorTest,
       CreateFromSerializedStateRejectsMalformedCiphertexts) {
  willow::EncodedData valid_data = {
      {"test_vector", {1, 2, 3, 4, 5, 6, 7, 8, 9, 10}}};
  SECAGG_ASSERT_OK_AND_ASSIGN(
      ClientMessage msg,
      GenerateClientContribution(config_, valid_data, public_key_,
                                 PrefixedNonce("nonce1")));
  ClientMessageRange messages;
  *messages.add_client_messages() = msg;
  messages.mutable_nonce_range()->set_start("nonce1");
  messages.mutable_nonce_range()->set_end("nonce2");
  SECAGG_ASSERT_OK(accumulator_->ProcessClientMessages(messages));

  SECAGG_ASSERT_OK_AND_ASSIGN(std::string serialized_state,
                              accumulator_->ToSerializedState());
  ServerAccumulatorState valid_state;
  ASSERT_TRUE(valid_state.ParseFromString(serialized_state));

  // Non-NTT KAHE sum.
  {
    ServerAccumulatorState bad = valid_state;
    bad.mutable_server_state()
        ->mutable_client_sum_kahe()
        ->mutable_poly(0)
        ->set_is_ntt(false);
    EXPECT_THAT(
        ServerAccumulator::CreateFromSerializedState(bad.SerializeAsString()),
        StatusIs(absl::StatusCode::kInvalidArgument));
  }

  // Extra-poly KAHE sum.
  {
    ServerAccumulatorState bad = valid_state;
    *bad.mutable_server_state()->mutable_client_sum_kahe()->add_poly() =
        bad.server_state().client_sum_kahe().poly(0);
    EXPECT_THAT(
        ServerAccumulator::CreateFromSerializedState(bad.SerializeAsString()),
        StatusIs(absl::StatusCode::kInvalidArgument));
  }

  // Non-NTT AHE recover sum.
  {
    ServerAccumulatorState bad = valid_state;
    bad.mutable_server_state()
        ->mutable_client_sum_ahe_recover()
        ->mutable_poly(0)
        ->set_is_ntt(false);
    EXPECT_THAT(
        ServerAccumulator::CreateFromSerializedState(bad.SerializeAsString()),
        StatusIs(absl::StatusCode::kInvalidArgument));
  }

  // Empty AHE recover sum.
  {
    ServerAccumulatorState bad = valid_state;
    bad.mutable_server_state()->mutable_client_sum_ahe_recover()->clear_poly();
    EXPECT_THAT(
        ServerAccumulator::CreateFromSerializedState(bad.SerializeAsString()),
        StatusIs(absl::StatusCode::kInvalidArgument));
  }

  // Non-NTT verifier state ciphertext sum.
  {
    ServerAccumulatorState bad = valid_state;
    bad.mutable_verifier_states(0)
        ->mutable_partial_dec_ciphertext_sum()
        ->mutable_poly(0)
        ->set_is_ntt(false);
    EXPECT_THAT(
        ServerAccumulator::CreateFromSerializedState(bad.SerializeAsString()),
        StatusIs(absl::StatusCode::kInvalidArgument));
  }

  // Wrong-poly-count verifier state ciphertext sum.
  {
    ServerAccumulatorState bad = valid_state;
    *bad.mutable_verifier_states(0)
         ->mutable_partial_dec_ciphertext_sum()
         ->add_poly() =
        bad.verifier_states(0).partial_dec_ciphertext_sum().poly(0);
    EXPECT_THAT(
        ServerAccumulator::CreateFromSerializedState(bad.SerializeAsString()),
        StatusIs(absl::StatusCode::kInvalidArgument));
  }
}

TEST_F(ServerAccumulatorTest,
       FinalResultDecryptorRejectsNonNttAndMalformedPartialDecryption) {
  willow::EncodedData valid_data = {
      {"test_vector", {1, 2, 3, 4, 5, 6, 7, 8, 9, 10}}};
  SECAGG_ASSERT_OK_AND_ASSIGN(
      ClientMessage msg,
      GenerateClientContribution(config_, valid_data, public_key_,
                                 PrefixedNonce("nonce1")));
  ClientMessageRange messages;
  *messages.add_client_messages() = msg;
  messages.mutable_nonce_range()->set_start("nonce1");
  messages.mutable_nonce_range()->set_end("nonce2");
  SECAGG_ASSERT_OK(accumulator_->ProcessClientMessages(messages));

  SECAGG_ASSERT_OK_AND_ASSIGN(FinalizedAccumulatorResult finalized_result,
                              std::move(*accumulator_).Finalize());
  SECAGG_ASSERT_OK_AND_ASSIGN(
      std::string serialized_pd_response,
      decryptor_->GenerateSerializedPartialDecryptionResponse(
          finalized_result.decryption_request()));
  SECAGG_ASSERT_OK_AND_ASSIGN(
      std::unique_ptr<FinalResultDecryptor> final_result_decryptor,
      FinalResultDecryptor::CreateFromSerialized(
          finalized_result.final_result_decryptor_state()));

  PartialDecryptionResponse valid_pd;
  ASSERT_TRUE(valid_pd.ParseFromString(serialized_pd_response));

  // Non-NTT partial decryption must be rejected rather than silently mixing
  // NTT and coefficient domains.
  {
    PartialDecryptionResponse bad = valid_pd;
    bad.mutable_partial_decryption()->mutable_poly(0)->set_is_ntt(false);
    EXPECT_THAT(final_result_decryptor->Decrypt(bad.SerializeAsString()),
                StatusIs(absl::StatusCode::kInvalidArgument));
  }

  // Empty partial decryption must be rejected.
  {
    PartialDecryptionResponse bad = valid_pd;
    bad.mutable_partial_decryption()->clear_poly();
    EXPECT_THAT(final_result_decryptor->Decrypt(bad.SerializeAsString()),
                StatusIs(absl::StatusCode::kInvalidArgument));
  }

  // Mismatched polynomial count partial decryption must be rejected.
  {
    PartialDecryptionResponse bad = valid_pd;
    *bad.mutable_partial_decryption()->add_poly() =
        bad.partial_decryption().poly(0);
    EXPECT_THAT(final_result_decryptor->Decrypt(bad.SerializeAsString()),
                StatusIs(absl::StatusCode::kInvalidArgument));
  }
}

}  // namespace
}  // namespace willow
}  // namespace secure_aggregation
