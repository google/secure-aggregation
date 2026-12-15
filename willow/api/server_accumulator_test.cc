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

#include <cstdint>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "ffi_utils/status_matchers.h"
#include "gmock/gmock.h"
#include "gtest/gtest.h"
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

TEST_F(ServerAccumulatorTest, ProcessMessageOutOfRangeFails) {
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

  EXPECT_THAT(accumulator_->ProcessClientMessages(messages),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       HasSubstr("outside of range")));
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

TEST_F(ServerAccumulatorTest, EmptyComponentAAttackerDoesNotPoisonHonestBatch) {
  willow::EncodedData honest_data1 = {
      {"test_vector", {0, 1, 2, 3, 4, 5, 6, 7, 8, 9}}};
  willow::EncodedData honest_data2 = {
      {"test_vector", {10, 11, 12, 13, 14, 15, 16, 17, 18, 19}}};
  willow::EncodedData expected_sum = {
      {"test_vector", {10, 12, 14, 16, 18, 20, 22, 24, 26, 28}}};

  SECAGG_ASSERT_OK_AND_ASSIGN(
      auto attacker_message,
      GenerateClientContribution(config_, honest_data1, public_key_,
                                 PrefixedNonce("nonce0")));
  // Clear component_a and proof so the attacker sorts first ("nonce0") with a
  // 0-polynomial partial-decryption ciphertext and 0-element proof.
  attacker_message.mutable_ahe_ciphertext()->mutable_component_a()->Clear();
  attacker_message.clear_proof();

  SECAGG_ASSERT_OK_AND_ASSIGN(
      auto honest_message1,
      GenerateClientContribution(config_, honest_data1, public_key_,
                                 PrefixedNonce("nonce1")));
  SECAGG_ASSERT_OK_AND_ASSIGN(
      auto honest_message2,
      GenerateClientContribution(config_, honest_data2, public_key_,
                                 PrefixedNonce("nonce2")));

  ClientMessageRange messages;
  *messages.add_client_messages() = honest_message1;
  *messages.add_client_messages() = attacker_message;
  *messages.add_client_messages() = honest_message2;
  messages.mutable_nonce_range()->set_start("nonce0");
  messages.mutable_nonce_range()->set_end("nonce3");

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
  EXPECT_EQ(result, expected_sum);
}

TEST_F(ServerAccumulatorTest,
       OversizedValidProofAttackerDoesNotPoisonHonestBatch) {
  willow::EncodedData honest_data1 = {
      {"test_vector", {1, 2, 3, 4, 5, 6, 7, 8, 9, 10}}};
  willow::EncodedData honest_data2 = {
      {"test_vector", {2, 3, 4, 5, 6, 7, 8, 9, 10, 11}}};
  willow::EncodedData expected_sum = {
      {"test_vector", {3, 5, 7, 9, 11, 13, 15, 17, 19, 21}}};

  // Generate a cryptographically valid 2-polynomial AHE encryption + ZK proof
  // under the same AHE parameters (`key_id` and `max_number_of_decryptors`) by
  // using an AggregationConfig with >1000 elements (`kahe.log_n = 13 > 12`).
  AggregationConfigProto large_config = config_;
  (*large_config.mutable_vector_configs())["test_vector"].set_length(1001);
  willow::EncodedData large_data = {
      {"test_vector", std::vector<int64_t>(1001, 1)}};
  SECAGG_ASSERT_OK_AND_ASSIGN(
      auto large_message,
      GenerateClientContribution(large_config, large_data, public_key_,
                                 PrefixedNonce("nonce0")));

  SECAGG_ASSERT_OK_AND_ASSIGN(
      auto honest_message1,
      GenerateClientContribution(config_, honest_data1, public_key_,
                                 PrefixedNonce("nonce1")));
  SECAGG_ASSERT_OK_AND_ASSIGN(
      auto honest_message2,
      GenerateClientContribution(config_, honest_data2, public_key_,
                                 PrefixedNonce("nonce2")));

  // Pair the valid 2-polynomial `ahe_ciphertext` and `proof` from
  // `large_message` with a valid `kahe_ciphertext` for `config_` so
  // `ClientMessage::from_proto` succeeds.
  ClientMessage attacker_message = large_message;
  *attacker_message.mutable_kahe_ciphertext() =
      honest_message1.kahe_ciphertext();

  ClientMessageRange messages;
  *messages.add_client_messages() = attacker_message;
  *messages.add_client_messages() = honest_message1;
  *messages.add_client_messages() = honest_message2;
  messages.mutable_nonce_range()->set_start("nonce0");
  messages.mutable_nonce_range()->set_end("nonce3");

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
  EXPECT_EQ(result, expected_sum);
}

TEST_F(ServerAccumulatorTest,
       MalformedComponentBOrKaheAttackerDoesNotPoisonHonestBatch) {
  willow::EncodedData honest_data1 = {
      {"test_vector", {3, 3, 3, 3, 3, 3, 3, 3, 3, 3}}};
  willow::EncodedData honest_data2 = {
      {"test_vector", {4, 4, 4, 4, 4, 4, 4, 4, 4, 4}}};
  willow::EncodedData expected_sum = {
      {"test_vector", {7, 7, 7, 7, 7, 7, 7, 7, 7, 7}}};

  // Attacker 1: valid component_a + valid proof, but empty component_b.
  SECAGG_ASSERT_OK_AND_ASSIGN(
      auto empty_b_attacker,
      GenerateClientContribution(config_, honest_data1, public_key_,
                                 PrefixedNonce("nonce0")));
  empty_b_attacker.mutable_ahe_ciphertext()->mutable_component_b()->Clear();

  // Attacker 2: valid component_a + valid proof + valid component_b, but empty
  // kahe_ciphertext.
  SECAGG_ASSERT_OK_AND_ASSIGN(
      auto empty_kahe_attacker,
      GenerateClientContribution(config_, honest_data1, public_key_,
                                 PrefixedNonce("nonce0b")));
  empty_kahe_attacker.mutable_kahe_ciphertext()->Clear();

  SECAGG_ASSERT_OK_AND_ASSIGN(
      auto honest_message1,
      GenerateClientContribution(config_, honest_data1, public_key_,
                                 PrefixedNonce("nonce1")));
  SECAGG_ASSERT_OK_AND_ASSIGN(
      auto honest_message2,
      GenerateClientContribution(config_, honest_data2, public_key_,
                                 PrefixedNonce("nonce2")));

  ClientMessageRange messages;
  *messages.add_client_messages() = empty_b_attacker;
  *messages.add_client_messages() = empty_kahe_attacker;
  *messages.add_client_messages() = honest_message1;
  *messages.add_client_messages() = honest_message2;
  messages.mutable_nonce_range()->set_start("nonce0");
  messages.mutable_nonce_range()->set_end("nonce3");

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
  EXPECT_EQ(result, expected_sum);
}

TEST_F(ServerAccumulatorTest, DeserializationRejectsInvalidCiphertextLengths) {
  willow::EncodedData encoded_data = {
      {"test_vector", {0, 1, 2, 3, 4, 5, 6, 7, 8, 9}}};
  SECAGG_ASSERT_OK_AND_ASSIGN(
      auto client_message,
      GenerateClientContribution(config_, encoded_data, public_key_,
                                 PrefixedNonce("nonce1")));
  ClientMessageRange messages;
  *messages.add_client_messages() = client_message;
  messages.mutable_nonce_range()->set_start("nonce1");
  messages.mutable_nonce_range()->set_end("nonce2");
  SECAGG_ASSERT_OK(accumulator_->ProcessClientMessages(messages));

  SECAGG_ASSERT_OK_AND_ASSIGN(auto serialized_state,
                              accumulator_->ToSerializedState());
  ServerAccumulatorState valid_state;
  ASSERT_TRUE(valid_state.ParseFromString(serialized_state));

  // Corrupted `client_sum_kahe` (extra polynomial via MergeFrom).
  {
    ServerAccumulatorState bad_state = valid_state;
    bad_state.mutable_server_state()->mutable_client_sum_kahe()->MergeFrom(
        valid_state.server_state().client_sum_kahe());
    EXPECT_THAT(ServerAccumulator::CreateFromSerializedState(
                    bad_state.SerializeAsString()),
                StatusIs(absl::StatusCode::kInvalidArgument));
  }

  // Corrupted `verifier_states[0].partial_dec_ciphertext_sum` (empty).
  {
    ServerAccumulatorState bad_state = valid_state;
    bad_state.mutable_verifier_states(0)
        ->mutable_partial_dec_ciphertext_sum()
        ->Clear();
    EXPECT_THAT(ServerAccumulator::CreateFromSerializedState(
                    bad_state.SerializeAsString()),
                StatusIs(absl::StatusCode::kInvalidArgument));
  }

  // Corrupted `FinalResultDecryptorState` (`client_sum_ahe_recover` cleared).
  SECAGG_ASSERT_OK_AND_ASSIGN(auto finalized_result,
                              std::move(*accumulator_).Finalize());
  FinalResultDecryptorState decryptor_state;
  ASSERT_TRUE(decryptor_state.ParseFromString(
      finalized_result.final_result_decryptor_state()));
  decryptor_state.mutable_server_state()
      ->mutable_client_sum_ahe_recover()
      ->clear_poly();
  EXPECT_THAT(FinalResultDecryptor::CreateFromSerialized(
                  decryptor_state.SerializeAsString()),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

}  // namespace
}  // namespace willow
}  // namespace secure_aggregation
