# Copyright 2025 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

load("@cxx.rs//tools/bazel:rust_cxx_bridge.bzl", "rust_cxx_bridge")
load("@rules_cc//cc:cc_library.bzl", "cc_library")
load("@rules_cc//cc:cc_test.bzl", "cc_test")
load("@rules_rust//rust:defs.bzl", "rust_library", "rust_test")

package(
    default_applicable_licenses = [
    ],
    default_visibility = ["//visibility:public"],
)

rust_library(
    name = "proto_serialization_traits",
    srcs = [
        "proto_serialization.rs",
    ],
    deps = [
        "@protobuf//rust:protobuf",
        "//ffi_utils:status",
    ],
)

rust_library(
    name = "aggregation_config",
    srcs = [
        "aggregation_config.rs",
    ],
    deps = [
        ":proto_serialization_traits",
        "@protobuf//rust:protobuf",
        "//ffi_utils:status",
        "//willow/proto/willow:aggregation_config_rust_proto",
    ],
)

rust_test(
    name = "aggregation_config_test",
    crate = ":aggregation_config",
    deps = [
        ":aggregation_config",
        "@crate_index//:googletest",
        "//willow/testing_utils",
    ],
)

cc_library(
    name = "server_accumulator",
    srcs = ["server_accumulator.cc"],
    hdrs = ["server_accumulator.h"],
    deps = [
        ":server_accumulator_cxx",
        "@abseil-cpp//absl/memory",
        "@abseil-cpp//absl/status",
        "@abseil-cpp//absl/status:statusor",
        "@cxx.rs//:core",
        "//ffi_utils:status_macros",
        "//willow/input_encoding:codec",
        "//willow/proto/willow:aggregation_config_cc_proto",
        "//willow/proto/willow:messages_cc_proto",
        "//willow/proto/willow:server_accumulator_cc_proto",
    ],
)

cc_test(
    name = "server_accumulator_test",
    srcs = ["server_accumulator_test.cc"],
    deps = [
        ":client_cc",
        ":server_accumulator",
        "@googletest//:gtest_main",
        "@abseil-cpp//absl/status",
        "@abseil-cpp//absl/status:statusor",
        "@shell-encryption//shell_encryption/rns:rns_serialization_cc_proto",
        "//ffi_utils:status_matchers",
        "//willow/input_encoding:codec",
        "//willow/proto/shell:shell_ciphertexts_cc_proto",
        "//willow/proto/willow:aggregation_config_cc_proto",
        "//willow/proto/willow:messages_cc_proto",
        "//willow/proto/willow:server_accumulator_cc_proto",
        "//willow/testing_utils:shell_testing_decryptor_cc",
    ],
)

rust_cxx_bridge(
    name = "server_accumulator_cxx",
    src = "server_accumulator.rs",
    deps = [
        ":server_accumulator_rust",
        "//ffi_utils:status_cxx",
    ],
)

rust_library(
    name = "server_accumulator_rust",
    srcs = ["server_accumulator.rs"],
    deps = [
        ":aggregation_config",
        "@protobuf//rust:protobuf",
        "@cxx.rs//:cxx",
        "@crate_index//:rangemap",
        "//ffi_utils:status",
        "//willow/proto/willow:aggregation_config_rust_proto",
        "//willow/proto/willow:messages_rust_proto",
        "//willow/proto/willow:server_accumulator_rust_proto",
        "//willow/crypto:ahe_traits",
        "//willow/crypto:kahe_traits",
        "//willow/crypto:shell_kahe",
        "//willow/crypto:shell_parameters",
        "//willow/crypto:shell_vahe",
        "//willow/crypto:vahe_traits",
        "//willow/protocol:messages",
        "//willow/protocol:accumulator_traits",
        "//willow/protocol:default_accumulator",
        "//willow/protocol:default_verifier",
        "//willow/protocol:verifier_traits",
        ":proto_serialization_traits",
    ],
)

rust_test(
    name = "server_accumulator_rust_test",
    crate = ":server_accumulator_rust",
    deps = [
        ":server_accumulator_rust",
        "@crate_index//:googletest",
        "//ffi_utils:status",
        "//ffi_utils:status_matchers_rs",
        "//willow/testing_utils",
    ],
)

rust_library(
    name = "client",
    srcs = ["client.rs"],
    deps = [
        ":aggregation_config",
        ":proto_serialization_traits",
        "@protobuf//rust:protobuf",
        "@cxx.rs//:cxx",
        "//ffi_utils:status",
        "//willow/crypto:ahe_traits",
        "//willow/crypto:kahe_traits",
        "//willow/crypto:prng_traits",
        "//willow/crypto:shell_ahe",
        "//willow/crypto:shell_kahe",
        "//willow/crypto:shell_parameters",
        "//willow/crypto:shell_vahe",
        "//willow/crypto:single_thread_hkdf",
        "//willow/crypto:vahe_traits",
        "//willow/proto/shell:shell_ciphertexts_rust_proto",
        "//willow/proto/willow:aggregation_config_rust_proto",
        "//willow/proto/willow:messages_rust_proto",
        "//willow/protocol:client_traits",
        "//willow/protocol:default_client",
        "//willow/protocol:messages",
    ],
)

rust_cxx_bridge(
    name = "client_cxx",
    src = "client.rs",
    deps = [
        ":client",
        "//ffi_utils:status_cxx",
    ],
)

cc_library(
    name = "client_cc",
    srcs = ["client.cc"],
    hdrs = ["client.h"],
    deps = [
        ":client_cxx",
        "@abseil-cpp//absl/status",
        "@abseil-cpp//absl/status:statusor",
        "@abseil-cpp//absl/strings:string_view",
        "@abseil-cpp//absl/time",
        "@cxx.rs//:core",
        "//ffi_utils:cxx_utils",
        "//ffi_utils:status_macros",
        "//willow/input_encoding:codec",
        "//willow/proto/shell:shell_ciphertexts_cc_proto",
        "//willow/proto/willow:aggregation_config_cc_proto",
        "//willow/proto/willow:input_spec_cc_proto",
        "//willow/proto/willow:messages_cc_proto",
        "//willow/proto/willow:server_accumulator_cc_proto",
    ],
)

cc_test(
    name = "client_test_cc",
    srcs = ["client_test.cc"],
    deps = [
        ":client_cc",
        "@googletest//:gtest_main",
        "@abseil-cpp//absl/status",
        "//ffi_utils:status_matchers",
        "//willow/input_encoding:codec",
        "//willow/proto/willow:aggregation_config_cc_proto",
        "//willow/proto/willow:input_spec_cc_proto",
        "//willow/testing_utils:shell_testing_decryptor_cc",
        "//willow/testing_utils:testing_utils_cc",
    ],
)

rust_library(
    name = "coordinator_rust",
    srcs = ["coordinator.rs"],
    deps = [
        ":aggregation_config",
        ":proto_serialization_traits",
        "@protobuf//rust:protobuf",
        "@cxx.rs//:cxx",
        "//ffi_utils:status",
        "//willow/crypto:ahe_traits",
        "//willow/crypto:kahe_traits",
        "//willow/crypto:shell_kahe",
        "//willow/crypto:shell_parameters",
        "//willow/crypto:shell_vahe",
        "//willow/crypto:vahe_traits",
        "//willow/proto/shell:shell_ciphertexts_rust_proto",
        "//willow/proto/willow:aggregation_config_rust_proto",
        "//willow/proto/willow:messages_rust_proto",
        "//willow/protocol:coordinator",
        "//willow/protocol:messages",
    ],
)

rust_test(
    name = "coordinator_rust_test",
    crate = ":coordinator_rust",
    deps = [
        "@crate_index//:googletest",
        "//willow/testing_utils",
    ],
)

rust_cxx_bridge(
    name = "coordinator_cxx",
    src = "coordinator.rs",
    deps = [
        ":coordinator_rust",
        "//ffi_utils:status_cxx",
    ],
)

cc_library(
    name = "coordinator",
    srcs = ["coordinator.cc"],
    hdrs = ["coordinator.h"],
    deps = [
        ":coordinator_cxx",
        "@abseil-cpp//absl/status",
        "@abseil-cpp//absl/status:statusor",
        "@abseil-cpp//absl/strings:string_view",
        "@abseil-cpp//absl/types:span",
        "@cxx.rs//:core",
        "//ffi_utils:cxx_utils",
        "//ffi_utils:status_macros",
        "//willow/proto/shell:shell_ciphertexts_cc_proto",
        "//willow/proto/willow:aggregation_config_cc_proto",
        "//willow/proto/willow:messages_cc_proto",
    ],
)

cc_test(
    name = "coordinator_test",
    srcs = ["coordinator_test.cc"],
    deps = [
        ":coordinator",
        "@googletest//:gtest_main",
        "@abseil-cpp//absl/status",
        "@abseil-cpp//absl/status:statusor",
        "//ffi_utils:status_matchers",
        "//willow/proto/shell:shell_ciphertexts_cc_proto",
        "//willow/proto/willow:aggregation_config_cc_proto",
        "//willow/proto/willow:messages_cc_proto",
        "//willow/testing_utils:shell_testing_decryptor_cc",
    ],
)

cc_test(
    name = "api_e2e_test",
    srcs = ["api_e2e_test.cc"],
    deps = [
        ":client_cc",
        ":coordinator",
        ":server_accumulator",
        "@googletest//:gtest_main",
        "//ffi_utils:status_matchers",
        "//willow/input_encoding:codec",
        "//willow/proto/willow:aggregation_config_cc_proto",
        "//willow/proto/willow:input_spec_cc_proto",
        "//willow/proto/willow:messages_cc_proto",
        "//willow/testing_utils:shell_testing_decryptor_cc",
        "//willow/testing_utils:testing_utils_cc",
    ],
)
