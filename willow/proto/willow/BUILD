# Copyright 2025 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

load("@protobuf//bazel:cc_proto_library.bzl", "cc_proto_library")
load("@protobuf//bazel:java_proto_library.bzl", "java_proto_library")
load("@protobuf//bazel:proto_library.bzl", "proto_library")
load("@protobuf//bazel:py_proto_library.bzl", "py_proto_library")
load("@protobuf//rust:defs.bzl", "rust_proto_library")

package(
    default_visibility = ["//visibility:public"],
)

proto_library(
    name = "auth_token_proto",
    srcs = ["auth_token.proto"],
    deps = [
        "@protobuf//:timestamp_proto",
        
    ],
)

cc_proto_library(
    name = "auth_token_cc_proto",
    deps = [":auth_token_proto"],
)

proto_library(
    name = "committee_selector_proto",
    srcs = ["committee_selector.proto"],
    deps = [
        "@protobuf//:any_proto",
        "@protobuf//:timestamp_proto",
        
    ],
)

cc_proto_library(
    name = "committee_selector_cc_proto",
    deps = [":committee_selector_proto"],
)

proto_library(
    name = "reputable_decryptor_proto",
    srcs = ["reputable_decryptor.proto"],
    deps = [
        ":aggregation_config_proto",
        ":messages_proto",
        
        "//willow/proto/shell:shell_ciphertexts_proto",
    ],
)

cc_proto_library(
    name = "reputable_decryptor_cc_proto",
    deps = [":reputable_decryptor_proto"],
)

proto_library(
    name = "aggregation_config_proto",
    srcs = ["aggregation_config.proto"],
)

cc_proto_library(
    name = "aggregation_config_cc_proto",
    deps = [":aggregation_config_proto"],
)

rust_proto_library(
    name = "aggregation_config_rust_proto",
    deps = [":aggregation_config_proto"],
)

proto_library(
    name = "decryptor_proto",
    srcs = ["decryptor.proto"],
    deps = [
        "@protobuf//:timestamp_proto",
    ],
)

cc_proto_library(
    name = "decryptor_cc_proto",
    deps = [":decryptor_proto"],
)

proto_library(
    name = "key_proto",
    srcs = ["key.proto"],
    deps = [
        "@protobuf//:timestamp_proto",
    ],
)

cc_proto_library(
    name = "key_cc_proto",
    deps = [":key_proto"],
)

rust_proto_library(
    name = "key_rust_proto",
    deps = [":key_proto"],
)

java_proto_library(
    name = "key_java_proto",
    visibility = [
        "//visibility:public",
    ],
    deps = [":key_proto"],
)

proto_library(
    name = "input_spec_proto",
    srcs = ["input_spec.proto"],
    deps = [
        "@protobuf//:duration_proto",
        "@protobuf//:timestamp_proto",
    ],
)

cc_proto_library(
    name = "input_spec_cc_proto",
    deps = [":input_spec_proto"],
)

py_proto_library(
    name = "input_spec_py_pb2",
    visibility = ["//visibility:public"],
    deps = [":input_spec_proto"],
)

java_proto_library(
    name = "input_spec_java_proto",
    visibility = [
        "//visibility:public",
    ],
    deps = [":input_spec_proto"],
)

proto_library(
    name = "messages_proto",
    srcs = ["messages.proto"],
    deps = [
        ":aggregation_config_proto",
        "//willow/proto/shell:shell_ciphertexts_proto",
        "//willow/proto/zk:proofs_proto",
    ],
)

cc_proto_library(
    name = "messages_cc_proto",
    deps = [":messages_proto"],
)

rust_proto_library(
    name = "messages_rust_proto",
    deps = [":messages_proto"],
)

proto_library(
    name = "multidecryptor_protocol_messages_proto",
    srcs = ["multidecryptor_protocol_messages.proto"],
    deps = [
        ":session_enums_proto",
        "@protobuf//:any_proto",
        "@protobuf//:timestamp_proto",
    ],
)

proto_library(
    name = "session_enums_proto",
    srcs = ["session_enums.proto"],
)

cc_proto_library(
    name = "session_enums_cc_proto",
    deps = [":session_enums_proto"],
)

cc_proto_library(
    name = "multidecryptor_protocol_messages_cc_proto",
    deps = [":multidecryptor_protocol_messages_proto"],
)

proto_library(
    name = "server_accumulator_proto",
    srcs = ["server_accumulator.proto"],
    deps = [
        ":aggregation_config_proto",
        ":messages_proto",
    ],
)

cc_proto_library(
    name = "server_accumulator_cc_proto",
    deps = [":server_accumulator_proto"],
)

rust_proto_library(
    name = "server_accumulator_rust_proto",
    deps = [":server_accumulator_proto"],
)
