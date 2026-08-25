#pragma once

#include "monero_clean_crypto.hpp"
#include "monero_clean_scan.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace altbase::monero_clean {

struct RingMember {
  std::uint64_t global_index = 0;
  Bytes32 public_key{};
  Bytes32 commitment{};
};

struct SpendSource {
  OwnedOutput output;
  std::vector<RingMember> ring;
};

struct SpendKeys {
  Bytes32 private_spend{};
  Bytes32 public_spend{};
  Bytes32 public_view{};
};

struct BuiltTransaction {
  std::string blob;
  std::string transaction_id;
  Bytes32 signing_message{};
  Bytes32 prefix_hash{};
  Bytes32 base_hash{};
  Bytes32 proof_hash{};
  std::uint64_t amount = 0;
  std::uint64_t fee = 0;
};

std::uint64_t atomic_amount(std::string value);

BuiltTransaction build_transaction(
  const SpendKeys& keys,
  const std::string& destination,
  std::uint64_t requested_amount,
  std::uint64_t fee,
  bool send_max,
  std::vector<SpendSource> sources
);

}  // namespace altbase::monero_clean
