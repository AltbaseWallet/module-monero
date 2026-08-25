#pragma once

#include "monero_clean_crypto.hpp"

#include <cstddef>
#include <cstdint>
#include <vector>

namespace altbase::monero_clean {

struct BulletproofPlus {
  std::vector<Bytes32> commitments_divided_by_eight;
  Bytes32 A{};
  Bytes32 A1{};
  Bytes32 B{};
  Bytes32 r1{};
  Bytes32 s1{};
  Bytes32 d1{};
  std::vector<Bytes32> L;
  std::vector<Bytes32> R;
};

struct ClsagSignature {
  std::vector<Bytes32> responses;
  Bytes32 challenge{};
  Bytes32 commitment_image_divided_by_eight{};
  Bytes32 key_image{};
};

Bytes32 secure_random_scalar();

BulletproofPlus create_bulletproof_plus(
  const std::vector<std::uint64_t>& amounts,
  const std::vector<Bytes32>& masks
);

ClsagSignature create_clsag(
  const Bytes32& message,
  const std::vector<Bytes32>& public_keys,
  const std::vector<Bytes32>& commitments,
  const Bytes32& output_secret_key,
  const Bytes32& mask_difference,
  const std::vector<Bytes32>& original_commitments,
  const Bytes32& commitment_offset,
  std::size_t real_index
);

}  // namespace altbase::monero_clean
