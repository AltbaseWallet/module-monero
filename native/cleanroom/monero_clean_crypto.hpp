#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace altbase::monero_clean {

using Bytes32 = std::array<std::uint8_t, 32>;

Bytes32 keccak_256(const std::uint8_t* data, std::size_t size);
Bytes32 keccak_256(std::string_view value);
Bytes32 sha256(const std::uint8_t* data, std::size_t size);
Bytes32 sha256(std::string_view value);
Bytes32 reduce_scalar(Bytes32 value);
Bytes32 scalar_from_uint64(std::uint64_t value);
Bytes32 scalar_add_mod(const Bytes32& left, const Bytes32& right);
Bytes32 scalar_sub_mod(const Bytes32& left, const Bytes32& right);
Bytes32 scalar_mul_mod(const Bytes32& left, const Bytes32& right);
Bytes32 scalar_inverse(const Bytes32& value);
Bytes32 hash_to_scalar(const std::uint8_t* data, std::size_t size);
Bytes32 hash_to_scalar(const std::vector<Bytes32>& values);
Bytes32 public_key_from_secret(const Bytes32& secret);
Bytes32 point_add_keys(const Bytes32& left, const Bytes32& right);
Bytes32 point_sub_keys(const Bytes32& left, const Bytes32& right);
Bytes32 point_scalar_mul(const Bytes32& point, const Bytes32& scalar);
Bytes32 map_to_point(const Bytes32& uniform_bytes);
Bytes32 hash_to_point(const Bytes32& value);
Bytes32 value_generator();
Bytes32 amount_commitment(const Bytes32& mask, std::uint64_t amount);
Bytes32 key_derivation(const Bytes32& transaction_public_key, const Bytes32& private_view_key);
Bytes32 derivation_scalar(const Bytes32& derivation, std::uint64_t output_index);
Bytes32 derive_output_public_key(
  const Bytes32& derivation,
  std::uint64_t output_index,
  const Bytes32& public_spend_key
);
Bytes32 derive_output_secret_key(
  const Bytes32& derivation,
  std::uint64_t output_index,
  const Bytes32& private_spend_key
);
std::uint8_t derive_view_tag(const Bytes32& derivation, std::uint64_t output_index);
std::uint64_t decode_compact_amount(
  const Bytes32& derivation,
  std::uint64_t output_index,
  const std::array<std::uint8_t, 8>& encrypted_amount
);
std::array<std::uint8_t, 8> encode_compact_amount(
  const Bytes32& derivation,
  std::uint64_t output_index,
  std::uint64_t amount
);
Bytes32 commitment_mask(const Bytes32& derivation, std::uint64_t output_index);
Bytes32 key_image(const Bytes32& output_public_key, const Bytes32& output_secret_key);

std::string hex(const std::uint8_t* data, std::size_t size);
std::string hex(const Bytes32& value);
Bytes32 bytes32_from_hex(std::string_view value);
std::string mainnet_address(const Bytes32& public_spend, const Bytes32& public_view);

}  // namespace altbase::monero_clean
