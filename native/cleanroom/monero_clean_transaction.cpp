#include "monero_clean_transaction.hpp"

#include "monero_clean_proofs.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstring>
#include <limits>
#include <stdexcept>
#include <string_view>
#include <utility>

namespace altbase::monero_clean {
namespace {

struct Address {
  Bytes32 public_spend{};
  Bytes32 public_view{};
  bool subaddress = false;
  bool integrated = false;
  std::array<std::uint8_t, 8> payment_id{};
};

struct DestinationOutput {
  Address address;
  std::uint64_t amount = 0;
  Bytes32 derivation{};
  Bytes32 public_key{};
  Bytes32 commitment{};
  Bytes32 mask{};
  Bytes32 transaction_public_key{};
  std::array<std::uint8_t, 8> encrypted_amount{};
  std::uint8_t view_tag = 0;
};

constexpr std::array<std::size_t, 9> kEncodedBlockSize = {0, 2, 3, 5, 6, 7, 9, 10, 11};
constexpr std::string_view kBase58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

void append_varint(std::string& output, std::uint64_t value) {
  while (value >= 0x80U) {
    output.push_back(static_cast<char>((value & 0x7fU) | 0x80U));
    value >>= 7U;
  }
  output.push_back(static_cast<char>(value));
}

void append_key(std::string& output, const Bytes32& key) {
  output.append(reinterpret_cast<const char*>(key.data()), key.size());
}

std::size_t decoded_block_size(std::size_t encoded_size) {
  for (std::size_t size = 1; size < kEncodedBlockSize.size(); ++size) {
    if (kEncodedBlockSize[size] == encoded_size) return size;
  }
  throw std::runtime_error("address has an invalid base58 block");
}

std::vector<std::uint8_t> decode_address_bytes(const std::string& address) {
  if (address.empty()) throw std::runtime_error("destination address is required");
  std::vector<std::uint8_t> decoded;
  for (std::size_t offset = 0; offset < address.size();) {
    const auto remaining = address.size() - offset;
    const auto encoded_size = std::min<std::size_t>(11U, remaining);
    const auto block_size = decoded_block_size(encoded_size);
    std::uint64_t value = 0;
    for (std::size_t index = 0; index < encoded_size; ++index) {
      const auto digit = kBase58Alphabet.find(address[offset + index]);
      if (digit == std::string_view::npos) throw std::runtime_error("destination address contains invalid base58");
      if (value > (std::numeric_limits<std::uint64_t>::max() - digit) / 58U) {
        throw std::runtime_error("destination address block overflows");
      }
      value = value * 58U + digit;
    }
    const auto first = decoded.size();
    decoded.resize(first + block_size);
    for (std::size_t index = 0; index < block_size; ++index) {
      decoded[first + block_size - 1U - index] = static_cast<std::uint8_t>(value >> (index * 8U));
    }
    if (block_size < 8U && (value >> (block_size * 8U)) != 0) {
      throw std::runtime_error("destination address block is not canonical");
    }
    offset += encoded_size;
  }
  return decoded;
}

Address parse_address(const std::string& text) {
  const auto bytes = decode_address_bytes(text);
  if (bytes.size() != 69U && bytes.size() != 77U) {
    throw std::runtime_error("destination address has an unsupported length");
  }
  const auto checksum = keccak_256(bytes.data(), bytes.size() - 4U);
  if (!std::equal(checksum.begin(), checksum.begin() + 4, bytes.end() - 4)) {
    throw std::runtime_error("destination address checksum is invalid");
  }
  Address address;
  if (bytes[0] == 18U && bytes.size() == 69U) {
  } else if (bytes[0] == 19U && bytes.size() == 77U) {
    address.integrated = true;
  } else if (bytes[0] == 42U && bytes.size() == 69U) {
    address.subaddress = true;
  } else {
    throw std::runtime_error("destination address is not a mainnet Monero address");
  }
  std::copy_n(bytes.begin() + 1, 32, address.public_spend.begin());
  std::copy_n(bytes.begin() + 33, 32, address.public_view.begin());
  if (address.integrated) std::copy_n(bytes.begin() + 65, 8, address.payment_id.begin());
  return address;
}

Bytes32 hash_three(const Bytes32& first, const Bytes32& second, const Bytes32& third) {
  std::array<std::uint8_t, 96> material{};
  std::copy(first.begin(), first.end(), material.begin());
  std::copy(second.begin(), second.end(), material.begin() + 32U);
  std::copy(third.begin(), third.end(), material.begin() + 64U);
  return keccak_256(material.data(), material.size());
}

Bytes32 proof_elements_hash(const BulletproofPlus& proof) {
  std::vector<Bytes32> values{proof.A, proof.A1, proof.B, proof.r1, proof.s1, proof.d1};
  values.insert(values.end(), proof.L.begin(), proof.L.end());
  values.insert(values.end(), proof.R.begin(), proof.R.end());
  std::vector<std::uint8_t> bytes;
  bytes.reserve(values.size() * 32U);
  for (const auto& value : values) bytes.insert(bytes.end(), value.begin(), value.end());
  return keccak_256(bytes.data(), bytes.size());
}

std::string serialize_proof(const BulletproofPlus& proof) {
  std::string output;
  append_key(output, proof.A);
  append_key(output, proof.A1);
  append_key(output, proof.B);
  append_key(output, proof.r1);
  append_key(output, proof.s1);
  append_key(output, proof.d1);
  append_varint(output, proof.L.size());
  for (const auto& value : proof.L) append_key(output, value);
  append_varint(output, proof.R.size());
  for (const auto& value : proof.R) append_key(output, value);
  return output;
}

std::vector<std::uint64_t> relative_offsets(const std::vector<RingMember>& ring) {
  std::vector<std::uint64_t> offsets;
  offsets.reserve(ring.size());
  std::uint64_t previous = 0;
  for (std::size_t index = 0; index < ring.size(); ++index) {
    const auto current = ring[index].global_index;
    if (index > 0 && current <= previous) throw std::runtime_error("ring indices are not strictly ordered");
    offsets.push_back(index == 0 ? current : current - previous);
    previous = current;
  }
  return offsets;
}

}  // namespace

std::uint64_t atomic_amount(std::string value) {
  while (!value.empty() && std::isspace(static_cast<unsigned char>(value.front()))) value.erase(value.begin());
  while (!value.empty() && std::isspace(static_cast<unsigned char>(value.back()))) value.pop_back();
  if (value.empty() || value.front() == '-') throw std::runtime_error("amount must be positive");
  const auto dot = value.find('.');
  if (dot != std::string::npos && value.find('.', dot + 1U) != std::string::npos) {
    throw std::runtime_error("amount has more than one decimal point");
  }
  const auto whole_text = dot == std::string::npos ? value : value.substr(0, dot);
  auto fraction = dot == std::string::npos ? std::string() : value.substr(dot + 1U);
  if (fraction.size() > 12U) throw std::runtime_error("amount has more than twelve decimal places");
  if ((!whole_text.empty() && !std::all_of(whole_text.begin(), whole_text.end(), ::isdigit))
      || !std::all_of(fraction.begin(), fraction.end(), ::isdigit)) {
    throw std::runtime_error("amount is not a decimal number");
  }
  std::uint64_t whole = 0;
  for (const auto digit_char : whole_text.empty() ? std::string("0") : whole_text) {
    const auto digit = static_cast<unsigned>(digit_char - '0');
    if (whole > (std::numeric_limits<std::uint64_t>::max() - digit) / 10U) {
      throw std::runtime_error("amount is too large");
    }
    whole = whole * 10U + digit;
  }
  constexpr std::uint64_t scale = 1000000000000ULL;
  if (whole > std::numeric_limits<std::uint64_t>::max() / scale) throw std::runtime_error("amount is too large");
  while (fraction.size() < 12U) fraction.push_back('0');
  std::uint64_t fractional = 0;
  for (const auto digit_char : fraction) fractional = fractional * 10U + static_cast<unsigned>(digit_char - '0');
  const auto scaled = whole * scale;
  if (scaled > std::numeric_limits<std::uint64_t>::max() - fractional) throw std::runtime_error("amount is too large");
  return scaled + fractional;
}

BuiltTransaction build_transaction(
  const SpendKeys& keys,
  const std::string& destination_text,
  std::uint64_t requested_amount,
  std::uint64_t fee,
  bool send_max,
  std::vector<SpendSource> sources
) {
  if (sources.empty()) throw std::runtime_error("not enough spendable funds");
  std::uint64_t total_input = 0;
  for (auto& source : sources) {
    if (source.ring.size() != 16U) throw std::runtime_error("each input must have a sixteen-member ring");
    std::sort(source.ring.begin(), source.ring.end(), [](const auto& left, const auto& right) {
      return left.global_index < right.global_index;
    });
    if (total_input > std::numeric_limits<std::uint64_t>::max() - source.output.amount) {
      throw std::runtime_error("input amount overflow");
    }
    total_input += source.output.amount;
  }
  if (total_input <= fee) throw std::runtime_error("not enough spendable funds for the fee");
  const auto amount = send_max ? total_input - fee : requested_amount;
  if (amount == 0 || amount > total_input - fee) throw std::runtime_error("not enough spendable funds");
  const auto change = total_input - fee - amount;

  const auto destination = parse_address(destination_text);
  Address change_address;
  change_address.public_spend = keys.public_spend;
  change_address.public_view = keys.public_view;
  std::vector<DestinationOutput> outputs{{destination, amount}};
  if (change > 0) outputs.push_back({change_address, change});
  if (outputs.size() == 1U) {
    // Current Monero consensus requires at least two outputs for an RCT
    // transaction.  With exact-spend there is no change, so create the same
    // zero-valued dummy destination used by the reference wallet.
    Address dummy;
    dummy.public_spend = public_key_from_secret(secure_random_scalar());
    dummy.public_view = public_key_from_secret(secure_random_scalar());
    outputs.push_back({dummy, 0U});
  }
  const auto shuffle = secure_random_scalar();
  if (outputs.size() == 2U && (shuffle[0] & 1U) != 0) std::swap(outputs[0], outputs[1]);

  const auto transaction_secret = secure_random_scalar();
  const auto primary_public_key = public_key_from_secret(transaction_secret);
  bool needs_additional_keys = false;
  for (const auto& output : outputs) needs_additional_keys = needs_additional_keys || output.address.subaddress;
  std::vector<Bytes32> output_masks;
  std::vector<std::uint64_t> output_amounts;
  output_masks.reserve(outputs.size());
  output_amounts.reserve(outputs.size());
  for (std::size_t index = 0; index < outputs.size(); ++index) {
    auto& output = outputs[index];
    output.derivation = key_derivation(output.address.public_view, transaction_secret);
    output.public_key = derive_output_public_key(output.derivation, index, output.address.public_spend);
    output.view_tag = derive_view_tag(output.derivation, index);
    output.mask = commitment_mask(output.derivation, index);
    output.commitment = amount_commitment(output.mask, output.amount);
    output.encrypted_amount = encode_compact_amount(output.derivation, index, output.amount);
    output.transaction_public_key = output.address.subaddress
      ? point_scalar_mul(output.address.public_spend, transaction_secret)
      : primary_public_key;
    output_masks.push_back(output.mask);
    output_amounts.push_back(output.amount);
  }

  std::vector<std::uint8_t> extra;
  extra.push_back(1U);
  extra.insert(extra.end(), primary_public_key.begin(), primary_public_key.end());
  if (destination.integrated) {
    const auto payment_derivation = key_derivation(destination.public_view, transaction_secret);
    std::array<std::uint8_t, 33> material{};
    std::copy(payment_derivation.begin(), payment_derivation.end(), material.begin());
    material[32] = 0x8dU;
    const auto payment_mask = keccak_256(material.data(), material.size());
    extra.push_back(2U);
    extra.push_back(9U);
    extra.push_back(1U);
    for (std::size_t index = 0; index < destination.payment_id.size(); ++index) {
      extra.push_back(destination.payment_id[index] ^ payment_mask[index]);
    }
  }
  if (needs_additional_keys) {
    extra.push_back(4U);
    std::string count;
    append_varint(count, outputs.size());
    extra.insert(extra.end(), count.begin(), count.end());
    for (const auto& output : outputs) {
      extra.insert(extra.end(), output.transaction_public_key.begin(), output.transaction_public_key.end());
    }
  }

  std::sort(sources.begin(), sources.end(), [](const auto& left, const auto& right) {
    return left.output.key_image > right.output.key_image;
  });
  std::string prefix;
  append_varint(prefix, 2U);
  append_varint(prefix, 0U);
  append_varint(prefix, sources.size());
  for (const auto& source : sources) {
    prefix.push_back(2);
    append_varint(prefix, 0U);
    const auto offsets = relative_offsets(source.ring);
    append_varint(prefix, offsets.size());
    for (const auto offset : offsets) append_varint(prefix, offset);
    append_key(prefix, bytes32_from_hex(source.output.key_image));
  }
  append_varint(prefix, outputs.size());
  for (const auto& output : outputs) {
    append_varint(prefix, 0U);
    prefix.push_back(3);
    append_key(prefix, output.public_key);
    prefix.push_back(static_cast<char>(output.view_tag));
  }
  append_varint(prefix, extra.size());
  prefix.append(reinterpret_cast<const char*>(extra.data()), extra.size());

  std::vector<Bytes32> pseudo_masks(sources.size());
  auto prior_mask_sum = scalar_from_uint64(0);
  auto output_mask_sum = scalar_from_uint64(0);
  for (const auto& mask : output_masks) output_mask_sum = scalar_add_mod(output_mask_sum, mask);
  for (std::size_t index = 0; index + 1U < sources.size(); ++index) {
    pseudo_masks[index] = secure_random_scalar();
    prior_mask_sum = scalar_add_mod(prior_mask_sum, pseudo_masks[index]);
  }
  pseudo_masks.back() = scalar_sub_mod(output_mask_sum, prior_mask_sum);
  std::vector<Bytes32> pseudo_outputs;
  pseudo_outputs.reserve(sources.size());
  for (std::size_t index = 0; index < sources.size(); ++index) {
    pseudo_outputs.push_back(amount_commitment(pseudo_masks[index], sources[index].output.amount));
  }

  const auto proof = create_bulletproof_plus(output_amounts, output_masks);
  std::string base;
  base.push_back(6);
  append_varint(base, fee);
  for (const auto& output : outputs) {
    base.append(reinterpret_cast<const char*>(output.encrypted_amount.data()), output.encrypted_amount.size());
  }
  for (const auto& output : outputs) append_key(base, output.commitment);
  const auto prefix_hash = keccak_256(reinterpret_cast<const std::uint8_t*>(prefix.data()), prefix.size());
  const auto base_hash = keccak_256(reinterpret_cast<const std::uint8_t*>(base.data()), base.size());
  const auto signing_message = hash_three(prefix_hash, base_hash, proof_elements_hash(proof));

  std::vector<ClsagSignature> signatures;
  signatures.reserve(sources.size());
  for (std::size_t source_index = 0; source_index < sources.size(); ++source_index) {
    const auto& source = sources[source_index];
    std::vector<Bytes32> public_keys;
    std::vector<Bytes32> original_commitments;
    std::vector<Bytes32> adjusted_commitments;
    public_keys.reserve(source.ring.size());
    original_commitments.reserve(source.ring.size());
    adjusted_commitments.reserve(source.ring.size());
    std::size_t real_index = source.ring.size();
    for (std::size_t ring_index = 0; ring_index < source.ring.size(); ++ring_index) {
      const auto& member = source.ring[ring_index];
      public_keys.push_back(member.public_key);
      original_commitments.push_back(member.commitment);
      adjusted_commitments.push_back(point_sub_keys(member.commitment, pseudo_outputs[source_index]));
      if (member.global_index == source.output.global_index) real_index = ring_index;
    }
    if (real_index == source.ring.size()
        || public_keys[real_index] != bytes32_from_hex(source.output.public_key)
        || original_commitments[real_index] != amount_commitment(
          bytes32_from_hex(source.output.mask), source.output.amount)) {
      throw std::runtime_error("real output is missing from its ring");
    }
    signatures.push_back(create_clsag(
      signing_message, public_keys, adjusted_commitments,
      bytes32_from_hex(source.output.secret_key),
      scalar_sub_mod(bytes32_from_hex(source.output.mask), pseudo_masks[source_index]),
      original_commitments, pseudo_outputs[source_index], real_index
    ));
  }

  std::string prunable;
  append_varint(prunable, 1U);
  prunable += serialize_proof(proof);
  for (const auto& signature : signatures) {
    for (const auto& response : signature.responses) append_key(prunable, response);
    append_key(prunable, signature.challenge);
    append_key(prunable, signature.commitment_image_divided_by_eight);
  }
  for (const auto& pseudo_output : pseudo_outputs) append_key(prunable, pseudo_output);

  const auto prunable_hash = keccak_256(reinterpret_cast<const std::uint8_t*>(prunable.data()), prunable.size());
  BuiltTransaction result;
  result.blob = prefix + base + prunable;
  result.transaction_id = hex(hash_three(prefix_hash, base_hash, prunable_hash));
  result.signing_message = signing_message;
  result.prefix_hash = prefix_hash;
  result.base_hash = base_hash;
  result.proof_hash = proof_elements_hash(proof);
  result.amount = amount;
  result.fee = fee;
  return result;
}

}  // namespace altbase::monero_clean
