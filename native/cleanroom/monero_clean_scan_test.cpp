#include "monero_clean_scan.hpp"

#include <algorithm>
#include <array>
#include <iostream>
#include <stdexcept>

namespace {

std::array<std::uint8_t, 8> encrypted_amount(
  const altbase::monero_clean::Bytes32& derivation,
  std::uint64_t output_index,
  std::uint64_t amount
) {
  using namespace altbase::monero_clean;
  const auto amount_key = derivation_scalar(derivation, output_index);
  std::array<std::uint8_t, 38> material{};
  constexpr std::array<std::uint8_t, 6> domain = {'a', 'm', 'o', 'u', 'n', 't'};
  std::copy(domain.begin(), domain.end(), material.begin());
  std::copy(amount_key.begin(), amount_key.end(), material.begin() + 6);
  const auto mask = keccak_256(material.data(), material.size());
  std::array<std::uint8_t, 8> encrypted{};
  for (unsigned index = 0; index < 8; ++index) {
    encrypted[index] = static_cast<std::uint8_t>((amount >> (index * 8U)) ^ mask[index]);
  }
  return encrypted;
}

}  // namespace

int main() {
  using namespace altbase::monero_clean;

  ScanKeys keys;
  keys.private_spend = bytes32_from_hex("c33dca14a2a3d1a5044c4f754fa02ce74542f0d1ca1d3f78ffa5ce32adc8760f");
  keys.private_view = bytes32_from_hex("40179f4883daa65b4d80b617ca3309095e10ba974487c351ad9baf2435539209");
  keys.public_spend = public_key_from_secret(keys.private_spend);

  Bytes32 tx_secret{};
  tx_secret[0] = 7;
  const auto tx_public = public_key_from_secret(tx_secret);
  const auto derivation = key_derivation(tx_public, keys.private_view);
  const auto output_public = derive_output_public_key(derivation, 0, keys.public_spend);
  const auto view_tag = derive_view_tag(derivation, 0);
  constexpr std::uint64_t amount = 1234567890123ULL;
  const auto encoded_amount = encrypted_amount(derivation, 0, amount);

  const std::string incoming_id(64, '1');
  ScannableTransaction incoming;
  incoming.transaction_id = incoming_id;
  incoming.height = 100;
  incoming.timestamp = 1700000000;
  incoming.ring_type = 6;
  incoming.fee = 20000000;
  incoming.input_images.push_back(std::string(64, 'a'));
  incoming.extra.push_back(1);
  incoming.extra.insert(incoming.extra.end(), tx_public.begin(), tx_public.end());
  incoming.outputs.push_back({0, output_public, true, view_tag});
  incoming.encoded_amounts.push_back(encoded_amount);
  incoming.global_indices.push_back(777);

  ScanState state;
  apply_scannable_transactions(state, keys, {incoming}, 120);
  if (state.outputs.size() != 1 || state.transactions.size() != 1) throw std::runtime_error("incoming output not found");
  if (wallet_spendable(state, 109) != 0) throw std::runtime_error("incoming output unlocked too early");
  if (wallet_spendable(state, 110) != amount) throw std::runtime_error("incoming output did not mature without a restart");
  if (wallet_balance(state) != amount || wallet_spendable(state, 120) != amount) throw std::runtime_error("incoming balance mismatch");
  if (state.outputs[0].global_index != 777 || state.outputs[0].key_image.empty() || state.outputs[0].mask.empty()) {
    throw std::runtime_error("incoming metadata mismatch");
  }

  const auto restored = parse_scan_state(scan_state_json(state));
  if (restored.outputs.size() != 1 || wallet_balance(restored) != amount) throw std::runtime_error("scan state roundtrip mismatch");

  const std::string outgoing_id(64, '2');
  ScannableTransaction outgoing;
  outgoing.transaction_id = outgoing_id;
  outgoing.height = 121;
  outgoing.timestamp = 1700000120;
  outgoing.ring_type = 6;
  outgoing.fee = 20000000;
  outgoing.input_images.push_back(state.outputs[0].key_image);
  apply_scannable_transactions(state, keys, {outgoing}, 130);
  if (wallet_balance(state) != 0 || state.transactions.size() != 2 || state.transactions.back().incoming) {
    throw std::runtime_error("spent output was not recognized");
  }
  if (state.transactions.back().amount != amount - 20000000ULL) throw std::runtime_error("outgoing amount mismatch");

  std::cout << "monero_clean_scan: all vectors passed\n";
}
