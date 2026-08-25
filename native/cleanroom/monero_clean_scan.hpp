#pragma once

#include "monero_clean_crypto.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace altbase::monero_clean {

struct ScanKeys {
  Bytes32 private_spend{};
  Bytes32 private_view{};
  Bytes32 public_spend{};
};

struct OwnedOutput {
  std::string transaction_id;
  std::uint64_t output_index = 0;
  std::uint64_t global_index = 0;
  std::uint64_t amount = 0;
  std::uint64_t height = 0;
  std::uint64_t timestamp = 0;
  std::uint64_t unlock_height = 0;
  std::string public_key;
  std::string secret_key;
  std::string key_image;
  std::string mask;
  bool spent = false;
  std::string spent_transaction_id;
};

struct WalletTransaction {
  std::string transaction_id;
  bool incoming = true;
  std::uint64_t amount = 0;
  std::uint64_t fee = 0;
  std::uint64_t height = 0;
  std::uint64_t timestamp = 0;
};

struct ScanState {
  std::uint64_t last_scanned_height = 0;
  std::vector<OwnedOutput> outputs;
  std::vector<WalletTransaction> transactions;
};

struct ScannableOutput {
  std::uint64_t amount = 0;
  Bytes32 public_key{};
  bool has_view_tag = false;
  std::uint8_t view_tag = 0;
};

struct ScannableTransaction {
  std::string transaction_id;
  std::uint64_t height = 0;
  std::uint64_t timestamp = 0;
  std::uint64_t unlock_time = 0;
  bool coinbase = false;
  std::uint8_t ring_type = 0;
  std::uint64_t fee = 0;
  std::vector<std::string> input_images;
  std::vector<std::uint8_t> extra;
  std::vector<ScannableOutput> outputs;
  std::vector<std::array<std::uint8_t, 8>> encoded_amounts;
  std::vector<std::uint64_t> global_indices;
};

ScanState parse_scan_state(const std::string& json);
void prune_scan_state(ScanState& state, std::uint64_t from_height);
void apply_scannable_transactions(
  ScanState& state,
  const ScanKeys& keys,
  const std::vector<ScannableTransaction>& transactions,
  std::uint64_t tip_height
);

std::uint64_t wallet_balance(const ScanState& state);
std::uint64_t wallet_spendable(const ScanState& state, std::uint64_t tip_height);
std::string scan_state_json(const ScanState& state);
std::string wallet_transactions_json(const ScanState& state, std::uint64_t tip_height);
std::string decimal_from_atomic(std::uint64_t value);

}  // namespace altbase::monero_clean
