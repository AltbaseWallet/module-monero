#include "monero_clean_scan.hpp"

#include "monero_clean_json.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <limits>
#include <map>
#include <set>
#include <stdexcept>

namespace altbase::monero_clean {
namespace {

constexpr std::uint64_t kAtomicUnits = 1000000000000ULL;
constexpr std::uint64_t kSpendableAge = 10;
constexpr std::uint64_t kCoinbaseAge = 60;
constexpr std::uint64_t kMaxBlockHeight = 500000000ULL;

std::string json_escape(const std::string& value) {
  std::string output;
  output.reserve(value.size() + 8);
  for (const auto byte : value) {
    const auto c = static_cast<unsigned char>(byte);
    switch (c) {
      case '"': output += "\\\""; break;
      case '\\': output += "\\\\"; break;
      case '\b': output += "\\b"; break;
      case '\f': output += "\\f"; break;
      case '\n': output += "\\n"; break;
      case '\r': output += "\\r"; break;
      case '\t': output += "\\t"; break;
      default:
        if (c < 0x20U) output.push_back(' ');
        else output.push_back(static_cast<char>(c));
    }
  }
  return output;
}

std::uint64_t optional_uint(const JsonValue& object, std::string_view key, std::uint64_t fallback = 0) {
  const auto* value = object.find(key);
  return value ? value->uint64() : fallback;
}

std::string optional_text(const JsonValue& object, std::string_view key) {
  const auto* value = object.find(key);
  return value ? value->text() : std::string();
}

bool optional_bool(const JsonValue& object, std::string_view key, bool fallback = false) {
  const auto* value = object.find(key);
  return value ? value->boolean() : fallback;
}

std::uint64_t read_varint(const std::vector<std::uint8_t>& bytes, std::size_t& position) {
  std::uint64_t value = 0;
  unsigned shift = 0;
  while (position < bytes.size() && shift < 64) {
    const auto byte = bytes[position++];
    value |= static_cast<std::uint64_t>(byte & 0x7fU) << shift;
    if ((byte & 0x80U) == 0) return value;
    shift += 7;
  }
  throw std::runtime_error("invalid transaction extra varint");
}

Bytes32 read_key(const std::vector<std::uint8_t>& bytes, std::size_t& position) {
  if (position + 32U > bytes.size()) throw std::runtime_error("truncated transaction public key");
  Bytes32 key{};
  std::copy(bytes.begin() + static_cast<std::ptrdiff_t>(position),
            bytes.begin() + static_cast<std::ptrdiff_t>(position + 32U), key.begin());
  position += 32U;
  return key;
}

struct TransactionPublicKeys {
  std::vector<Bytes32> primary;
  std::vector<Bytes32> additional;
};

TransactionPublicKeys parse_transaction_public_keys(const std::vector<std::uint8_t>& bytes) {
  TransactionPublicKeys keys;
  std::size_t position = 0;
  while (position < bytes.size()) {
    const auto tag = bytes[position++];
    if (tag == 0) continue;
    if (tag == 1) {
      keys.primary.push_back(read_key(bytes, position));
      continue;
    }
    if (tag == 2 || tag == 3) {
      const auto size = read_varint(bytes, position);
      if (size > bytes.size() - position) throw std::runtime_error("truncated transaction extra field");
      position += static_cast<std::size_t>(size);
      continue;
    }
    if (tag == 4) {
      const auto count = read_varint(bytes, position);
      if (count > (bytes.size() - position) / 32U) throw std::runtime_error("truncated additional public keys");
      for (std::uint64_t index = 0; index < count; ++index) keys.additional.push_back(read_key(bytes, position));
      continue;
    }
    break;
  }
  return keys;
}

std::vector<Bytes32> public_key_candidates(
  const TransactionPublicKeys& keys,
  std::size_t output_index
) {
  std::vector<Bytes32> candidates = keys.primary;
  if (output_index < keys.additional.size()) candidates.push_back(keys.additional[output_index]);
  return candidates;
}

std::uint64_t output_unlock_height(
  std::uint64_t transaction_unlock,
  std::uint64_t block_height,
  bool coinbase
) {
  auto height = block_height + (coinbase ? kCoinbaseAge : kSpendableAge);
  if (transaction_unlock > 0 && transaction_unlock < kMaxBlockHeight) height = std::max(height, transaction_unlock);
  return height;
}

void upsert_transaction(ScanState& state, WalletTransaction transaction) {
  const auto found = std::find_if(state.transactions.begin(), state.transactions.end(), [&](const auto& existing) {
    return existing.transaction_id == transaction.transaction_id && existing.incoming == transaction.incoming;
  });
  if (found == state.transactions.end()) state.transactions.push_back(std::move(transaction));
  else *found = std::move(transaction);
}

void process_transaction(
  ScanState& state,
  const ScanKeys& keys,
  const ScannableTransaction& transaction,
  std::uint64_t tip_height
) {
  const auto& transaction_id = transaction.transaction_id;
  const auto block_height = transaction.height;
  const auto timestamp = transaction.timestamp;
  const auto public_keys = parse_transaction_public_keys(transaction.extra);

  std::uint64_t spent_amount = 0;
  for (auto& owned : state.outputs) {
    if (owned.spent) continue;
    if (std::find(transaction.input_images.begin(), transaction.input_images.end(), owned.key_image)
        == transaction.input_images.end()) continue;
    owned.spent = true;
    owned.spent_transaction_id = transaction_id;
    if (spent_amount > std::numeric_limits<std::uint64_t>::max() - owned.amount) {
      throw std::runtime_error("spent amount overflow");
    }
    spent_amount += owned.amount;
  }

  std::uint64_t received_amount = 0;
  for (std::size_t output_index = 0; output_index < transaction.outputs.size(); ++output_index) {
    const auto& output = transaction.outputs[output_index];
    const auto& output_key = output.public_key;

    bool ours = false;
    Bytes32 derivation{};
    for (const auto& transaction_key : public_key_candidates(public_keys, output_index)) {
      const auto candidate_derivation = key_derivation(transaction_key, keys.private_view);
      if (output.has_view_tag) {
        const auto tag = derive_view_tag(candidate_derivation, output_index);
        if (tag != output.view_tag) continue;
      }
      if (derive_output_public_key(candidate_derivation, output_index, keys.public_spend) != output_key) continue;
      derivation = candidate_derivation;
      ours = true;
      break;
    }
    if (!ours) continue;

    std::uint64_t amount = output.amount;
    if (amount == 0) {
      if (transaction.ring_type < 4 || output_index >= transaction.encoded_amounts.size()) {
        throw std::runtime_error("unsupported confidential amount format");
      }
      amount = decode_compact_amount(derivation, output_index, transaction.encoded_amounts[output_index]);
    }

    const auto secret = derive_output_secret_key(derivation, output_index, keys.private_spend);
    OwnedOutput owned;
    owned.transaction_id = transaction_id;
    owned.output_index = output_index;
    if (output_index < transaction.global_indices.size()) {
      owned.global_index = transaction.global_indices[output_index];
    }
    owned.amount = amount;
    owned.height = block_height;
    owned.timestamp = timestamp;
    owned.unlock_height = output_unlock_height(transaction.unlock_time, block_height, transaction.coinbase);
    owned.public_key = hex(output_key);
    owned.secret_key = hex(secret);
    owned.key_image = hex(key_image(output_key, secret));
    owned.mask = hex(commitment_mask(derivation, output_index));
    const auto duplicate = std::find_if(state.outputs.begin(), state.outputs.end(), [&](const auto& existing) {
      return existing.transaction_id == transaction_id && existing.output_index == output_index;
    });
    if (duplicate == state.outputs.end()) state.outputs.push_back(std::move(owned));
    else {
      const auto spent = duplicate->spent;
      const auto spent_transaction_id = duplicate->spent_transaction_id;
      *duplicate = std::move(owned);
      duplicate->spent = spent;
      duplicate->spent_transaction_id = spent_transaction_id;
    }
    if (received_amount > std::numeric_limits<std::uint64_t>::max() - amount) {
      throw std::runtime_error("received amount overflow");
    }
    received_amount += amount;
  }

  if (spent_amount > 0) {
    const auto change_and_fee = received_amount > std::numeric_limits<std::uint64_t>::max() - transaction.fee
      ? std::numeric_limits<std::uint64_t>::max() : received_amount + transaction.fee;
    const auto sent_amount = spent_amount > change_and_fee ? spent_amount - change_and_fee : 0;
    upsert_transaction(state, {transaction_id, false, sent_amount, transaction.fee, block_height, timestamp});
  } else if (received_amount > 0) {
    upsert_transaction(state, {transaction_id, true, received_amount, 0, block_height, timestamp});
  }
  state.last_scanned_height = std::max(state.last_scanned_height, std::min(block_height, tip_height));
}

}  // namespace

ScanState parse_scan_state(const std::string& json) {
  ScanState state;
  if (json.empty()) return state;
  const auto root = parse_json(json);
  if (optional_uint(root, "schema") != 3) return state;
  state.last_scanned_height = optional_uint(root, "lastScannedHeight");
  if (const auto* outputs = root.find("outputs")) {
    for (const auto& item : outputs->array()) {
      OwnedOutput output;
      output.transaction_id = optional_text(item, "txid");
      output.output_index = optional_uint(item, "outputIndex");
      output.global_index = optional_uint(item, "globalIndex");
      output.amount = optional_uint(item, "amount");
      output.height = optional_uint(item, "height");
      output.timestamp = optional_uint(item, "timestamp");
      output.unlock_height = optional_uint(item, "unlockHeight");
      output.public_key = optional_text(item, "publicKey");
      output.secret_key = optional_text(item, "secretKey");
      output.key_image = optional_text(item, "keyImage");
      output.mask = optional_text(item, "mask");
      output.spent = optional_bool(item, "spent");
      output.spent_transaction_id = optional_text(item, "spentTxid");
      if (!output.transaction_id.empty() && !output.public_key.empty() && !output.secret_key.empty()
          && !output.key_image.empty()) {
        state.outputs.push_back(std::move(output));
      }
    }
  }
  if (const auto* transactions = root.find("transactions")) {
    for (const auto& item : transactions->array()) {
      WalletTransaction transaction;
      transaction.transaction_id = optional_text(item, "txid");
      transaction.incoming = optional_text(item, "direction") != "outgoing";
      transaction.amount = optional_uint(item, "amount");
      transaction.fee = optional_uint(item, "fee");
      transaction.height = optional_uint(item, "height");
      transaction.timestamp = optional_uint(item, "timestamp");
      if (!transaction.transaction_id.empty()) state.transactions.push_back(std::move(transaction));
    }
  }
  return state;
}

void prune_scan_state(ScanState& state, std::uint64_t from_height) {
  state.outputs.erase(std::remove_if(state.outputs.begin(), state.outputs.end(), [&](const auto& output) {
    return output.height >= from_height;
  }), state.outputs.end());
  state.transactions.erase(std::remove_if(state.transactions.begin(), state.transactions.end(), [&](const auto& transaction) {
    return transaction.height >= from_height;
  }), state.transactions.end());
  for (auto& output : state.outputs) {
    if (output.spent_transaction_id.empty()) continue;
    const auto spend_still_known = std::any_of(state.transactions.begin(), state.transactions.end(), [&](const auto& transaction) {
      return transaction.transaction_id == output.spent_transaction_id;
    });
    if (!spend_still_known) {
      output.spent = false;
      output.spent_transaction_id.clear();
    }
  }
  state.last_scanned_height = from_height > 0 ? from_height - 1 : 0;
}

void apply_scannable_transactions(
  ScanState& state,
  const ScanKeys& keys,
  const std::vector<ScannableTransaction>& transactions,
  std::uint64_t tip_height
) {
  for (const auto& transaction : transactions) process_transaction(state, keys, transaction, tip_height);
}

std::uint64_t wallet_balance(const ScanState& state) {
  std::uint64_t value = 0;
  for (const auto& output : state.outputs) {
    if (output.spent) continue;
    if (value > std::numeric_limits<std::uint64_t>::max() - output.amount) throw std::runtime_error("wallet balance overflow");
    value += output.amount;
  }
  return value;
}

std::uint64_t wallet_spendable(const ScanState& state, std::uint64_t tip_height) {
  std::uint64_t value = 0;
  for (const auto& output : state.outputs) {
    if (output.spent || output.unlock_height > tip_height) continue;
    if (value > std::numeric_limits<std::uint64_t>::max() - output.amount) throw std::runtime_error("wallet spendable balance overflow");
    value += output.amount;
  }
  return value;
}

std::string scan_state_json(const ScanState& state) {
  std::string output = "{\"schema\":3,\"lastScannedHeight\":" + std::to_string(state.last_scanned_height)
    + ",\"outputs\":[";
  bool first = true;
  for (const auto& item : state.outputs) {
    if (!first) output.push_back(',');
    first = false;
    output += "{\"txid\":\"" + json_escape(item.transaction_id)
      + "\",\"outputIndex\":" + std::to_string(item.output_index)
      + ",\"globalIndex\":" + std::to_string(item.global_index)
      + ",\"amount\":" + std::to_string(item.amount)
      + ",\"height\":" + std::to_string(item.height)
      + ",\"timestamp\":" + std::to_string(item.timestamp)
      + ",\"unlockHeight\":" + std::to_string(item.unlock_height)
      + ",\"publicKey\":\"" + json_escape(item.public_key)
      + "\",\"secretKey\":\"" + json_escape(item.secret_key)
      + "\",\"keyImage\":\"" + json_escape(item.key_image)
      + "\",\"mask\":\"" + json_escape(item.mask)
      + "\",\"spent\":" + (item.spent ? "true" : "false")
      + ",\"spentTxid\":\"" + json_escape(item.spent_transaction_id) + "\"}";
  }
  output += "],\"transactions\":[";
  first = true;
  for (const auto& item : state.transactions) {
    if (!first) output.push_back(',');
    first = false;
    output += "{\"txid\":\"" + json_escape(item.transaction_id)
      + "\",\"direction\":\"" + (item.incoming ? "incoming" : "outgoing")
      + "\",\"amount\":" + std::to_string(item.amount)
      + ",\"fee\":" + std::to_string(item.fee)
      + ",\"height\":" + std::to_string(item.height)
      + ",\"timestamp\":" + std::to_string(item.timestamp) + "}";
  }
  output += "]}";
  return output;
}

std::string decimal_from_atomic(std::uint64_t value) {
  const auto whole = value / kAtomicUnits;
  const auto fraction = value % kAtomicUnits;
  if (fraction == 0) return std::to_string(whole);
  auto digits = std::to_string(fraction);
  std::string result = std::to_string(whole) + '.' + std::string(12U - digits.size(), '0') + digits;
  while (!result.empty() && result.back() == '0') result.pop_back();
  return result;
}

std::string wallet_transactions_json(const ScanState& state, std::uint64_t tip_height) {
  std::vector<WalletTransaction> sorted = state.transactions;
  std::sort(sorted.begin(), sorted.end(), [](const auto& left, const auto& right) {
    if (left.height != right.height) return left.height > right.height;
    return left.transaction_id < right.transaction_id;
  });
  std::string output = "[";
  bool first = true;
  for (const auto& item : sorted) {
    if (!first) output.push_back(',');
    first = false;
    const auto confirmations = tip_height >= item.height ? tip_height - item.height : 0;
    const auto direction = item.incoming ? "incoming" : "outgoing";
    output += "{\"id\":\"" + json_escape(item.transaction_id)
      + "\",\"txid\":\"" + json_escape(item.transaction_id)
      + "\",\"type\":\"" + direction
      + "\",\"direction\":\"" + direction
      + "\",\"amount\":\"" + decimal_from_atomic(item.amount)
      + "\",\"fee\":\"" + decimal_from_atomic(item.fee)
      + "\",\"status\":\"confirmed\",\"height\":" + std::to_string(item.height)
      + ",\"blockHeight\":" + std::to_string(item.height)
      + ",\"confirmations\":" + std::to_string(confirmations)
      + ",\"timestamp\":" + std::to_string(item.timestamp) + "}";
  }
  output.push_back(']');
  return output;
}

}  // namespace altbase::monero_clean
