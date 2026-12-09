#include "monero_clean_binary.hpp"

#include "monero_clean_crypto.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <limits>
#include <map>
#include <stdexcept>
#include <string_view>
#include <utility>

namespace altbase::monero_clean {
namespace {

constexpr std::uint32_t kSignatureA = 0x01011101U;
constexpr std::uint32_t kSignatureB = 0x01020101U;
constexpr std::uint8_t kVersion = 1;
constexpr std::uint8_t kArray = 0x80;
constexpr std::uint8_t kInt64 = 1;
constexpr std::uint8_t kInt32 = 2;
constexpr std::uint8_t kInt16 = 3;
constexpr std::uint8_t kInt8 = 4;
constexpr std::uint8_t kUint64 = 5;
constexpr std::uint8_t kUint32 = 6;
constexpr std::uint8_t kUint16 = 7;
constexpr std::uint8_t kUint8 = 8;
constexpr std::uint8_t kDouble = 9;
constexpr std::uint8_t kString = 10;
constexpr std::uint8_t kBool = 11;
constexpr std::uint8_t kObject = 12;
constexpr std::uint8_t kNestedArray = 13;
constexpr std::size_t kMaxPortableDepth = 24;
constexpr std::size_t kMaxPortableItems = 200000;
constexpr std::size_t kMaxTransactionItems = 100000;

template<typename T>
void append_little(std::string& output, T value) {
  for (std::size_t index = 0; index < sizeof(T); ++index) {
    output.push_back(static_cast<char>((value >> (index * 8U)) & 0xffU));
  }
}

void append_packed_size(std::string& output, std::uint64_t value) {
  if (value <= 63U) append_little<std::uint8_t>(output, static_cast<std::uint8_t>(value << 2U));
  else if (value <= 16383U) append_little<std::uint16_t>(output, static_cast<std::uint16_t>((value << 2U) | 1U));
  else if (value <= 1073741823U) append_little<std::uint32_t>(output, static_cast<std::uint32_t>((value << 2U) | 2U));
  else if (value <= 4611686018427387903ULL) append_little<std::uint64_t>(output, (value << 2U) | 3U);
  else throw std::runtime_error("portable-storage size is too large");
}

void append_name(std::string& output, std::string_view name) {
  if (name.empty() || name.size() > 254U) throw std::runtime_error("portable-storage field name is invalid");
  output.push_back(static_cast<char>(name.size()));
  output.append(name);
}

class ByteReader {
 public:
  explicit ByteReader(std::string_view input) : input_(input) {}

  std::size_t position() const { return position_; }
  std::size_t remaining() const { return input_.size() - position_; }
  bool empty() const { return position_ == input_.size(); }

  std::uint8_t byte() {
    require(1);
    return static_cast<std::uint8_t>(input_[position_++]);
  }

  template<typename T>
  T little() {
    require(sizeof(T));
    T value = 0;
    for (std::size_t index = 0; index < sizeof(T); ++index) {
      value |= static_cast<T>(static_cast<std::uint8_t>(input_[position_++])) << (index * 8U);
    }
    return value;
  }

  std::uint64_t varint() {
    std::uint64_t value = 0;
    unsigned shift = 0;
    for (unsigned count = 0; count < 10; ++count) {
      const auto value_byte = byte();
      if (shift == 63 && (value_byte & 0xfeU) != 0) throw std::runtime_error("integer varint overflow");
      value |= static_cast<std::uint64_t>(value_byte & 0x7fU) << shift;
      if ((value_byte & 0x80U) == 0) return value;
      shift += 7;
    }
    throw std::runtime_error("invalid integer varint");
  }

  std::uint64_t packed_size() {
    require(1);
    const auto marker = static_cast<std::uint8_t>(input_[position_]) & 3U;
    std::uint64_t value = 0;
    if (marker == 0) value = little<std::uint8_t>();
    else if (marker == 1) value = little<std::uint16_t>();
    else if (marker == 2) value = little<std::uint32_t>();
    else value = little<std::uint64_t>();
    return value >> 2U;
  }

  std::string bytes(std::size_t count) {
    require(count);
    std::string value(input_.substr(position_, count));
    position_ += count;
    return value;
  }

  Bytes32 key() {
    require(32);
    Bytes32 value{};
    std::memcpy(value.data(), input_.data() + position_, value.size());
    position_ += value.size();
    return value;
  }

  void skip(std::size_t count) {
    require(count);
    position_ += count;
  }

 private:
  void require(std::size_t count) const {
    if (count > input_.size() - position_) throw std::runtime_error("truncated binary response");
  }

  std::string_view input_;
  std::size_t position_ = 0;
};

struct PortableValue {
  enum class Kind { integer, string, boolean, object, array };
  Kind kind = Kind::integer;
  std::uint64_t integer = 0;
  std::string string;
  bool boolean = false;
  std::map<std::string, PortableValue> object;
  std::vector<PortableValue> array;

  const PortableValue* find(std::string_view key) const {
    if (kind != Kind::object) return nullptr;
    const auto found = object.find(std::string(key));
    return found == object.end() ? nullptr : &found->second;
  }

  const PortableValue& require(std::string_view key) const {
    const auto* found = find(key);
    if (!found) throw std::runtime_error("binary response is missing field: " + std::string(key));
    return *found;
  }
};

std::uint64_t read_portable_integer(ByteReader& reader, std::uint8_t type) {
  switch (type) {
    case kInt64:
    case kUint64: return reader.little<std::uint64_t>();
    case kInt32:
    case kUint32: return reader.little<std::uint32_t>();
    case kInt16:
    case kUint16: return reader.little<std::uint16_t>();
    case kInt8:
    case kUint8: return reader.little<std::uint8_t>();
    default: throw std::runtime_error("unexpected portable-storage integer type");
  }
}

PortableValue read_portable_value(ByteReader& reader, std::uint8_t type, std::size_t depth);

PortableValue read_portable_object(ByteReader& reader, std::size_t depth) {
  if (depth > kMaxPortableDepth) throw std::runtime_error("binary response nesting is too deep");
  const auto count = reader.packed_size();
  if (count > kMaxPortableItems) throw std::runtime_error("binary response has too many fields");
  PortableValue value;
  value.kind = PortableValue::Kind::object;
  for (std::uint64_t index = 0; index < count; ++index) {
    const auto name_size = reader.byte();
    if (name_size == 0) throw std::runtime_error("binary response has an empty field name");
    const auto name = reader.bytes(name_size);
    const auto type = reader.byte();
    if (!value.object.emplace(name, read_portable_value(reader, type, depth + 1U)).second) {
      throw std::runtime_error("binary response has a duplicate field");
    }
  }
  return value;
}

PortableValue read_portable_value(ByteReader& reader, std::uint8_t type, std::size_t depth) {
  if ((type & kArray) != 0) {
    const auto element_type = static_cast<std::uint8_t>(type & ~kArray);
    const auto count = reader.packed_size();
    if (count > kMaxPortableItems) throw std::runtime_error("binary response array is too large");
    PortableValue value;
    value.kind = PortableValue::Kind::array;
    value.array.reserve(static_cast<std::size_t>(count));
    for (std::uint64_t index = 0; index < count; ++index) {
      value.array.push_back(read_portable_value(reader, element_type, depth + 1U));
    }
    return value;
  }

  PortableValue value;
  if (type >= kInt64 && type <= kUint8) {
    value.kind = PortableValue::Kind::integer;
    value.integer = read_portable_integer(reader, type);
  } else if (type == kDouble) {
    value.kind = PortableValue::Kind::integer;
    value.integer = reader.little<std::uint64_t>();
  } else if (type == kString) {
    value.kind = PortableValue::Kind::string;
    const auto size = reader.packed_size();
    if (size > reader.remaining()) throw std::runtime_error("binary response string is truncated");
    value.string = reader.bytes(static_cast<std::size_t>(size));
  } else if (type == kBool) {
    value.kind = PortableValue::Kind::boolean;
    const auto flag = reader.byte();
    if (flag > 1U) throw std::runtime_error("binary response contains an invalid boolean");
    value.boolean = flag != 0;
  } else if (type == kObject) {
    value = read_portable_object(reader, depth + 1U);
  } else if (type == kNestedArray) {
    throw std::runtime_error("nested portable-storage arrays are unsupported");
  } else {
    throw std::runtime_error("binary response contains an unknown field type");
  }
  return value;
}

PortableValue parse_portable(std::string_view response) {
  ByteReader reader(response);
  if (reader.little<std::uint32_t>() != kSignatureA || reader.little<std::uint32_t>() != kSignatureB
      || reader.byte() != kVersion) {
    throw std::runtime_error("node returned an invalid binary response header");
  }
  auto root = read_portable_object(reader, 0);
  if (!reader.empty()) throw std::runtime_error("binary response has trailing data");
  return root;
}

bool portable_bool(const PortableValue& object, std::string_view key, bool fallback = false) {
  const auto* value = object.find(key);
  if (!value) return fallback;
  if (value->kind != PortableValue::Kind::boolean) throw std::runtime_error("binary boolean field has the wrong type");
  return value->boolean;
}

std::uint64_t portable_uint(const PortableValue& object, std::string_view key, std::uint64_t fallback = 0) {
  const auto* value = object.find(key);
  if (!value) return fallback;
  if (value->kind != PortableValue::Kind::integer) throw std::runtime_error("binary integer field has the wrong type");
  return value->integer;
}

struct ParsedPrefix {
  ScannableTransaction transaction;
  std::uint64_t version = 0;
  std::size_t prefix_end = 0;
  std::size_t base_end = 0;
};

std::uint64_t checked_count(ByteReader& reader, std::string_view label) {
  const auto count = reader.varint();
  if (count > kMaxTransactionItems) throw std::runtime_error(std::string(label) + " count is too large");
  return count;
}

ParsedPrefix parse_transaction_blob(std::string_view blob) {
  ByteReader reader(blob);
  ParsedPrefix parsed;
  auto& transaction = parsed.transaction;
  const auto version = reader.varint();
  if (version != 1 && version != 2) throw std::runtime_error("unsupported transaction version " + std::to_string(version));
  parsed.version = version;
  transaction.unlock_time = reader.varint();

  const auto input_count = checked_count(reader, "transaction input");
  std::uint64_t input_amount = 0;
  for (std::uint64_t index = 0; index < input_count; ++index) {
    const auto tag = reader.byte();
    if (tag == 0xffU) {
      reader.varint();
      transaction.coinbase = true;
    } else if (tag == 2U) {
      const auto amount = reader.varint();
      if (amount > std::numeric_limits<std::uint64_t>::max() - input_amount) {
        throw std::runtime_error("transaction input amount overflow");
      }
      input_amount += amount;
      const auto offset_count = checked_count(reader, "ring member");
      for (std::uint64_t offset = 0; offset < offset_count; ++offset) reader.varint();
      transaction.input_images.push_back(hex(reader.key()));
    } else {
      throw std::runtime_error("unsupported transaction input type");
    }
  }

  const auto output_count = checked_count(reader, "transaction output");
  std::uint64_t output_amount = 0;
  transaction.outputs.reserve(static_cast<std::size_t>(output_count));
  for (std::uint64_t index = 0; index < output_count; ++index) {
    ScannableOutput output;
    output.amount = reader.varint();
    if (output.amount > std::numeric_limits<std::uint64_t>::max() - output_amount) {
      throw std::runtime_error("transaction output amount overflow");
    }
    output_amount += output.amount;
    const auto tag = reader.byte();
    if (tag != 2U && tag != 3U) throw std::runtime_error("unsupported transaction output type");
    output.public_key = reader.key();
    if (tag == 3U) {
      output.has_view_tag = true;
      output.view_tag = reader.byte();
    }
    transaction.outputs.push_back(output);
  }

  // This is a byte length within the transaction blob. Valid mainnet
  // transactions can exceed the element-count limit used for vectors.
  const auto extra_size = reader.varint();
  if (extra_size > reader.remaining()) throw std::runtime_error("transaction extra is truncated");
  const auto extra = reader.bytes(static_cast<std::size_t>(extra_size));
  transaction.extra.assign(extra.begin(), extra.end());
  parsed.prefix_end = reader.position();

  if (version == 1) {
    if (!transaction.coinbase) {
      if (input_amount < output_amount) throw std::runtime_error("transaction spends more than its inputs");
      transaction.fee = input_amount - output_amount;
    }
    // Version-one signatures occupy the remainder of the transaction blob.
    // Output discovery only needs the prefix, while the block already carries
    // the authoritative transaction hash, so do not deserialize legacy ring
    // signatures merely to advance the scanner.
    parsed.base_end = blob.size();
    return parsed;
  }

  transaction.ring_type = reader.byte();
  if (transaction.ring_type == 0) {
    parsed.base_end = reader.position();
    return parsed;
  }
  if (transaction.ring_type > 6U) throw std::runtime_error("unsupported confidential transaction type");
  transaction.fee = reader.varint();
  if (transaction.ring_type == 2U) reader.skip(static_cast<std::size_t>(input_count) * 32U);
  transaction.encoded_amounts.resize(static_cast<std::size_t>(output_count));
  if (transaction.ring_type >= 4U) {
    for (auto& amount : transaction.encoded_amounts) {
      const auto encoded = reader.bytes(amount.size());
      std::memcpy(amount.data(), encoded.data(), amount.size());
    }
  } else {
    for (auto& amount : transaction.encoded_amounts) {
      reader.skip(32U);
      const auto encoded = reader.bytes(32U);
      std::memcpy(amount.data(), encoded.data(), amount.size());
    }
  }
  reader.skip(static_cast<std::size_t>(output_count) * 32U);
  parsed.base_end = reader.position();
  return parsed;
}

std::string transaction_id(
  std::string_view blob,
  std::uint64_t version,
  std::size_t prefix_end,
  std::size_t base_end,
  std::uint8_t ring_type
) {
  if (version == 1) {
    return hex(keccak_256(reinterpret_cast<const std::uint8_t*>(blob.data()), blob.size()));
  }
  const auto prefix_hash = keccak_256(reinterpret_cast<const std::uint8_t*>(blob.data()), prefix_end);
  const auto base_hash = keccak_256(
    reinterpret_cast<const std::uint8_t*>(blob.data() + prefix_end),
    base_end - prefix_end
  );
  Bytes32 prunable_hash{};
  if (ring_type != 0) {
    prunable_hash = keccak_256(
      reinterpret_cast<const std::uint8_t*>(blob.data() + base_end),
      blob.size() - base_end
    );
  }
  std::array<std::uint8_t, 96> hashes{};
  std::copy(prefix_hash.begin(), prefix_hash.end(), hashes.begin());
  std::copy(base_hash.begin(), base_hash.end(), hashes.begin() + 32U);
  std::copy(prunable_hash.begin(), prunable_hash.end(), hashes.begin() + 64U);
  return hex(keccak_256(hashes.data(), hashes.size()));
}

std::vector<ScannableTransaction> parse_block(
  std::string_view block_blob,
  const std::vector<std::string>& transaction_blobs,
  std::uint64_t expected_height,
  const std::vector<std::vector<std::uint64_t>>& global_indices
) {
  ByteReader reader(block_blob);
  reader.varint();
  reader.varint();
  const auto timestamp = reader.varint();
  reader.skip(32U + 4U);
  const auto reward_start = reader.position();
  auto reward_blob = block_blob.substr(reward_start);
  auto reward = parse_transaction_blob(reward_blob);
  if (reward.transaction.ring_type != 0) throw std::runtime_error("block reward has unexpected confidential data");
  reader.skip(reward.base_end);
  const auto reward_size = reward.base_end;
  reward_blob.remove_suffix(reward_blob.size() - reward_size);

  const auto hash_count = checked_count(reader, "block transaction hash");
  if (hash_count != transaction_blobs.size()) throw std::runtime_error("block transaction count does not match response");
  if (!global_indices.empty() && global_indices.size() != transaction_blobs.size() + 1U) {
    throw std::runtime_error("block output-index count does not match transactions");
  }
  std::vector<Bytes32> transaction_hashes;
  transaction_hashes.reserve(static_cast<std::size_t>(hash_count));
  for (std::uint64_t index = 0; index < hash_count; ++index) transaction_hashes.push_back(reader.key());
  if (!reader.empty()) throw std::runtime_error("block blob has trailing data");

  std::vector<ScannableTransaction> transactions;
  reward.transaction.transaction_id = transaction_id(
    reward_blob,
    reward.version,
    reward.prefix_end,
    reward.base_end,
    reward.transaction.ring_type
  );
  reward.transaction.height = expected_height;
  reward.transaction.timestamp = timestamp;
  if (!global_indices.empty()) reward.transaction.global_indices = global_indices.front();
  transactions.push_back(std::move(reward.transaction));
  transactions.reserve(transaction_blobs.size() + 1U);
  for (std::size_t index = 0; index < transaction_blobs.size(); ++index) {
    auto parsed = parse_transaction_blob(transaction_blobs[index]);
    parsed.transaction.transaction_id = hex(transaction_hashes[index]);
    parsed.transaction.height = expected_height;
    parsed.transaction.timestamp = timestamp;
    if (!global_indices.empty()) parsed.transaction.global_indices = global_indices[index + 1U];
    transactions.push_back(std::move(parsed.transaction));
  }
  return transactions;
}

}  // namespace

std::string fast_blocks_request(std::uint64_t start_height, std::uint64_t max_block_count) {
  if (max_block_count == 0 || max_block_count > 1000U) throw std::runtime_error("invalid block batch size");
  std::string output;
  append_little(output, kSignatureA);
  append_little(output, kSignatureB);
  output.push_back(static_cast<char>(kVersion));
  append_packed_size(output, 5);
  append_name(output, "block_ids");
  output.push_back(static_cast<char>(kString));
  append_packed_size(output, 0);
  append_name(output, "client");
  output.push_back(static_cast<char>(kString));
  append_packed_size(output, 0);
  append_name(output, "max_block_count");
  output.push_back(static_cast<char>(kUint64));
  append_little(output, max_block_count);
  append_name(output, "prune");
  output.push_back(static_cast<char>(kBool));
  // Wallet discovery only needs the transaction prefix and the non-prunable
  // RingCT base (output commitments and encoded amounts). Asking monerod for
  // pruned blobs avoids transferring range proofs and ring signatures that
  // this scanner deliberately never parses.
  output.push_back(1);
  append_name(output, "start_height");
  output.push_back(static_cast<char>(kUint64));
  append_little(output, start_height);
  return output;
}

FastBlocksResponse parse_fast_blocks_response(const std::string& response) {
  const auto root = parse_portable(response);
  const auto* status = root.find("status");
  if (status && (status->kind != PortableValue::Kind::string || status->string != "OK")) {
    throw std::runtime_error("node rejected binary block request");
  }
  FastBlocksResponse result;
  result.start_height = portable_uint(root, "start_height");
  result.current_height = portable_uint(root, "current_height");
  const auto* blocks = root.find("blocks");
  if (!blocks) return result;
  if (blocks->kind != PortableValue::Kind::array) {
    throw std::runtime_error("binary block list has the wrong type");
  }
  result.block_count = blocks->array.size();

  std::vector<std::vector<std::vector<std::uint64_t>>> output_indices;
  if (const auto* block_indices = root.find("output_indices")) {
    if (block_indices->kind != PortableValue::Kind::array
        || block_indices->array.size() != blocks->array.size()) {
      throw std::runtime_error("binary output-index block list does not match blocks");
    }
    output_indices.reserve(block_indices->array.size());
    for (const auto& block_entry : block_indices->array) {
      const auto& tx_entries = block_entry.require("indices");
      if (tx_entries.kind != PortableValue::Kind::array) throw std::runtime_error("transaction index list has the wrong type");
      std::vector<std::vector<std::uint64_t>> block_values;
      block_values.reserve(tx_entries.array.size());
      for (const auto& tx_entry : tx_entries.array) {
        const auto& values = tx_entry.require("indices");
        if (values.kind != PortableValue::Kind::array) throw std::runtime_error("output index list has the wrong type");
        std::vector<std::uint64_t> tx_values;
        tx_values.reserve(values.array.size());
        for (const auto& value : values.array) {
          if (value.kind != PortableValue::Kind::integer) throw std::runtime_error("output index has the wrong type");
          tx_values.push_back(value.integer);
        }
        block_values.push_back(std::move(tx_values));
      }
      output_indices.push_back(std::move(block_values));
    }
  }

  for (std::size_t index = 0; index < blocks->array.size(); ++index) {
    const auto& item = blocks->array[index];
    if (item.kind != PortableValue::Kind::object) throw std::runtime_error("binary block entry has the wrong type");
    // Pruned transactions retain every field used by parse_transaction_blob:
    // prefix, fee, ECDH info and output commitments. Transaction hashes come
    // from the enclosing block, so the absent prunable signature tail is not
    // needed for wallet discovery.
    (void)portable_bool(item, "pruned");
    const auto& block_blob = item.require("block");
    const auto* txs = item.find("txs");
    if (block_blob.kind != PortableValue::Kind::string
        || (txs && txs->kind != PortableValue::Kind::array)) throw std::runtime_error("binary block payload has the wrong type");
    std::vector<std::string> transaction_blobs;
    if (txs) {
      transaction_blobs.reserve(txs->array.size());
      for (const auto& tx : txs->array) {
        if (tx.kind == PortableValue::Kind::string) {
          transaction_blobs.push_back(tx.string);
          continue;
        }
        if (tx.kind == PortableValue::Kind::object) {
          const auto& blob = tx.require("blob");
          if (blob.kind != PortableValue::Kind::string) {
            throw std::runtime_error("pruned binary transaction blob has the wrong type");
          }
          transaction_blobs.push_back(blob.string);
          continue;
        }
        throw std::runtime_error("binary transaction payload has the wrong type");
      }
    }
    const std::vector<std::vector<std::uint64_t>> no_indices;
    const auto& block_indices = output_indices.empty() ? no_indices : output_indices[index];
    auto parsed = parse_block(block_blob.string, transaction_blobs, result.start_height + index, block_indices);
    result.transactions.insert(result.transactions.end(),
      std::make_move_iterator(parsed.begin()), std::make_move_iterator(parsed.end()));
  }
  return result;
}

std::string ring_outputs_request(const std::vector<std::uint64_t>& global_indices) {
  if (global_indices.empty() || global_indices.size() > 4096U) {
    throw std::runtime_error("invalid ring-output request size");
  }
  std::string output;
  append_little(output, kSignatureA);
  append_little(output, kSignatureB);
  output.push_back(static_cast<char>(kVersion));
  append_packed_size(output, 3);
  append_name(output, "client");
  output.push_back(static_cast<char>(kString));
  append_packed_size(output, 0);
  append_name(output, "get_txid");
  output.push_back(static_cast<char>(kBool));
  output.push_back(1);
  append_name(output, "outputs");
  output.push_back(static_cast<char>(kArray | kObject));
  append_packed_size(output, global_indices.size());
  for (const auto global_index : global_indices) {
    append_packed_size(output, 2);
    append_name(output, "amount");
    output.push_back(static_cast<char>(kUint64));
    append_little(output, std::uint64_t{0});
    append_name(output, "index");
    output.push_back(static_cast<char>(kUint64));
    append_little(output, global_index);
  }
  return output;
}

std::vector<RingOutput> parse_ring_outputs_response(const std::string& response) {
  const auto root = parse_portable(response);
  const auto* status = root.find("status");
  if (status && (status->kind != PortableValue::Kind::string || status->string != "OK")) {
    throw std::runtime_error("node rejected ring-output request");
  }
  const auto& values = root.require("outs");
  if (values.kind != PortableValue::Kind::array) {
    throw std::runtime_error("ring-output list has the wrong type");
  }
  std::vector<RingOutput> outputs;
  outputs.reserve(values.array.size());
  for (const auto& item : values.array) {
    const auto& key = item.require("key");
    const auto& mask = item.require("mask");
    if (key.kind != PortableValue::Kind::string || key.string.size() != 32U
        || mask.kind != PortableValue::Kind::string || mask.string.size() != 32U) {
      throw std::runtime_error("ring output contains an invalid key");
    }
    RingOutput output;
    std::memcpy(output.public_key.data(), key.string.data(), output.public_key.size());
    std::memcpy(output.commitment.data(), mask.string.data(), output.commitment.size());
    output.height = portable_uint(item, "height");
    output.unlocked = portable_bool(item, "unlocked");
    if (const auto* txid = item.find("txid")) {
      if (txid->kind != PortableValue::Kind::string || txid->string.size() != 32U) {
        throw std::runtime_error("ring output contains an invalid transaction id");
      }
      std::memcpy(output.transaction_id.data(), txid->string.data(), output.transaction_id.size());
    }
    outputs.push_back(output);
  }
  return outputs;
}

}  // namespace altbase::monero_clean
