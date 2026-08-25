#include "monero_clean_crypto.hpp"
#include "monero_clean_binary.hpp"
#include "monero_clean_json.hpp"
#include "monero_clean_proofs.hpp"
#include "monero_clean_scan.hpp"
#include "monero_clean_transaction.hpp"

#include <algorithm>
#include <chrono>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iterator>
#include <limits>
#include <map>
#include <mutex>
#include <optional>
#include <random>
#include <set>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#ifdef _WIN32
#define ALTBASE_MONERO_API extern "C" __declspec(dllexport)
#define ALTBASE_MONERO_CALL __cdecl
extern "C" __declspec(dllimport) char* __cdecl altbase_net_request(const char* request);
extern "C" __declspec(dllimport) void __cdecl altbase_net_free(char* value);
#else
#include <dlfcn.h>
#define ALTBASE_MONERO_API extern "C" __attribute__((visibility("default")))
#define ALTBASE_MONERO_CALL
#endif

namespace {

using altbase::monero_clean::Bytes32;
using altbase::monero_clean::hex;
using altbase::monero_clean::keccak_256;
using altbase::monero_clean::mainnet_address;
using altbase::monero_clean::public_key_from_secret;
using altbase::monero_clean::reduce_scalar;
using altbase::monero_clean::sha256;
using Params = std::map<std::string, std::string>;

constexpr const char* kCoin = "monero";
constexpr const char* kNodeUrl = "https://api.altbase.io:18090";
constexpr std::uint64_t kReorgOverlap = 20;

struct Request {
  std::string id;
  std::string method;
  Params params;
};

struct WalletIdentity {
  Bytes32 private_spend{};
  Bytes32 private_view{};
  Bytes32 public_spend{};
  Bytes32 public_view{};
  std::string address;
  std::string password;
  std::string scope;
};

std::string trim(std::string value) {
  while (!value.empty() && std::isspace(static_cast<unsigned char>(value.front()))) value.erase(value.begin());
  while (!value.empty() && std::isspace(static_cast<unsigned char>(value.back()))) value.pop_back();
  return value;
}

std::string normalize_phrase(const std::string& phrase) {
  std::string output;
  output.reserve(phrase.size());
  bool separator = false;
  for (const auto raw : phrase) {
    const auto value = static_cast<unsigned char>(raw);
    if (std::isspace(value)) {
      separator = !output.empty();
      continue;
    }
    if (separator) output.push_back(' ');
    separator = false;
    output.push_back(static_cast<char>(std::tolower(value)));
  }
  return output;
}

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

class JsonCursor {
 public:
  explicit JsonCursor(const char* input) : input_(input ? input : "") {}

  Request parse_request() {
    Request request;
    skip_space();
    expect('{');
    skip_space();
    if (take('}')) throw std::runtime_error("request method is required");
    while (true) {
      const auto key = parse_string();
      skip_space();
      expect(':');
      skip_space();
      if (key == "params") request.params = parse_scalar_object();
      else {
        const auto value = parse_scalar();
        if (key == "id") request.id = value;
        else if (key == "method") request.method = value;
      }
      skip_space();
      if (take('}')) break;
      expect(',');
      skip_space();
    }
    skip_space();
    if (input_[position_] != '\0') throw std::runtime_error("unexpected data after request");
    if (request.method.empty()) throw std::runtime_error("request method is required");
    return request;
  }

 private:
  void skip_space() {
    while (input_[position_] != '\0' && std::isspace(static_cast<unsigned char>(input_[position_]))) ++position_;
  }

  bool take(char expected) {
    if (input_[position_] != expected) return false;
    ++position_;
    return true;
  }

  void expect(char expected) {
    if (!take(expected)) throw std::runtime_error("malformed JSON request");
  }

  static unsigned hex_digit(char value) {
    if (value >= '0' && value <= '9') return static_cast<unsigned>(value - '0');
    if (value >= 'a' && value <= 'f') return static_cast<unsigned>(value - 'a' + 10);
    if (value >= 'A' && value <= 'F') return static_cast<unsigned>(value - 'A' + 10);
    throw std::runtime_error("invalid JSON escape");
  }

  void append_utf8(std::string& output, unsigned codepoint) {
    if (codepoint <= 0x7fU) output.push_back(static_cast<char>(codepoint));
    else if (codepoint <= 0x7ffU) {
      output.push_back(static_cast<char>(0xc0U | (codepoint >> 6U)));
      output.push_back(static_cast<char>(0x80U | (codepoint & 0x3fU)));
    } else {
      output.push_back(static_cast<char>(0xe0U | (codepoint >> 12U)));
      output.push_back(static_cast<char>(0x80U | ((codepoint >> 6U) & 0x3fU)));
      output.push_back(static_cast<char>(0x80U | (codepoint & 0x3fU)));
    }
  }

  std::string parse_string() {
    expect('"');
    std::string output;
    while (input_[position_] != '\0') {
      const auto c = input_[position_++];
      if (c == '"') return output;
      if (c != '\\') {
        if (static_cast<unsigned char>(c) < 0x20U) throw std::runtime_error("invalid JSON string");
        output.push_back(c);
        continue;
      }
      const auto escaped = input_[position_++];
      switch (escaped) {
        case '"': output.push_back('"'); break;
        case '\\': output.push_back('\\'); break;
        case '/': output.push_back('/'); break;
        case 'b': output.push_back('\b'); break;
        case 'f': output.push_back('\f'); break;
        case 'n': output.push_back('\n'); break;
        case 'r': output.push_back('\r'); break;
        case 't': output.push_back('\t'); break;
        case 'u': {
          unsigned codepoint = 0;
          for (unsigned index = 0; index < 4; ++index) codepoint = codepoint * 16U + hex_digit(input_[position_++]);
          append_utf8(output, codepoint);
          break;
        }
        default: throw std::runtime_error("invalid JSON escape");
      }
    }
    throw std::runtime_error("unterminated JSON string");
  }

  std::string parse_scalar() {
    if (input_[position_] == '"') return parse_string();
    const auto start = position_;
    while (input_[position_] != '\0' && input_[position_] != ',' && input_[position_] != '}') ++position_;
    auto value = trim(std::string(input_ + start, position_ - start));
    if (value == "null") return {};
    if (value == "true" || value == "false") return value;
    if (value.empty()) throw std::runtime_error("invalid JSON scalar");
    return value;
  }

  Params parse_scalar_object() {
    Params values;
    expect('{');
    skip_space();
    if (take('}')) return values;
    while (true) {
      const auto key = parse_string();
      skip_space();
      expect(':');
      skip_space();
      values[key] = parse_scalar();
      skip_space();
      if (take('}')) return values;
      expect(',');
      skip_space();
    }
  }

  const char* input_;
  std::size_t position_ = 0;
};

std::string module_response(const std::string& id, const Params& fields) {
  std::string output = "{\"id\":\"" + json_escape(id) + "\",\"ok\":true,\"result\":{";
  bool first = true;
  for (const auto& [key, value] : fields) {
    if (!first) output.push_back(',');
    first = false;
    output += "\"" + json_escape(key) + "\":\"" + json_escape(value) + "\"";
  }
  output += "}}";
  return output;
}

std::string module_error(const std::string& id, const std::string& code, const std::string& message) {
  return "{\"id\":\"" + json_escape(id) + "\",\"ok\":false,\"error\":{\"code\":\""
    + json_escape(code) + "\",\"message\":\"" + json_escape(message) + "\"}}";
}

std::string get_param(const Params& params, const std::string& key) {
  const auto found = params.find(key);
  return found == params.end() ? std::string() : found->second;
}

std::uint64_t height_param(const Params& params, const std::string& key) {
  const auto value = trim(get_param(params, key));
  if (value.empty()) return 0;
  std::uint64_t height = 0;
  for (const auto character : value) {
    if (character < '0' || character > '9') throw std::runtime_error(key + " must be an unsigned integer");
    const auto digit = static_cast<unsigned>(character - '0');
    if (height > (std::numeric_limits<std::uint64_t>::max() - digit) / 10U) {
      throw std::runtime_error(key + " is too large");
    }
    height = height * 10U + digit;
  }
  return height;
}

WalletIdentity derive_identity(const std::string& raw_phrase) {
  const auto phrase = normalize_phrase(raw_phrase);
  if (phrase.empty()) throw std::runtime_error("wallet phrase is required");

  std::string spend_material("altbase-monero-spend-v1", 23);
  spend_material.push_back('\0');
  spend_material += phrase;
  WalletIdentity identity;
  identity.private_spend = reduce_scalar(keccak_256(spend_material));
  if (std::all_of(identity.private_spend.begin(), identity.private_spend.end(), [](auto byte) { return byte == 0; })) {
    identity.private_spend[0] = 1;
  }
  identity.private_view = reduce_scalar(keccak_256(identity.private_spend.data(), identity.private_spend.size()));
  if (std::all_of(identity.private_view.begin(), identity.private_view.end(), [](auto byte) { return byte == 0; })) {
    identity.private_view[0] = 1;
  }
  identity.public_spend = public_key_from_secret(identity.private_spend);
  identity.public_view = public_key_from_secret(identity.private_view);
  identity.address = mainnet_address(identity.public_spend, identity.public_view);

  std::string password_material("altbase-monero-wallet-password-v1", 33);
  password_material.push_back('\0');
  password_material += phrase;
  identity.password = hex(sha256(password_material));

  std::string scope_material("altbase-monero-scope-v1", 23);
  scope_material.push_back('\0');
  scope_material += phrase;
  identity.scope = hex(sha256(scope_material)).substr(0, 24);
  return identity;
}

std::string recovery_bundle(const WalletIdentity& identity) {
  return "Primary address: " + identity.address
    + "\nPrivate spend key: " + hex(identity.private_spend)
    + "\nPrivate view key: " + hex(identity.private_view)
    + "\nPublic spend key: " + hex(identity.public_spend)
    + "\nPublic view key: " + hex(identity.public_view);
}

std::string base64_encode(const std::string& data) {
  static constexpr char alphabet[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string output;
  output.reserve(((data.size() + 2U) / 3U) * 4U);
  for (std::size_t offset = 0; offset < data.size(); offset += 3U) {
    const auto remaining = data.size() - offset;
    const auto a = static_cast<std::uint32_t>(static_cast<unsigned char>(data[offset]));
    const auto b = remaining > 1 ? static_cast<std::uint32_t>(static_cast<unsigned char>(data[offset + 1])) : 0U;
    const auto c = remaining > 2 ? static_cast<std::uint32_t>(static_cast<unsigned char>(data[offset + 2])) : 0U;
    const auto value = (a << 16U) | (b << 8U) | c;
    output.push_back(alphabet[(value >> 18U) & 0x3fU]);
    output.push_back(alphabet[(value >> 12U) & 0x3fU]);
    output.push_back(remaining > 1 ? alphabet[(value >> 6U) & 0x3fU] : '=');
    output.push_back(remaining > 2 ? alphabet[value & 0x3fU] : '=');
  }
  return output;
}

std::string base64_decode(const std::string& data) {
  auto value_of = [](char c) -> int {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
  };
  std::string output;
  int accumulator = 0;
  int bits = -8;
  for (const auto c : data) {
    if (c == '=') break;
    const auto value = value_of(c);
    if (value < 0) continue;
    accumulator = (accumulator << 6) | value;
    bits += 6;
    if (bits >= 0) {
      output.push_back(static_cast<char>((accumulator >> bits) & 0xff));
      bits -= 8;
    }
  }
  return output;
}

std::optional<std::size_t> field_position(const std::string& json, const std::string& key) {
  auto position = json.find("\"" + key + "\"");
  if (position == std::string::npos) return std::nullopt;
  position = json.find(':', position + key.size() + 2U);
  if (position == std::string::npos) return std::nullopt;
  ++position;
  while (position < json.size() && std::isspace(static_cast<unsigned char>(json[position]))) ++position;
  return position;
}

std::string json_string_field(const std::string& json, const std::string& key) {
  const auto start = field_position(json, key);
  if (!start || json[*start] != '"') return {};
  std::string output;
  bool escaped = false;
  for (auto index = *start + 1; index < json.size(); ++index) {
    const auto c = json[index];
    if (escaped) {
      switch (c) {
        case 'b': output.push_back('\b'); break;
        case 'f': output.push_back('\f'); break;
        case 'n': output.push_back('\n'); break;
        case 'r': output.push_back('\r'); break;
        case 't': output.push_back('\t'); break;
        default: output.push_back(c); break;
      }
      escaped = false;
    } else if (c == '\\') escaped = true;
    else if (c == '"') return output;
    else output.push_back(c);
  }
  return {};
}

std::uint64_t json_uint_field(const std::string& json, const std::string& key) {
  const auto start = field_position(json, key);
  if (!start) return 0;
  std::uint64_t value = 0;
  bool any = false;
  for (auto index = *start; index < json.size() && std::isdigit(static_cast<unsigned char>(json[index])); ++index) {
    any = true;
    const auto digit = static_cast<unsigned>(json[index] - '0');
    if (value > (UINT64_MAX - digit) / 10U) throw std::runtime_error("server height is too large");
    value = value * 10U + digit;
  }
  return any ? value : 0;
}

bool json_bool_field(const std::string& json, const std::string& key) {
  const auto start = field_position(json, key);
  return start && json.compare(*start, 4U, "true") == 0;
}

using NetRequest = char* (*)(const char*);
using NetFree = void (*)(char*);

struct NetApi {
  NetRequest request = nullptr;
  NetFree release = nullptr;
};

NetApi load_net_api() {
  NetApi api;
#ifdef _WIN32
  api.request = &altbase_net_request;
  api.release = &altbase_net_free;
#else
  api.request = reinterpret_cast<NetRequest>(dlsym(RTLD_DEFAULT, "altbase_net_request"));
  api.release = reinterpret_cast<NetFree>(dlsym(RTLD_DEFAULT, "altbase_net_free"));
  if (!api.request || !api.release) {
    Dl_info self{};
    std::string filename;
    if (dladdr(reinterpret_cast<void*>(&load_net_api), &self) && self.dli_fname) {
      filename = self.dli_fname;
      const auto slash = filename.find_last_of('/');
      filename.resize(slash == std::string::npos ? 0 : slash + 1U);
#ifdef __APPLE__
      filename += "libaltbase_net_core.dylib";
#else
      filename += "libaltbase_net_core.so";
#endif
    }
    auto* module = filename.empty() ? nullptr : dlopen(filename.c_str(), RTLD_NOW | RTLD_LOCAL);
    if (module) {
      api.request = reinterpret_cast<NetRequest>(dlsym(module, "altbase_net_request"));
      api.release = reinterpret_cast<NetFree>(dlsym(module, "altbase_net_free"));
    }
  }
#endif
  if (!api.request || !api.release) throw std::runtime_error("network transport module is unavailable");
  return api;
}

std::string network_post(
  const std::string& path,
  const std::string& body,
  const std::string& content_type = "application/json",
  std::uint64_t timeout_ms = 30000,
  unsigned max_attempts = 1
) {
  if (max_attempts == 0) throw std::runtime_error("network retry count is zero");
  static const auto net = load_net_api();
  const auto request = "{\"method\":\"POST\",\"url\":\"" + std::string(kNodeUrl) + path
    + "\",\"bodyB64\":\"" + base64_encode(body)
    + "\",\"contentType\":\"" + json_escape(content_type) + "\",\"timeoutMs\":"
    + std::to_string(timeout_ms) + "}";
  std::string last_error = "network request failed";
  for (unsigned attempt = 0; attempt < max_attempts; ++attempt) {
    auto* raw = net.request(request.c_str());
    if (!raw) {
      last_error = "network transport returned no response";
    } else {
      const std::string envelope(raw);
      net.release(raw);
      const auto error = json_string_field(envelope, "error");
      const auto status = json_uint_field(envelope, "status");
      const auto encoded_body = json_string_field(envelope, "bodyB64");
      if (error.empty() && status == 200 && !encoded_body.empty()) {
        return base64_decode(encoded_body);
      }
      if (!error.empty()) last_error = error;
      else if (status != 200) last_error = "node returned HTTP " + std::to_string(status);
      else last_error = "node returned an empty response";
    }
    if (attempt + 1U < max_attempts) {
      const auto backoff_ms = std::min<unsigned>(4000U, 250U << std::min<unsigned>(attempt, 4U));
      std::this_thread::sleep_for(std::chrono::milliseconds(backoff_ms));
    }
  }
  throw std::runtime_error(last_error);
}

std::uint64_t node_height(std::string& status_json) {
  const auto response = network_post(
    "/json_rpc",
    "{\"jsonrpc\":\"2.0\",\"id\":\"altbase\",\"method\":\"get_info\"}",
    "application/json",
    30000,
    4
  );
  const auto height = json_uint_field(response, "height");
  if (height == 0) throw std::runtime_error("node response did not contain a height");
  const auto tip = height - 1U;
  status_json = "{\"height\":" + std::to_string(tip) + "}";
  return tip;
}

std::string fast_blocks_response(std::uint64_t start_height, std::uint64_t max_block_count) {
  return network_post(
    "/getblocks.bin",
    altbase::monero_clean::fast_blocks_request(start_height, max_block_count),
    "application/octet-stream",
    120000,
    6
  );
}

std::uint64_t read_little_u64(const char* bytes) {
  std::uint64_t value = 0;
  for (unsigned index = 0; index < 8U; ++index) {
    value |= static_cast<std::uint64_t>(static_cast<unsigned char>(bytes[index])) << (index * 8U);
  }
  return value;
}

std::uint64_t random_u64() {
  const auto random = altbase::monero_clean::secure_random_scalar();
  return read_little_u64(reinterpret_cast<const char*>(random.data()));
}

struct OutputDistribution {
  std::vector<std::uint64_t> cumulative;
  std::uint64_t base = 0;
  std::uint64_t mature_count = 0;
};

OutputDistribution output_distribution(std::uint64_t tip_height) {
  // Monero's wallet samples from roughly one year of per-block RingCT output
  // counts.  A short tail or a uniform full-chain sample produces rings which
  // fail the daemon's statistical sanity check and weakens sender privacy.
  constexpr std::uint64_t blocks_in_a_year = 86400U * 365U / 120U;
  const auto from = tip_height > blocks_in_a_year ? tip_height - blocks_in_a_year : 0U;
  const auto body = "{\"jsonrpc\":\"2.0\",\"id\":\"altbase\",\"method\":\"get_output_distribution\","
    "\"params\":{\"amounts\":[0],\"from_height\":" + std::to_string(from)
    + ",\"to_height\":0,\"cumulative\":true,\"binary\":false}}";
  const auto response = network_post("/json_rpc", body, "application/json", 60000);

  auto parsed = altbase::monero_clean::parse_output_distribution_json(response);
  OutputDistribution result;
  result.base = parsed.base;
  result.cumulative = std::move(parsed.cumulative);
  constexpr std::size_t spendable_age = 10U;
  if (result.cumulative.size() <= spendable_age) {
    throw std::runtime_error("node output distribution is too short");
  }
  result.mature_count = result.cumulative[result.cumulative.size() - spendable_age];
  if (result.mature_count == 0) throw std::runtime_error("node output distribution is empty");
  return result;
}

class SecureRandomEngine {
 public:
  using result_type = std::uint64_t;
  static constexpr result_type min() { return 0; }
  static constexpr result_type max() { return std::numeric_limits<result_type>::max(); }
  result_type operator()() const { return random_u64(); }
};

std::uint64_t pick_gamma_output(const OutputDistribution& distribution) {
  constexpr double target_seconds = 120.0;
  constexpr double default_unlock_seconds = 10.0 * target_seconds;
  constexpr std::uint64_t recent_spend_window = 15U * 120U;
  const auto block_count = distribution.cumulative.size();
  const auto output_count = distribution.cumulative.back() - distribution.base;
  if (output_count == 0) throw std::runtime_error("node output distribution has no recent outputs");
  const auto average_output_time = target_seconds * static_cast<double>(block_count)
    / static_cast<double>(output_count);

  SecureRandomEngine engine;
  std::gamma_distribution<double> gamma(19.28, 1.0 / 1.61);
  for (unsigned attempt = 0; attempt < 64U; ++attempt) {
    auto seconds = std::exp(gamma(engine));
    if (seconds > default_unlock_seconds) seconds -= default_unlock_seconds;
    else seconds = static_cast<double>(random_u64() % recent_spend_window);

    const auto outputs_ago = static_cast<std::uint64_t>(seconds / average_output_time);
    if (outputs_ago >= distribution.mature_count) continue;
    const auto target = distribution.mature_count - 1U - outputs_ago;
    if (target < distribution.base) continue;
    const auto unlocked_end = distribution.cumulative.end() - 9;
    const auto block = std::lower_bound(distribution.cumulative.begin(), unlocked_end, target);
    if (block == unlocked_end) continue;
    const auto first = block == distribution.cumulative.begin() ? distribution.base : *(block - 1);
    const auto count = *block - first;
    if (count == 0) continue;
    return first + (random_u64() % count);
  }
  throw std::runtime_error("could not sample a mature ring output");
}

bool rings_pass_sanity(const std::vector<altbase::monero_clean::SpendSource>& sources, std::uint64_t mature_count) {
  std::set<std::uint64_t> unique;
  std::size_t total = 0;
  for (const auto& source : sources) {
    total += source.ring.size();
    for (const auto& member : source.ring) unique.insert(member.global_index);
  }
  if (total <= 10U || mature_count < 10000U) return true;
  if (unique.size() < total * 8U / 10U) return false;
  const auto median = *std::next(unique.begin(), static_cast<std::ptrdiff_t>(unique.size() / 2U));
  return median >= mature_count * 6U / 10U;
}

std::vector<const altbase::monero_clean::OwnedOutput*> select_outputs(
  const altbase::monero_clean::ScanState& state,
  std::uint64_t tip_height,
  std::uint64_t amount,
  std::uint64_t fee,
  bool send_max
) {
  std::vector<const altbase::monero_clean::OwnedOutput*> available;
  for (const auto& output : state.outputs) {
    if (output.spent || output.unlock_height > tip_height || output.secret_key.empty()) continue;
    available.push_back(&output);
  }
  std::sort(available.begin(), available.end(), [](const auto* left, const auto* right) {
    if (left->amount != right->amount) return left->amount > right->amount;
    return left->global_index < right->global_index;
  });
  if (send_max) return available;
  if (amount > std::numeric_limits<std::uint64_t>::max() - fee) {
    throw std::runtime_error("requested amount overflows");
  }
  const auto required = amount + fee;
  std::vector<const altbase::monero_clean::OwnedOutput*> selected;
  std::uint64_t total = 0;
  for (const auto* output : available) {
    selected.push_back(output);
    if (total > std::numeric_limits<std::uint64_t>::max() - output->amount) {
      throw std::runtime_error("wallet balance overflow");
    }
    total += output->amount;
    if (total >= required) return selected;
  }
  throw std::runtime_error("not enough spendable funds");
}

std::vector<altbase::monero_clean::SpendSource> create_spend_sources(
  const std::vector<const altbase::monero_clean::OwnedOutput*>& selected,
  const OutputDistribution& distribution
) {
  if (selected.empty()) throw std::runtime_error("not enough spendable funds");
  if (distribution.mature_count < 4096U) throw std::runtime_error("node output set is unexpectedly small");
  for (unsigned attempt = 0; attempt < 5U; ++attempt) {
    std::vector<altbase::monero_clean::SpendSource> sources;
    std::vector<std::uint64_t> requested_indices;
    sources.reserve(selected.size());
    requested_indices.reserve(selected.size() * 16U);
    for (const auto* owned : selected) {
      altbase::monero_clean::SpendSource source;
      source.output = *owned;
      std::set<std::uint64_t> indices{owned->global_index};
      while (indices.size() < 16U) {
        indices.insert(pick_gamma_output(distribution));
      }
      for (const auto index : indices) {
        source.ring.push_back({index, {}, {}});
        requested_indices.push_back(index);
      }
      sources.push_back(std::move(source));
    }

    // Match the daemon check before spending bandwidth on /get_outs.bin.  A
    // fresh sample is safer than submitting a statistically invalid ring.
    if (!rings_pass_sanity(sources, distribution.mature_count)) continue;

    const auto response = network_post(
      "/get_outs.bin",
      altbase::monero_clean::ring_outputs_request(requested_indices),
      "application/octet-stream",
      60000
    );
    const auto outputs = altbase::monero_clean::parse_ring_outputs_response(response);
    if (outputs.size() != requested_indices.size()) throw std::runtime_error("node returned the wrong number of ring outputs");
    bool retry = false;
    std::size_t flat_index = 0;
    for (auto& source : sources) {
      for (auto& member : source.ring) {
        const auto& output = outputs[flat_index++];
        if (!output.unlocked && member.global_index != source.output.global_index) retry = true;
        member.public_key = output.public_key;
        member.commitment = output.commitment;
      }
    }
    if (!retry) return sources;
  }
  throw std::runtime_error("node did not provide enough unlocked ring outputs");
}

Params send_wallet_transaction(
  const WalletIdentity& identity,
  const Request& request,
  const altbase::monero_clean::ScanState& state,
  std::uint64_t tip_height
) {
  const auto send_max = get_param(request.params, "sendMax") == "true";
  const auto amount = send_max ? 0U : altbase::monero_clean::atomic_amount(get_param(request.params, "amount"));
  const auto fee_text = get_param(request.params, "fee");
  const auto fee = altbase::monero_clean::atomic_amount(fee_text.empty() ? "0.0001" : fee_text);
  const auto selected = select_outputs(state, tip_height, amount, fee, send_max);
  auto sources = create_spend_sources(selected, output_distribution(tip_height));
  altbase::monero_clean::SpendKeys keys;
  keys.private_spend = identity.private_spend;
  keys.public_spend = identity.public_spend;
  keys.public_view = identity.public_view;
  const auto built = altbase::monero_clean::build_transaction(
    keys, get_param(request.params, "to"), amount, fee, send_max, std::move(sources)
  );
  const auto response = network_post(
    "/sendrawtransaction",
    "{\"tx_as_hex\":\"" + hex(reinterpret_cast<const std::uint8_t*>(built.blob.data()), built.blob.size())
      + "\",\"do_not_relay\":false}",
    "application/json",
    60000
  );
  const auto status = json_string_field(response, "status");
  if (status != "OK") {
    auto reason = json_string_field(response, "reason");
    const auto add_reason = [&](const char* value) {
      if (!reason.empty()) reason += ", ";
      reason += value;
    };
    if (reason.empty()) {
      if (json_bool_field(response, "low_mixin")) add_reason("bad ring size");
      if (json_bool_field(response, "double_spend")) add_reason("double spend");
      if (json_bool_field(response, "invalid_input")) add_reason("invalid input");
      if (json_bool_field(response, "invalid_output")) add_reason("invalid output");
      if (json_bool_field(response, "too_few_outputs")) add_reason("too few outputs");
      if (json_bool_field(response, "too_big")) add_reason("transaction too large");
      if (json_bool_field(response, "overspend")) add_reason("overspend");
      if (json_bool_field(response, "fee_too_low")) add_reason("fee too low");
      if (json_bool_field(response, "sanity_check_failed")) add_reason("transaction ring sanity check failed");
      if (json_bool_field(response, "tx_extra_too_big")) add_reason("transaction extra is too large");
      if (json_bool_field(response, "nonzero_unlock_time")) add_reason("transaction unlock time is not zero");
      if (json_bool_field(response, "not_relayed")) add_reason("transaction was not relayed");
    }
    throw std::runtime_error(reason.empty() ? "node rejected the transaction without a reason" : reason);
  }
  return {
    {"ok", "true"},
    {"code", "monero-native-wallet"},
    {"error", ""},
    {"txid", built.transaction_id},
    {"amount", altbase::monero_clean::decimal_from_atomic(built.amount)},
    {"fee", altbase::monero_clean::decimal_from_atomic(built.fee)},
  };
}

void emit_progress(
  const Request& request,
  std::uint64_t from,
  std::uint64_t current,
  std::uint64_t tip,
  const WalletIdentity* identity = nullptr,
  const altbase::monero_clean::ScanState* state = nullptr
) {
  const auto token = get_param(request.params, "progressToken");
  if (token.empty()) return;
  const auto total = tip >= from ? tip - from + 1U : 0;
  const auto scanned = current >= from ? std::min(total, current - from + 1U) : 0;
  const auto remaining = total >= scanned ? total - scanned : 0;
  const auto percent = total == 0 ? 100U : std::min<std::uint64_t>(100, scanned * 100U / total);
  auto event = "{\"id\":\"" + json_escape(request.id)
    + "\",\"event\":\"progress\",\"payload\":{\"type\":\"privacyRecovery\",\"progressToken\":\""
    + json_escape(token) + "\",\"coin\":\"monero\",\"fromHeight\":" + std::to_string(from)
    + ",\"currentHeight\":" + std::to_string(current) + ",\"tipHeight\":" + std::to_string(tip)
    + ",\"totalBlocks\":" + std::to_string(total) + ",\"scannedBlocks\":" + std::to_string(scanned)
    + ",\"blocksRemaining\":" + std::to_string(remaining) + ",\"percent\":" + std::to_string(percent);
  if (identity && state) {
    event += ",\"checkpoint\":{\"address\":\"" + json_escape(identity->address)
      + "\",\"balance\":\"" + altbase::monero_clean::decimal_from_atomic(
        altbase::monero_clean::wallet_balance(*state)
      )
      + "\",\"spendable\":\"" + altbase::monero_clean::decimal_from_atomic(
        altbase::monero_clean::wallet_spendable(*state, tip)
      )
      + "\",\"transactions\":" + altbase::monero_clean::wallet_transactions_json(*state, tip)
      + ",\"lastScannedHeight\":" + std::to_string(state->last_scanned_height)
      + ",\"scanState\":\"" + json_escape(altbase::monero_clean::scan_state_json(*state)) + "\"}";
  }
  event += "}}\n";
  std::fwrite(event.data(), 1, event.size(), stdout);
  std::fflush(stdout);
}

class MoneroModule {
 public:
  std::string dispatch(const Request& request) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (get_param(request.params, "coin") != kCoin) {
      return module_error(request.id, "bad-coin", "request was routed to the wrong coin module");
    }
    const auto identity = derive_identity(get_param(request.params, "phrase"));
    if (request.method == "privacyScope") {
      return module_response(request.id, {
        {"enginePassword", identity.password},
        {"scope", identity.scope},
        {"payload", recovery_bundle(identity)},
        {"address", identity.address},
        {"privateSpendKey", hex(identity.private_spend)},
        {"privateViewKey", hex(identity.private_view)},
        {"publicSpendKey", hex(identity.public_spend)},
        {"publicViewKey", hex(identity.public_view)},
      });
    }
    if (request.method != "privacyLightWallet") {
      return module_error(request.id, "bad-method", "unsupported wallet method");
    }

    const auto action = get_param(request.params, "action");
    if (action != "ensure" && action != "warm" && action != "snapshot" && action != "send") {
      return wallet_error(request.id, "unsupported wallet action");
    }
    const auto restore_height = height_param(request.params, "restoreStartHeight");
    std::string server_status;
    const auto tip = node_height(server_status);
    auto state = altbase::monero_clean::parse_scan_state(get_param(request.params, "scanState"));
    const auto durable_state = state;
    std::uint64_t from = restore_height;
    if (state.last_scanned_height >= restore_height && state.last_scanned_height > kReorgOverlap) {
      from = std::max(restore_height, state.last_scanned_height - kReorgOverlap);
    }
    if (from > tip) from = tip;
    altbase::monero_clean::prune_scan_state(state, from);
    emit_progress(request, from, from > 0 ? from - 1U : 0, tip);

    altbase::monero_clean::ScanKeys scan_keys;
    scan_keys.private_spend = identity.private_spend;
    scan_keys.private_view = identity.private_view;
    scan_keys.public_spend = identity.public_spend;
    // Pruned responses stay comfortably below the server's 64 MiB ceiling at
    // Monero's RPC maximum of 1000 blocks (about 11 MiB in the live vector).
    // Paying the public-node/TLS latency once per 1000 blocks makes recovery
    // several times faster on a poor connection.
    constexpr std::uint64_t block_batch = 1000;
    std::string scan_error;
    bool scanned_batch = false;
    for (std::uint64_t batch_from = from; batch_from <= tip;) {
      try {
        auto blocks = altbase::monero_clean::parse_fast_blocks_response(
          fast_blocks_response(batch_from, block_batch)
        );
        if (blocks.start_height != batch_from || blocks.block_count == 0) {
          throw std::runtime_error("node returned a non-contiguous block batch");
        }
        if (blocks.block_count - 1U > std::numeric_limits<std::uint64_t>::max() - batch_from) {
          throw std::runtime_error("node returned an overflowing block range");
        }
        const auto response_to = batch_from + blocks.block_count - 1U;
        blocks.transactions.erase(
          std::remove_if(blocks.transactions.begin(), blocks.transactions.end(), [&](const auto& transaction) {
            return transaction.height > tip;
          }),
          blocks.transactions.end()
        );
        const auto batch_to = std::min(response_to, tip);
        altbase::monero_clean::apply_scannable_transactions(state, scan_keys, blocks.transactions, tip);
        state.last_scanned_height = batch_to;
        scanned_batch = true;
        emit_progress(request, from, batch_to, tip, &identity, &state);
        if (batch_to == std::numeric_limits<std::uint64_t>::max()) break;
        batch_from = batch_to + 1U;
      } catch (const std::exception& error) {
        scan_error = error.what();
        if (!scanned_batch && durable_state.last_scanned_height >= restore_height) state = durable_state;
        break;
      }
    }

    const auto balance = altbase::monero_clean::wallet_balance(state);
    const auto spendable = altbase::monero_clean::wallet_spendable(state, tip);
    if (!scan_error.empty()) {
      return module_response(request.id, {
        {"ok", action == "send" ? "false" : "true"},
        {"code", "monero-native-wallet-syncing"},
        {"error", scan_error},
        {"address", identity.address},
        {"balance", altbase::monero_clean::decimal_from_atomic(balance)},
        {"spendable", altbase::monero_clean::decimal_from_atomic(spendable)},
        {"transactions", altbase::monero_clean::wallet_transactions_json(state, tip)},
        {"lastScannedHeight", std::to_string(state.last_scanned_height)},
        {"scanState", altbase::monero_clean::scan_state_json(state)},
        {"serverStatus", server_status},
      });
    }
    if (action == "send") {
      return module_response(request.id, send_wallet_transaction(identity, request, state, tip));
    }
    return module_response(request.id, {
      {"ok", "true"},
      {"code", "monero-native-wallet"},
      {"error", ""},
      {"address", identity.address},
      {"balance", altbase::monero_clean::decimal_from_atomic(balance)},
      {"spendable", altbase::monero_clean::decimal_from_atomic(spendable)},
      {"transactions", altbase::monero_clean::wallet_transactions_json(state, tip)},
      {"lastScannedHeight", std::to_string(state.last_scanned_height)},
      {"scanState", altbase::monero_clean::scan_state_json(state)},
      {"serverStatus", server_status},
    });
  }

 private:
  static std::string wallet_error(const std::string& id, const std::string& message) {
    return module_response(id, {
      {"ok", "false"},
      {"code", "monero-native-wallet-error"},
      {"error", message},
      {"transactions", "[]"},
    });
  }

  std::mutex mutex_;
};

char* copy_response(const std::string& value) {
  auto* output = static_cast<char*>(std::malloc(value.size() + 1U));
  if (!output) return nullptr;
  std::memcpy(output, value.c_str(), value.size() + 1U);
  return output;
}

MoneroModule& module() {
  static MoneroModule instance;
  return instance;
}

}  // namespace

ALTBASE_MONERO_API char* ALTBASE_MONERO_CALL altbase_monero_wallet_request(const char* request) {
  std::string id = kCoin;
  try {
    const auto parsed = JsonCursor(request).parse_request();
    if (!parsed.id.empty()) id = parsed.id;
    return copy_response(module().dispatch(parsed));
  } catch (const std::exception& error) {
    return copy_response(module_error(id, "monero-wallet-error", error.what()));
  } catch (...) {
    return copy_response(module_error(id, "monero-wallet-error", "unknown wallet failure"));
  }
}

ALTBASE_MONERO_API void ALTBASE_MONERO_CALL altbase_monero_wallet_free(char* value) {
  std::free(value);
}
