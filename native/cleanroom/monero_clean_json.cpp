#include "monero_clean_json.hpp"

#include <cctype>
#include <limits>
#include <stdexcept>

namespace altbase::monero_clean {

const std::string& JsonValue::text() const {
  if (type_ != Type::string && type_ != Type::number) throw std::runtime_error("JSON value is not text");
  return text_;
}

bool JsonValue::boolean() const {
  if (type_ != Type::boolean) throw std::runtime_error("JSON value is not boolean");
  return boolean_;
}

std::uint64_t JsonValue::uint64() const {
  if (type_ != Type::number) throw std::runtime_error("JSON value is not a number");
  if (text_.empty() || text_[0] == '-') throw std::runtime_error("JSON number is not unsigned");
  std::uint64_t value = 0;
  for (const auto c : text_) {
    if (c < '0' || c > '9') throw std::runtime_error("JSON number is not an integer");
    const auto digit = static_cast<unsigned>(c - '0');
    if (value > (std::numeric_limits<std::uint64_t>::max() - digit) / 10U) {
      throw std::runtime_error("JSON integer is too large");
    }
    value = value * 10U + digit;
  }
  return value;
}

const std::vector<JsonValue>& JsonValue::array() const {
  if (type_ != Type::array) throw std::runtime_error("JSON value is not an array");
  return array_;
}

const std::map<std::string, JsonValue>& JsonValue::object() const {
  if (type_ != Type::object) throw std::runtime_error("JSON value is not an object");
  return object_;
}

const JsonValue* JsonValue::find(std::string_view key) const {
  if (type_ != Type::object) return nullptr;
  const auto found = object_.find(std::string(key));
  return found == object_.end() ? nullptr : &found->second;
}

const JsonValue& JsonValue::require(std::string_view key) const {
  const auto* value = find(key);
  if (!value) throw std::runtime_error("JSON field is missing: " + std::string(key));
  return *value;
}

class JsonParser {
 public:
  explicit JsonParser(std::string_view input) : input_(input) {}

  JsonValue parse() {
    skip_space();
    auto value = parse_value();
    skip_space();
    if (position_ != input_.size()) fail("unexpected trailing data");
    return value;
  }

 private:
  [[noreturn]] void fail(const char* message) const {
    throw std::runtime_error(std::string("invalid JSON at byte ") + std::to_string(position_) + ": " + message);
  }

  void skip_space() {
    while (position_ < input_.size() && std::isspace(static_cast<unsigned char>(input_[position_]))) ++position_;
  }

  bool take(char expected) {
    if (position_ >= input_.size() || input_[position_] != expected) return false;
    ++position_;
    return true;
  }

  void expect(char expected) {
    if (!take(expected)) fail("unexpected character");
  }

  bool take_word(std::string_view word) {
    if (input_.substr(position_, word.size()) != word) return false;
    position_ += word.size();
    return true;
  }

  static unsigned hex_digit(char value) {
    if (value >= '0' && value <= '9') return static_cast<unsigned>(value - '0');
    if (value >= 'a' && value <= 'f') return static_cast<unsigned>(value - 'a' + 10);
    if (value >= 'A' && value <= 'F') return static_cast<unsigned>(value - 'A' + 10);
    throw std::runtime_error("invalid JSON Unicode escape");
  }

  void append_utf8(std::string& output, unsigned codepoint) {
    if (codepoint <= 0x7fU) output.push_back(static_cast<char>(codepoint));
    else if (codepoint <= 0x7ffU) {
      output.push_back(static_cast<char>(0xc0U | (codepoint >> 6U)));
      output.push_back(static_cast<char>(0x80U | (codepoint & 0x3fU)));
    } else if (codepoint <= 0xffffU) {
      output.push_back(static_cast<char>(0xe0U | (codepoint >> 12U)));
      output.push_back(static_cast<char>(0x80U | ((codepoint >> 6U) & 0x3fU)));
      output.push_back(static_cast<char>(0x80U | (codepoint & 0x3fU)));
    } else {
      output.push_back(static_cast<char>(0xf0U | (codepoint >> 18U)));
      output.push_back(static_cast<char>(0x80U | ((codepoint >> 12U) & 0x3fU)));
      output.push_back(static_cast<char>(0x80U | ((codepoint >> 6U) & 0x3fU)));
      output.push_back(static_cast<char>(0x80U | (codepoint & 0x3fU)));
    }
  }

  unsigned parse_hex_quad() {
    if (position_ + 4U > input_.size()) fail("truncated Unicode escape");
    unsigned value = 0;
    for (unsigned index = 0; index < 4; ++index) value = value * 16U + hex_digit(input_[position_++]);
    return value;
  }

  std::string parse_string() {
    expect('"');
    std::string output;
    while (position_ < input_.size()) {
      const auto c = input_[position_++];
      if (c == '"') return output;
      if (c != '\\') {
        if (static_cast<unsigned char>(c) < 0x20U) fail("control character in string");
        output.push_back(c);
        continue;
      }
      if (position_ >= input_.size()) fail("truncated string escape");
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
          auto codepoint = parse_hex_quad();
          if (codepoint >= 0xd800U && codepoint <= 0xdbffU) {
            if (!take('\\') || !take('u')) fail("invalid Unicode surrogate pair");
            const auto low = parse_hex_quad();
            if (low < 0xdc00U || low > 0xdfffU) fail("invalid Unicode surrogate pair");
            codepoint = 0x10000U + ((codepoint - 0xd800U) << 10U) + (low - 0xdc00U);
          } else if (codepoint >= 0xdc00U && codepoint <= 0xdfffU) {
            fail("unexpected low Unicode surrogate");
          }
          append_utf8(output, codepoint);
          break;
        }
        default: fail("unknown string escape");
      }
    }
    fail("unterminated string");
  }

  JsonValue parse_number() {
    const auto start = position_;
    take('-');
    if (take('0')) {
      if (position_ < input_.size() && std::isdigit(static_cast<unsigned char>(input_[position_]))) {
        fail("leading zero in number");
      }
    } else {
      if (position_ >= input_.size() || !std::isdigit(static_cast<unsigned char>(input_[position_]))) {
        fail("invalid number");
      }
      while (position_ < input_.size() && std::isdigit(static_cast<unsigned char>(input_[position_]))) ++position_;
    }
    if (take('.')) {
      if (position_ >= input_.size() || !std::isdigit(static_cast<unsigned char>(input_[position_]))) fail("invalid fraction");
      while (position_ < input_.size() && std::isdigit(static_cast<unsigned char>(input_[position_]))) ++position_;
    }
    if (position_ < input_.size() && (input_[position_] == 'e' || input_[position_] == 'E')) {
      ++position_;
      if (position_ < input_.size() && (input_[position_] == '+' || input_[position_] == '-')) ++position_;
      if (position_ >= input_.size() || !std::isdigit(static_cast<unsigned char>(input_[position_]))) fail("invalid exponent");
      while (position_ < input_.size() && std::isdigit(static_cast<unsigned char>(input_[position_]))) ++position_;
    }
    JsonValue value;
    value.type_ = JsonValue::Type::number;
    value.text_ = std::string(input_.substr(start, position_ - start));
    return value;
  }

  JsonValue parse_array() {
    JsonValue value;
    value.type_ = JsonValue::Type::array;
    expect('[');
    skip_space();
    if (take(']')) return value;
    while (true) {
      value.array_.push_back(parse_value());
      skip_space();
      if (take(']')) return value;
      expect(',');
      skip_space();
    }
  }

  JsonValue parse_object() {
    JsonValue value;
    value.type_ = JsonValue::Type::object;
    expect('{');
    skip_space();
    if (take('}')) return value;
    while (true) {
      if (position_ >= input_.size() || input_[position_] != '"') fail("object key is not a string");
      auto key = parse_string();
      skip_space();
      expect(':');
      skip_space();
      const auto inserted = value.object_.emplace(std::move(key), parse_value());
      if (!inserted.second) fail("duplicate object key");
      skip_space();
      if (take('}')) return value;
      expect(',');
      skip_space();
    }
  }

  JsonValue parse_value() {
    if (position_ >= input_.size()) fail("missing value");
    if (input_[position_] == '"') {
      JsonValue value;
      value.type_ = JsonValue::Type::string;
      value.text_ = parse_string();
      return value;
    }
    if (input_[position_] == '{') return parse_object();
    if (input_[position_] == '[') return parse_array();
    if (input_[position_] == '-' || std::isdigit(static_cast<unsigned char>(input_[position_]))) return parse_number();
    JsonValue value;
    if (take_word("true")) {
      value.type_ = JsonValue::Type::boolean;
      value.boolean_ = true;
      return value;
    }
    if (take_word("false")) {
      value.type_ = JsonValue::Type::boolean;
      value.boolean_ = false;
      return value;
    }
    if (take_word("null")) return value;
    fail("unknown value");
  }

  std::string_view input_;
  std::size_t position_ = 0;
};

JsonValue parse_json(std::string_view input) {
  return JsonParser(input).parse();
}

OutputDistributionData parse_output_distribution_json(std::string_view input) {
  const auto root = parse_json(input);
  const auto& result = root.require("result");
  const auto* status = result.find("status");
  if (status && status->text() != "OK") {
    throw std::runtime_error("node rejected output distribution request");
  }

  const JsonValue* rct = nullptr;
  for (const auto& entry : result.require("distributions").array()) {
    const auto* amount = entry.find("amount");
    if (amount && amount->uint64() == 0U) {
      rct = &entry;
      break;
    }
  }
  if (!rct) throw std::runtime_error("node omitted the RingCT output distribution");

  OutputDistributionData parsed;
  parsed.base = rct->require("base").uint64();
  parsed.start_height = rct->require("start_height").uint64();
  const auto& values = rct->require("distribution").array();
  if (values.empty()) throw std::runtime_error("node returned an invalid output distribution");
  parsed.cumulative.reserve(values.size());
  for (const auto& value : values) {
    const auto count = value.uint64();
    if (count < parsed.base || (!parsed.cumulative.empty() && count < parsed.cumulative.back())) {
      throw std::runtime_error("node returned a non-monotonic output distribution");
    }
    parsed.cumulative.push_back(count);
  }
  return parsed;
}

}  // namespace altbase::monero_clean
