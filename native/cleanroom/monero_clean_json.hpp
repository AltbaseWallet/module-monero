#pragma once

#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <vector>

namespace altbase::monero_clean {

class JsonValue {
 public:
  enum class Type { null_value, boolean, number, string, array, object };

  Type type() const { return type_; }
  bool is_null() const { return type_ == Type::null_value; }
  bool is_array() const { return type_ == Type::array; }
  bool is_object() const { return type_ == Type::object; }
  const std::string& text() const;
  bool boolean() const;
  std::uint64_t uint64() const;
  const std::vector<JsonValue>& array() const;
  const std::map<std::string, JsonValue>& object() const;
  const JsonValue* find(std::string_view key) const;
  const JsonValue& require(std::string_view key) const;

 private:
  friend class JsonParser;
  Type type_ = Type::null_value;
  std::string text_;
  bool boolean_ = false;
  std::vector<JsonValue> array_;
  std::map<std::string, JsonValue> object_;
};

JsonValue parse_json(std::string_view input);

struct OutputDistributionData {
  std::vector<std::uint64_t> cumulative;
  std::uint64_t base = 0;
  std::uint64_t start_height = 0;
};

OutputDistributionData parse_output_distribution_json(std::string_view input);

}  // namespace altbase::monero_clean
