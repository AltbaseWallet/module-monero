#include "monero_clean_json.hpp"

#include <fstream>
#include <iostream>
#include <sstream>
#include <stdexcept>

int main(int argc, char** argv) {
  using altbase::monero_clean::parse_json;
  const auto value = parse_json(
    "{\"height\":3731439,\"ok\":true,\"items\":[\"line\\ntext\",null,{\"x\":7}]}"
  );
  if (value.require("height").uint64() != 3731439) throw std::runtime_error("height mismatch");
  if (!value.require("ok").boolean()) throw std::runtime_error("boolean mismatch");
  const auto& items = value.require("items").array();
  if (items.size() != 3 || items[0].text() != "line\ntext" || !items[1].is_null()) {
    throw std::runtime_error("array mismatch");
  }
  if (items[2].require("x").uint64() != 7) throw std::runtime_error("nested object mismatch");

  const auto distribution = altbase::monero_clean::parse_output_distribution_json(
    "{\"result\":{\"status\":\"OK\",\"distributions\":[{\"amount\":0,\"base\":7,"
    "\"start_height\":42,\"distribution\":[8,8,11,19]}]}}"
  );
  if (distribution.base != 7 || distribution.start_height != 42
      || distribution.cumulative != std::vector<std::uint64_t>({8, 8, 11, 19})) {
    throw std::runtime_error("output distribution mismatch");
  }

  if (argc > 1) {
    std::ifstream stream(argv[1], std::ios::binary);
    std::ostringstream buffer;
    buffer << stream.rdbuf();
    const auto live = altbase::monero_clean::parse_output_distribution_json(buffer.str());
    if (live.cumulative.size() < 10U) throw std::runtime_error("live output distribution is too short");
    std::cout << "live output distribution: " << live.cumulative.size() << " blocks, base " << live.base << '\n';
  }
  std::cout << "monero_clean_json: all vectors passed\n";
}
