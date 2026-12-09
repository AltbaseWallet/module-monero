#include "monero_clean_binary.hpp"

#include <algorithm>
#include <iostream>
#include <iterator>
#include <stdexcept>
#include <string>
#include <vector>

int main(int argc, char** argv) {
  using namespace altbase::monero_clean;
  if (argc == 1) {
    const auto request = fast_blocks_request(3'700'000, 1000);
    const auto prune = request.find("prune");
    if (prune == std::string::npos || prune + 6U >= request.size()
        || static_cast<unsigned char>(request[prune + 6U]) != 1U) {
      throw std::runtime_error("fast block request did not enable pruning");
    }
    bool rejected_oversized_batch = false;
    try {
      (void)fast_blocks_request(3'700'000, 1001);
    } catch (const std::exception&) {
      rejected_oversized_batch = true;
    }
    if (!rejected_oversized_batch) throw std::runtime_error("oversized fast block batch was accepted");
    std::cout << "pruned fast-block request enabled\n";
    return 0;
  }
  if (argc < 3 || argc > 4) throw std::runtime_error("usage: binary-test request HEIGHT [MAX_BLOCKS] | parse HEIGHT [MIN_EXTRA_BYTES]");
  const auto height = std::stoull(argv[2]);
  if (std::string(argv[1]) == "request") {
    const auto max_blocks = argc == 4 ? std::stoull(argv[3]) : 1;
    std::cout << fast_blocks_request(height, max_blocks);
    return 0;
  }
  if (std::string(argv[1]) != "parse") throw std::runtime_error("unknown test mode");
  const std::string response(
    std::istreambuf_iterator<char>(std::cin),
    std::istreambuf_iterator<char>()
  );
  const auto result = parse_fast_blocks_response(response);
  if (result.start_height != height) throw std::runtime_error("unexpected start height in block batch");
  if (result.transactions.empty() || !result.transactions.front().coinbase) throw std::runtime_error("reward transaction is missing");
  std::size_t largest_extra = 0;
  for (const auto& transaction : result.transactions) {
    if (transaction.global_indices.size() != transaction.outputs.size()) {
      throw std::runtime_error("output indices are incomplete");
    }
    largest_extra = std::max(largest_extra, transaction.extra.size());
  }
  if (argc == 4 && largest_extra < std::stoull(argv[3])) throw std::runtime_error("block batch does not contain the expected large transaction extra");
  std::cout << result.transactions.front().transaction_id << ' ' << result.transactions.size() << '\n';
}
