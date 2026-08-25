#pragma once

#include "monero_clean_scan.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace altbase::monero_clean {

struct FastBlocksResponse {
  std::uint64_t start_height = 0;
  std::uint64_t current_height = 0;
  std::vector<ScannableTransaction> transactions;
  std::uint64_t block_count = 0;
};

struct RingOutput {
  Bytes32 public_key{};
  Bytes32 commitment{};
  Bytes32 transaction_id{};
  std::uint64_t height = 0;
  bool unlocked = false;
};

std::string fast_blocks_request(std::uint64_t start_height, std::uint64_t max_block_count);
FastBlocksResponse parse_fast_blocks_response(const std::string& response);
std::string ring_outputs_request(const std::vector<std::uint64_t>& global_indices);
std::vector<RingOutput> parse_ring_outputs_response(const std::string& response);

}  // namespace altbase::monero_clean
