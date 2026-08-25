#include "monero_clean_crypto.hpp"

#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

void expect_equal(const std::string& name, const std::string& actual, const std::string& expected) {
  if (actual == expected) return;
  throw std::runtime_error(name + " mismatch\nexpected: " + expected + "\nactual:   " + actual);
}

}  // namespace

int main() {
  using namespace altbase::monero_clean;

  expect_equal(
    "SHA-256",
    hex(sha256("abc")),
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
  );
  expect_equal(
    "Keccak-256",
    hex(keccak_256("")),
    "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
  );

  Bytes32 one{};
  one[0] = 1;
  const auto two = scalar_from_uint64(2);
  const auto three = scalar_from_uint64(3);
  expect_equal("scalar addition", hex(scalar_add_mod(one, two)), hex(three));
  expect_equal("scalar subtraction", hex(scalar_sub_mod(two, three)),
    "ecd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");
  expect_equal("scalar multiplication", hex(scalar_mul_mod(two, three)),
    "0600000000000000000000000000000000000000000000000000000000000000");
  expect_equal("scalar inversion", hex(scalar_mul_mod(three, scalar_inverse(three))), hex(one));
  expect_equal(
    "Edwards base point",
    hex(public_key_from_secret(one)),
    "5866666666666666666666666666666666666666666666666666666666666666"
  );
  expect_equal(
    "point addition",
    hex(point_add_keys(public_key_from_secret(one), public_key_from_secret(two))),
    hex(public_key_from_secret(three))
  );
  expect_equal(
    "point subtraction",
    hex(point_sub_keys(public_key_from_secret(three), public_key_from_secret(two))),
    hex(public_key_from_secret(one))
  );
  expect_equal(
    "point scalar multiplication",
    hex(point_scalar_mul(public_key_from_secret(three), two)),
    hex(public_key_from_secret(scalar_from_uint64(6)))
  );

  const std::string phrase =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
  std::string spend_material("altbase-monero-spend-v1", 23);
  spend_material.push_back('\0');
  spend_material += phrase;
  auto private_spend = reduce_scalar(keccak_256(spend_material));
  auto private_view = reduce_scalar(keccak_256(private_spend.data(), private_spend.size()));
  auto public_spend = public_key_from_secret(private_spend);
  auto public_view = public_key_from_secret(private_view);
  expect_equal(
    "private spend key",
    hex(private_spend),
    "c33dca14a2a3d1a5044c4f754fa02ce74542f0d1ca1d3f78ffa5ce32adc8760f"
  );
  expect_equal(
    "private view key",
    hex(private_view),
    "40179f4883daa65b4d80b617ca3309095e10ba974487c351ad9baf2435539209"
  );
  expect_equal(
    "public spend key",
    hex(public_spend),
    "addb5aaaf9d5ec9abbe5948a78551f458b367fa8bd58c3ba1cf0fe23c00127c5"
  );
  expect_equal(
    "public view key",
    hex(public_view),
    "19a2a7d46315765678c59c6c1f3dcb4a332233f7640daa8196107cdb274fa7ea"
  );
  expect_equal(
    "mainnet address",
    mainnet_address(public_spend, public_view),
    "48DEcZ65iuqSt7aKsc9D4JCdfPtiviqXYY8Xj3wSUhRGZy7rkeg1ewwFTtJGKo2okEDQqAZz29LemNg9c5tPcCDkTThxGK4"
  );

  expect_equal(
    "key derivation",
    hex(key_derivation(
      bytes32_from_hex("fdfd97d2ea9f1c25df773ff2c973d885653a3ee643157eb0ae2b6dd98f0b6984"),
      bytes32_from_hex("eb2bd1cf0c5e074f9dbf38ebbc99c316f54e21803048c687a3bb359f7a713b02")
    )),
    "4e0bd2c41325a1b89a9f7413d4d05e0a5a4936f241dccc3c7d0c539ffe00ef67"
  );
  expect_equal(
    "derived public key",
    hex(derive_output_public_key(
      bytes32_from_hex("13bb0039172efee53059c7a973dc5f6f3c0a07611ebb0f5609cd833d5d25846c"),
      1,
      bytes32_from_hex("5ca5429e836cd4172b7427ca8dc639f39c299f1b8e0d00f9d3f9a5bb2e49251a")
    )),
    "52e0a76a5785d12737dba717fd6c90e0e7d7a1a6c758543758abe578793c7a52"
  );
  expect_equal(
    "derived secret key",
    hex(derive_output_secret_key(
      bytes32_from_hex("0fc47054f355ced4d67de73bfa12e4c78ff19089548fffa7d07a674741860f97"),
      66,
      bytes32_from_hex("5619c62aa4ad787274b1071598b6ecacf4f9dacca2fd11b0c80741b744400500")
    )),
    "55297d64b0c0556d5583ce0e30c2024ccce90c93d16bdeb4e40fce7afff87803"
  );
  const auto view_tag = derive_view_tag(
    bytes32_from_hex("0fc47054f355ced4d67de73bfa12e4c78ff19089548fffa7d07a674741860f97"),
    3
  );
  expect_equal("view tag", hex(&view_tag, 1), "1b");
  expect_equal(
    "key image map",
    hex(key_image(
      bytes32_from_hex("e46b60ebfe610b8ba761032018471e5719bb77ea1cd945475c4a4abe7224bfd0"),
      one
    )),
    "3bfb7a0466a72dbb5dcd076c7411c7a6074bd27b20256b32e8676bf182418d70"
  );
  expect_equal(
    "key image",
    hex(key_image(
      bytes32_from_hex("e46b60ebfe610b8ba761032018471e5719bb77ea1cd945475c4a4abe7224bfd0"),
      bytes32_from_hex("981d477fb18897fa1f784c89721a9d600bf283f06b89cb018a077f41dcefef0f")
    )),
    "a637203ec41eab772532d30420eac80612fce8e44f1758bc7e2cb1bdda815887"
  );

  std::cout << "monero_clean_crypto: all vectors passed\n";
  return 0;
}
