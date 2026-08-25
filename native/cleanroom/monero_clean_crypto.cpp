#include "monero_clean_crypto.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <stdexcept>
#include <vector>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>
#endif

namespace altbase::monero_clean {
namespace {

using u64 = std::uint64_t;
using u128 = unsigned __int128;

constexpr u64 rotate_left(u64 value, unsigned amount) {
  return (value << amount) | (value >> (64U - amount));
}

u64 load_le64(const std::uint8_t* data) {
  u64 value = 0;
  for (unsigned index = 0; index < 8; ++index) {
    value |= static_cast<u64>(data[index]) << (index * 8U);
  }
  return value;
}

void store_le64(std::uint8_t* output, u64 value) {
  for (unsigned index = 0; index < 8; ++index) {
    output[index] = static_cast<std::uint8_t>(value >> (index * 8U));
  }
}

u64 next_keccak_round_constant(std::uint8_t& lfsr) {
  u64 constant = 0;
  for (unsigned index = 0; index < 7; ++index) {
    if ((lfsr & 1U) != 0) constant ^= 1ULL << ((1U << index) - 1U);
    const bool reduce = (lfsr & 0x80U) != 0;
    lfsr = static_cast<std::uint8_t>(lfsr << 1U);
    if (reduce) lfsr ^= 0x71U;
  }
  return constant;
}

void keccak_permute(std::array<u64, 25>& state) {
  std::uint8_t round_lfsr = 1;
  for (unsigned round = 0; round < 24; ++round) {
    std::array<u64, 5> column{};
    for (unsigned x = 0; x < 5; ++x) {
      column[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
    }
    for (unsigned x = 0; x < 5; ++x) {
      const u64 delta = column[(x + 4) % 5] ^ rotate_left(column[(x + 1) % 5], 1);
      for (unsigned y = 0; y < 25; y += 5) state[y + x] ^= delta;
    }

    unsigned x = 1;
    unsigned y = 0;
    u64 current = state[x + 5U * y];
    for (unsigned index = 0; index < 24; ++index) {
      const unsigned next_x = y;
      const unsigned next_y = (2U * x + 3U * y) % 5U;
      const unsigned destination = next_x + 5U * next_y;
      const auto next = state[destination];
      const unsigned rotation = ((index + 1U) * (index + 2U) / 2U) % 64U;
      state[destination] = rotate_left(current, rotation);
      current = next;
      x = next_x;
      y = next_y;
    }

    for (unsigned y = 0; y < 25; y += 5) {
      const std::array<u64, 5> row = {
        state[y], state[y + 1], state[y + 2], state[y + 3], state[y + 4],
      };
      for (unsigned x = 0; x < 5; ++x) {
        state[y + x] = row[x] ^ ((~row[(x + 1) % 5]) & row[(x + 2) % 5]);
      }
    }
    state[0] ^= next_keccak_round_constant(round_lfsr);
  }
}

#ifndef _WIN32
constexpr std::array<std::uint32_t, 64> kShaConstants = {
  0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
  0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
  0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
  0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
  0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
  0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
  0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
  0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U,
};

constexpr std::uint32_t rotate_right(std::uint32_t value, unsigned amount) {
  return (value >> amount) | (value << (32U - amount));
}

std::uint32_t load_be32(const std::uint8_t* data) {
  return (static_cast<std::uint32_t>(data[0]) << 24U)
    | (static_cast<std::uint32_t>(data[1]) << 16U)
    | (static_cast<std::uint32_t>(data[2]) << 8U)
    | static_cast<std::uint32_t>(data[3]);
}

void sha_compress(std::array<std::uint32_t, 8>& state, const std::uint8_t* block) {
  std::array<std::uint32_t, 64> words{};
  for (unsigned index = 0; index < 16; ++index) words[index] = load_be32(block + index * 4U);
  for (unsigned index = 16; index < 64; ++index) {
    const auto s0 = rotate_right(words[index - 15], 7) ^ rotate_right(words[index - 15], 18) ^ (words[index - 15] >> 3U);
    const auto s1 = rotate_right(words[index - 2], 17) ^ rotate_right(words[index - 2], 19) ^ (words[index - 2] >> 10U);
    words[index] = words[index - 16] + s0 + words[index - 7] + s1;
  }

  auto a = state[0];
  auto b = state[1];
  auto c = state[2];
  auto d = state[3];
  auto e = state[4];
  auto f = state[5];
  auto g = state[6];
  auto h = state[7];
  for (unsigned index = 0; index < 64; ++index) {
    const auto sum1 = rotate_right(e, 6) ^ rotate_right(e, 11) ^ rotate_right(e, 25);
    const auto choice = (e & f) ^ ((~e) & g);
    const auto temp1 = h + sum1 + choice + kShaConstants[index] + words[index];
    const auto sum0 = rotate_right(a, 2) ^ rotate_right(a, 13) ^ rotate_right(a, 22);
    const auto majority = (a & b) ^ (a & c) ^ (b & c);
    const auto temp2 = sum0 + majority;
    h = g;
    g = f;
    f = e;
    e = d + temp1;
    d = c;
    c = b;
    b = a;
    a = temp1 + temp2;
  }
  state[0] += a;
  state[1] += b;
  state[2] += c;
  state[3] += d;
  state[4] += e;
  state[5] += f;
  state[6] += g;
  state[7] += h;
}
#endif

struct Field {
  std::array<u64, 5> limb{};
};

constexpr u64 kMask51 = (1ULL << 51U) - 1U;
constexpr std::array<u64, 5> kPrime = {
  kMask51 - 18U, kMask51, kMask51, kMask51, kMask51,
};
constexpr Field kEdwardsD{{
  929955233495203ULL, 466365720129213ULL, 1662059464998953ULL,
  2033849074728123ULL, 1442794654840575ULL,
}};
constexpr Field kBaseX{{
  1738742601995546ULL, 1146398526822698ULL, 2070867633025821ULL,
  562264141797630ULL, 587772402128613ULL,
}};
constexpr Field kBaseY{{
  1801439850948184ULL, 1351079888211148ULL, 450359962737049ULL,
  900719925474099ULL, 1801439850948198ULL,
}};
constexpr Field kSqrtMinusOne{{
  1718705420411056ULL, 234908883556509ULL, 2233514472574048ULL,
  2117202627021982ULL, 765476049583133ULL,
}};

Field field_carry(Field value) {
  for (unsigned pass = 0; pass < 2; ++pass) {
    for (unsigned index = 0; index < 4; ++index) {
      const auto carry = value.limb[index] >> 51U;
      value.limb[index] &= kMask51;
      value.limb[index + 1] += carry;
    }
    const auto carry = value.limb[4] >> 51U;
    value.limb[4] &= kMask51;
    value.limb[0] += carry * 19U;
  }
  return value;
}

Field field_add(const Field& left, const Field& right) {
  Field out;
  for (unsigned index = 0; index < 5; ++index) out.limb[index] = left.limb[index] + right.limb[index];
  return field_carry(out);
}

Field field_sub(const Field& left, const Field& right) {
  Field out;
  for (unsigned index = 0; index < 5; ++index) {
    out.limb[index] = left.limb[index] + 4U * kPrime[index] - right.limb[index];
  }
  return field_carry(out);
}

Field field_mul(const Field& left, const Field& right) {
  const auto& a = left.limb;
  const auto& b = right.limb;
  std::array<u128, 5> product = {
    static_cast<u128>(a[0]) * b[0] + 19U * (static_cast<u128>(a[1]) * b[4] + static_cast<u128>(a[2]) * b[3] + static_cast<u128>(a[3]) * b[2] + static_cast<u128>(a[4]) * b[1]),
    static_cast<u128>(a[0]) * b[1] + static_cast<u128>(a[1]) * b[0] + 19U * (static_cast<u128>(a[2]) * b[4] + static_cast<u128>(a[3]) * b[3] + static_cast<u128>(a[4]) * b[2]),
    static_cast<u128>(a[0]) * b[2] + static_cast<u128>(a[1]) * b[1] + static_cast<u128>(a[2]) * b[0] + 19U * (static_cast<u128>(a[3]) * b[4] + static_cast<u128>(a[4]) * b[3]),
    static_cast<u128>(a[0]) * b[3] + static_cast<u128>(a[1]) * b[2] + static_cast<u128>(a[2]) * b[1] + static_cast<u128>(a[3]) * b[0] + 19U * static_cast<u128>(a[4]) * b[4],
    static_cast<u128>(a[0]) * b[4] + static_cast<u128>(a[1]) * b[3] + static_cast<u128>(a[2]) * b[2] + static_cast<u128>(a[3]) * b[1] + static_cast<u128>(a[4]) * b[0],
  };

  for (unsigned index = 0; index < 4; ++index) {
    product[index + 1] += product[index] >> 51U;
    product[index] &= kMask51;
  }
  product[0] += 19U * (product[4] >> 51U);
  product[4] &= kMask51;
  product[1] += product[0] >> 51U;
  product[0] &= kMask51;

  Field out;
  for (unsigned index = 0; index < 5; ++index) out.limb[index] = static_cast<u64>(product[index]);
  return field_carry(out);
}

Field field_square(const Field& value) {
  return field_mul(value, value);
}

Field field_pow(const Field& value, const std::array<std::uint8_t, 32>& exponent, int highest_bit) {
  Field result{{1, 0, 0, 0, 0}};
  for (int bit = highest_bit; bit >= 0; --bit) {
    result = field_square(result);
    if ((exponent[static_cast<unsigned>(bit) / 8U] >> (static_cast<unsigned>(bit) % 8U)) & 1U) {
      result = field_mul(result, value);
    }
  }
  return result;
}

Field field_invert(const Field& value) {
  constexpr std::array<std::uint8_t, 32> exponent = {
    0xeb, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
  };
  return field_pow(value, exponent, 254);
}

bool field_at_least_prime(const Field& value) {
  for (int index = 4; index >= 0; --index) {
    if (value.limb[static_cast<unsigned>(index)] > kPrime[static_cast<unsigned>(index)]) return true;
    if (value.limb[static_cast<unsigned>(index)] < kPrime[static_cast<unsigned>(index)]) return false;
  }
  return true;
}

Field field_canonical(Field value) {
  value = field_carry(value);
  if (field_at_least_prime(value)) {
    u64 borrow = 0;
    for (unsigned index = 0; index < 5; ++index) {
      const u64 subtrahend = kPrime[index] + borrow;
      const u64 next_borrow = value.limb[index] < subtrahend ? 1U : 0U;
      value.limb[index] = (value.limb[index] - subtrahend) & kMask51;
      borrow = next_borrow;
    }
  }
  return value;
}

Bytes32 field_encode(Field value) {
  value = field_canonical(value);
  Bytes32 output{};
  for (unsigned limb = 0; limb < 5; ++limb) {
    for (unsigned bit = 0; bit < 51; ++bit) {
      if ((value.limb[limb] >> bit) & 1U) {
        const unsigned position = limb * 51U + bit;
        output[position / 8U] |= static_cast<std::uint8_t>(1U << (position % 8U));
      }
    }
  }
  return output;
}

Field field_decode(Bytes32 input) {
  input[31] &= 0x7fU;
  Field output;
  for (unsigned limb = 0; limb < 5; ++limb) {
    for (unsigned bit = 0; bit < 51; ++bit) {
      const unsigned position = limb * 51U + bit;
      if ((input[position / 8U] >> (position % 8U)) & 1U) {
        output.limb[limb] |= 1ULL << bit;
      }
    }
  }
  return field_canonical(output);
}

Field field_decode_full(Bytes32 input) {
  const auto high_bit = (input[31] >> 7U) & 1U;
  auto output = field_decode(input);
  output.limb[0] += 19U * high_bit;
  return field_canonical(field_carry(output));
}

bool field_equal(const Field& left, const Field& right) {
  return field_encode(left) == field_encode(right);
}

bool field_nonzero(const Field& value) {
  const auto encoded = field_encode(value);
  return std::any_of(encoded.begin(), encoded.end(), [](auto byte) { return byte != 0; });
}

bool field_negative(const Field& value) {
  return (field_encode(value)[0] & 1U) != 0;
}

Field field_negate(const Field& value) {
  return field_sub(Field{}, value);
}

Field field_sqrt(const Field& value) {
  constexpr std::array<std::uint8_t, 32> exponent = {
    0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x0f,
  };
  auto root = field_pow(value, exponent, 251);
  if (!field_equal(field_square(root), value)) root = field_mul(root, kSqrtMinusOne);
  if (!field_equal(field_square(root), value)) throw std::runtime_error("field element has no square root");
  return root;
}

Field field_divpowm1(const Field& u, const Field& v) {
  constexpr std::array<std::uint8_t, 32> exponent = {
    0xfd, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x0f,
  };
  const auto v3 = field_mul(field_square(v), v);
  const auto uv7 = field_mul(u, field_mul(field_square(v3), v));
  return field_mul(field_mul(field_pow(uv7, exponent, 251), v3), u);
}

struct Point {
  Field x;
  Field y;
  Field z;
  Field t;
};

Point point_identity() {
  return {Field{}, Field{{1, 0, 0, 0, 0}}, Field{{1, 0, 0, 0, 0}}, Field{}};
}

Point point_base() {
  return {kBaseX, kBaseY, Field{{1, 0, 0, 0, 0}}, field_mul(kBaseX, kBaseY)};
}

Point point_from_bytes(const Bytes32& encoded) {
  const auto sign = (encoded[31] >> 7U) & 1U;
  auto y_bytes = encoded;
  y_bytes[31] &= 0x7fU;
  const auto y = field_decode(y_bytes);
  if (field_encode(y) != y_bytes) throw std::runtime_error("invalid encoded curve point");
  const auto y_squared = field_square(y);
  const auto numerator = field_sub(y_squared, Field{{1, 0, 0, 0, 0}});
  const auto denominator = field_add(field_mul(kEdwardsD, y_squared), Field{{1, 0, 0, 0, 0}});
  auto x = field_sqrt(field_mul(numerator, field_invert(denominator)));
  if (field_negative(x) != (sign != 0)) x = field_negate(x);
  if (!field_nonzero(x) && sign != 0) throw std::runtime_error("invalid encoded curve point sign");
  return {x, y, Field{{1, 0, 0, 0, 0}}, field_mul(x, y)};
}

Point point_add(const Point& left, const Point& right) {
  const auto a = field_mul(field_sub(left.y, left.x), field_sub(right.y, right.x));
  const auto b = field_mul(field_add(left.y, left.x), field_add(right.y, right.x));
  const auto c = field_mul(Field{{2, 0, 0, 0, 0}}, field_mul(kEdwardsD, field_mul(left.t, right.t)));
  const auto d = field_mul(Field{{2, 0, 0, 0, 0}}, field_mul(left.z, right.z));
  const auto e = field_sub(b, a);
  const auto f = field_sub(d, c);
  const auto g = field_add(d, c);
  const auto h = field_add(b, a);
  return {
    field_mul(e, f),
    field_mul(g, h),
    field_mul(f, g),
    field_mul(e, h),
  };
}

Point point_scalar_base(const Bytes32& scalar) {
  auto result = point_identity();
  auto addend = point_base();
  for (unsigned bit = 0; bit < 256; ++bit) {
    if ((scalar[bit / 8U] >> (bit % 8U)) & 1U) result = point_add(result, addend);
    addend = point_add(addend, addend);
  }
  return result;
}

Point point_scalar(const Point& point, const Bytes32& scalar) {
  auto result = point_identity();
  auto addend = point;
  for (unsigned bit = 0; bit < 256; ++bit) {
    if ((scalar[bit / 8U] >> (bit % 8U)) & 1U) result = point_add(result, addend);
    addend = point_add(addend, addend);
  }
  return result;
}

Point point_mul8(Point point) {
  for (unsigned index = 0; index < 3; ++index) point = point_add(point, point);
  return point;
}

Point point_hash_to_curve(const Bytes32& input) {
  const auto root_negative_double = field_decode(Bytes32{
    0xee, 0x41, 0x1c, 0x32, 0x75, 0x69, 0xa7, 0x22,
    0x8d, 0x73, 0x2a, 0xb9, 0xa8, 0x04, 0x94, 0xd1,
    0xe3, 0x19, 0xfb, 0x41, 0x37, 0xc5, 0xa9, 0x20,
    0x17, 0x1b, 0xd6, 0xda, 0xef, 0xfb, 0x71, 0x7e,
  });
  const auto root_positive_double = field_decode(Bytes32{
    0xe0, 0x9a, 0x7c, 0x60, 0x83, 0x64, 0xde, 0xd2,
    0xdf, 0xf7, 0x56, 0x04, 0x46, 0x03, 0xde, 0x51,
    0xbe, 0x5f, 0x16, 0xc0, 0xb7, 0x51, 0xd4, 0x91,
    0xf6, 0x2c, 0x5a, 0x04, 0x0a, 0x1e, 0x06, 0x4d,
  });
  const auto root_negative_imaginary = field_decode(Bytes32{
    0x66, 0x2c, 0x30, 0x17, 0x87, 0x7d, 0x1b, 0x58,
    0x29, 0x42, 0x96, 0xa5, 0x4e, 0xff, 0x24, 0x40,
    0xed, 0xa2, 0x0d, 0x3f, 0x40, 0x46, 0x95, 0xb8,
    0xef, 0x08, 0xc2, 0x14, 0x0d, 0x11, 0x4a, 0x67,
  });
  const auto root_positive_imaginary = field_decode(Bytes32{
    0x86, 0x91, 0xb3, 0xb6, 0x03, 0x19, 0x3d, 0x85,
    0x49, 0x4a, 0x3f, 0xa1, 0x08, 0xfc, 0x46, 0xee,
    0x2e, 0x43, 0xf7, 0x7e, 0x88, 0xf4, 0xc0, 0x26,
    0xf9, 0xdb, 0x67, 0x10, 0x03, 0xf3, 0x43, 0x1a,
  });
  const auto u = field_decode_full(input);
  const auto two = Field{{2, 0, 0, 0, 0}};
  const auto curve_a = Field{{486662, 0, 0, 0, 0}};
  const auto v = field_mul(two, field_square(u));
  const auto w = field_add(v, Field{{1, 0, 0, 0, 0}});
  auto x_check = field_add(field_square(w), field_mul(field_negate(field_square(curve_a)), v));
  auto x = field_divpowm1(w, x_check);
  auto candidate = field_mul(field_square(x), x_check);
  auto difference = field_sub(w, candidate);
  auto z = field_negate(curve_a);
  bool sign = false;

  if (field_nonzero(difference)) {
    const auto sum = field_add(w, candidate);
    if (field_nonzero(sum)) {
      x_check = field_mul(x_check, kSqrtMinusOne);
      candidate = field_mul(field_square(x), x_check);
      difference = field_sub(w, candidate);
      if (field_nonzero(difference)) {
        if (field_nonzero(field_add(w, candidate))) throw std::runtime_error("hash-to-curve mapping failed");
        x = field_mul(x, root_negative_imaginary);
      } else {
        x = field_mul(x, root_positive_imaginary);
      }
      sign = true;
    } else {
      x = field_mul(x, root_negative_double);
    }
  } else {
    x = field_mul(x, root_positive_double);
  }

  if (!sign) {
    x = field_mul(x, u);
    z = field_mul(z, v);
  }
  if (field_negative(x) != sign) x = field_negate(x);
  const auto projective_z = field_add(z, w);
  const auto projective_y = field_sub(z, w);
  const auto inverse_z = field_invert(projective_z);
  const auto affine_x = field_mul(field_mul(x, projective_z), inverse_z);
  const auto affine_y = field_mul(projective_y, inverse_z);
  return {affine_x, affine_y, Field{{1, 0, 0, 0, 0}}, field_mul(affine_x, affine_y)};
}

Bytes32 point_encode(const Point& point) {
  const auto inverse_z = field_invert(point.z);
  const auto x = field_mul(point.x, inverse_z);
  const auto y = field_mul(point.y, inverse_z);
  auto output = field_encode(y);
  const auto encoded_x = field_encode(x);
  output[31] = static_cast<std::uint8_t>(output[31] | ((encoded_x[0] & 1U) << 7U));
  return output;
}

constexpr std::array<u64, 4> kScalarOrder = {
  0x5812631a5cf5d3edULL, 0x14def9dea2f79cd6ULL, 0x0000000000000000ULL, 0x1000000000000000ULL,
};

bool scalar_at_least_order(const std::array<u64, 4>& value) {
  for (int index = 3; index >= 0; --index) {
    if (value[static_cast<unsigned>(index)] > kScalarOrder[static_cast<unsigned>(index)]) return true;
    if (value[static_cast<unsigned>(index)] < kScalarOrder[static_cast<unsigned>(index)]) return false;
  }
  return true;
}

void scalar_subtract_order(std::array<u64, 4>& value) {
  u64 borrow = 0;
  for (unsigned index = 0; index < 4; ++index) {
    const u64 order = kScalarOrder[index];
    const u64 first = value[index] - order;
    const u64 borrow_order = value[index] < order ? 1U : 0U;
    const u64 second = first - borrow;
    const u64 borrow_previous = first < borrow ? 1U : 0U;
    value[index] = second;
    borrow = borrow_order | borrow_previous;
  }
}

Bytes32 scalar_add(const Bytes32& left, const Bytes32& right) {
  std::array<u64, 4> words{};
  u64 carry = 0;
  for (unsigned index = 0; index < 4; ++index) {
    const auto a = load_le64(left.data() + index * 8U);
    const auto b = load_le64(right.data() + index * 8U);
    const auto first = a + b;
    const auto carry_first = first < a ? 1U : 0U;
    const auto second = first + carry;
    const auto carry_second = second < first ? 1U : 0U;
    words[index] = second;
    carry = carry_first | carry_second;
  }
  if (carry != 0) throw std::runtime_error("scalar addition overflow");
  while (scalar_at_least_order(words)) scalar_subtract_order(words);
  Bytes32 output{};
  for (unsigned index = 0; index < 4; ++index) store_le64(output.data() + index * 8U, words[index]);
  return output;
}

int scalar_compare(const Bytes32& left, const Bytes32& right) {
  for (int index = 31; index >= 0; --index) {
    if (left[static_cast<std::size_t>(index)] < right[static_cast<std::size_t>(index)]) return -1;
    if (left[static_cast<std::size_t>(index)] > right[static_cast<std::size_t>(index)]) return 1;
  }
  return 0;
}

Bytes32 scalar_subtract(const Bytes32& left, const Bytes32& right) {
  Bytes32 output{};
  unsigned borrow = 0;
  for (std::size_t index = 0; index < output.size(); ++index) {
    const auto subtrahend = static_cast<unsigned>(right[index]) + borrow;
    borrow = static_cast<unsigned>(left[index]) < subtrahend ? 1U : 0U;
    output[index] = static_cast<std::uint8_t>(static_cast<unsigned>(left[index]) - subtrahend);
  }
  if (borrow != 0) throw std::runtime_error("scalar subtraction underflow");
  return output;
}

Bytes32 scalar_order_bytes() {
  Bytes32 order{};
  for (unsigned index = 0; index < 4; ++index) store_le64(order.data() + index * 8U, kScalarOrder[index]);
  return order;
}

Point point_negate(const Point& point) {
  return {field_negate(point.x), point.y, point.z, field_negate(point.t)};
}

std::array<std::uint8_t, 10> varint(std::uint64_t value, std::size_t& size) {
  std::array<std::uint8_t, 10> output{};
  size = 0;
  while (value >= 0x80U) {
    output[size++] = static_cast<std::uint8_t>((value & 0x7fU) | 0x80U);
    value >>= 7U;
  }
  output[size++] = static_cast<std::uint8_t>(value);
  return output;
}

constexpr std::array<std::size_t, 9> kEncodedBlockSize = {0, 2, 3, 5, 6, 7, 9, 10, 11};
constexpr char kBase58Alphabet[] = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

std::string encode_base58_block(const std::uint8_t* data, std::size_t size) {
  if (size == 0 || size > 8) throw std::runtime_error("invalid address block size");
  u64 value = 0;
  for (std::size_t index = 0; index < size; ++index) value = (value << 8U) | data[index];
  std::string output(kEncodedBlockSize[size], '1');
  for (std::size_t index = output.size(); index > 0 && value > 0; --index) {
    output[index - 1] = kBase58Alphabet[value % 58U];
    value /= 58U;
  }
  if (value != 0) throw std::runtime_error("address block overflow");
  return output;
}

}  // namespace

Bytes32 keccak_256(const std::uint8_t* data, std::size_t size) {
  constexpr std::size_t rate = 136;
  std::array<u64, 25> state{};
  while (size >= rate) {
    for (std::size_t lane = 0; lane < rate / 8; ++lane) state[lane] ^= load_le64(data + lane * 8);
    keccak_permute(state);
    data += rate;
    size -= rate;
  }

  std::array<std::uint8_t, rate> final_block{};
  if (size > 0) std::memcpy(final_block.data(), data, size);
  final_block[size] = 0x01;
  final_block[rate - 1] |= 0x80;
  for (std::size_t lane = 0; lane < rate / 8; ++lane) state[lane] ^= load_le64(final_block.data() + lane * 8);
  keccak_permute(state);

  Bytes32 output{};
  for (std::size_t lane = 0; lane < output.size() / 8; ++lane) store_le64(output.data() + lane * 8, state[lane]);
  return output;
}

Bytes32 keccak_256(std::string_view value) {
  return keccak_256(reinterpret_cast<const std::uint8_t*>(value.data()), value.size());
}

Bytes32 sha256(const std::uint8_t* data, std::size_t size) {
#ifdef _WIN32
  BCRYPT_ALG_HANDLE algorithm = nullptr;
  BCRYPT_HASH_HANDLE hash = nullptr;
  std::vector<std::uint8_t> hash_object;
  Bytes32 output{};

  auto cleanup = [&]() noexcept {
    if (hash != nullptr) BCryptDestroyHash(hash);
    if (algorithm != nullptr) BCryptCloseAlgorithmProvider(algorithm, 0);
  };
  auto require_success = [&](NTSTATUS status, const char* operation) {
    if (status < 0) {
      cleanup();
      throw std::runtime_error(operation);
    }
  };

  require_success(
    BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0),
    "Windows SHA-256 provider is unavailable"
  );
  DWORD object_size = 0;
  DWORD result_size = 0;
  require_success(
    BCryptGetProperty(
      algorithm,
      BCRYPT_OBJECT_LENGTH,
      reinterpret_cast<PUCHAR>(&object_size),
      sizeof(object_size),
      &result_size,
      0
    ),
    "Windows SHA-256 object size query failed"
  );
  hash_object.resize(object_size);
  require_success(
    BCryptCreateHash(
      algorithm,
      &hash,
      hash_object.data(),
      static_cast<ULONG>(hash_object.size()),
      nullptr,
      0,
      0
    ),
    "Windows SHA-256 initialization failed"
  );
  while (size > 0) {
    const auto chunk_size = static_cast<ULONG>(std::min<std::size_t>(size, 0xffffffffULL));
    require_success(
      BCryptHashData(hash, const_cast<PUCHAR>(data), chunk_size, 0),
      "Windows SHA-256 update failed"
    );
    data += chunk_size;
    size -= chunk_size;
  }
  require_success(
    BCryptFinishHash(hash, output.data(), static_cast<ULONG>(output.size()), 0),
    "Windows SHA-256 finalization failed"
  );
  cleanup();
  return output;
#else
  std::array<std::uint32_t, 8> state = {
    0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
    0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U,
  };
  const auto original_size = size;
  while (size >= 64) {
    sha_compress(state, data);
    data += 64;
    size -= 64;
  }
  std::array<std::uint8_t, 128> tail{};
  if (size > 0) std::memcpy(tail.data(), data, size);
  tail[size] = 0x80;
  const auto padded_size = size < 56 ? 64U : 128U;
  const auto bit_length = static_cast<u64>(original_size) * 8U;
  for (unsigned index = 0; index < 8; ++index) {
    tail[padded_size - 1U - index] = static_cast<std::uint8_t>(bit_length >> (index * 8U));
  }
  sha_compress(state, tail.data());
  if (padded_size == 128) sha_compress(state, tail.data() + 64);

  Bytes32 output{};
  for (unsigned word = 0; word < 8; ++word) {
    output[word * 4] = static_cast<std::uint8_t>(state[word] >> 24U);
    output[word * 4 + 1] = static_cast<std::uint8_t>(state[word] >> 16U);
    output[word * 4 + 2] = static_cast<std::uint8_t>(state[word] >> 8U);
    output[word * 4 + 3] = static_cast<std::uint8_t>(state[word]);
  }
  return output;
#endif
}

Bytes32 sha256(std::string_view value) {
  return sha256(reinterpret_cast<const std::uint8_t*>(value.data()), value.size());
}

Bytes32 reduce_scalar(Bytes32 value) {
  std::array<u64, 4> words{};
  for (unsigned index = 0; index < 4; ++index) words[index] = load_le64(value.data() + index * 8U);
  while (scalar_at_least_order(words)) scalar_subtract_order(words);
  for (unsigned index = 0; index < 4; ++index) store_le64(value.data() + index * 8U, words[index]);
  return value;
}

Bytes32 scalar_from_uint64(std::uint64_t value) {
  Bytes32 scalar{};
  store_le64(scalar.data(), value);
  return scalar;
}

Bytes32 scalar_add_mod(const Bytes32& left, const Bytes32& right) {
  return scalar_add(reduce_scalar(left), reduce_scalar(right));
}

Bytes32 scalar_sub_mod(const Bytes32& left, const Bytes32& right) {
  const auto a = reduce_scalar(left);
  const auto b = reduce_scalar(right);
  if (scalar_compare(a, b) >= 0) return scalar_subtract(a, b);
  return scalar_subtract(scalar_order_bytes(), scalar_subtract(b, a));
}

Bytes32 scalar_mul_mod(const Bytes32& left, const Bytes32& right) {
  auto addend = reduce_scalar(left);
  const auto multiplier = reduce_scalar(right);
  Bytes32 result{};
  for (unsigned bit = 0; bit < 256U; ++bit) {
    if ((multiplier[bit / 8U] >> (bit % 8U)) & 1U) result = scalar_add(result, addend);
    addend = scalar_add(addend, addend);
  }
  return result;
}

Bytes32 scalar_inverse(const Bytes32& value) {
  const auto base = reduce_scalar(value);
  if (std::all_of(base.begin(), base.end(), [](auto byte) { return byte == 0; })) {
    throw std::runtime_error("cannot invert a zero scalar");
  }
  auto exponent = scalar_order_bytes();
  unsigned borrow = 2;
  for (std::size_t index = 0; index < exponent.size(); ++index) {
    const auto current = static_cast<unsigned>(exponent[index]);
    exponent[index] = static_cast<std::uint8_t>(current - borrow);
    if (current >= borrow) break;
    borrow = 1;
  }
  Bytes32 result{};
  result[0] = 1;
  auto power = base;
  for (unsigned bit = 0; bit < 256U; ++bit) {
    if ((exponent[bit / 8U] >> (bit % 8U)) & 1U) result = scalar_mul_mod(result, power);
    power = scalar_mul_mod(power, power);
  }
  return result;
}

Bytes32 hash_to_scalar(const std::uint8_t* data, std::size_t size) {
  return reduce_scalar(keccak_256(data, size));
}

Bytes32 hash_to_scalar(const std::vector<Bytes32>& values) {
  std::vector<std::uint8_t> data;
  data.reserve(values.size() * 32U);
  for (const auto& value : values) data.insert(data.end(), value.begin(), value.end());
  return hash_to_scalar(data.data(), data.size());
}

Bytes32 public_key_from_secret(const Bytes32& secret) {
  return point_encode(point_scalar_base(reduce_scalar(secret)));
}

Bytes32 point_add_keys(const Bytes32& left, const Bytes32& right) {
  return point_encode(point_add(point_from_bytes(left), point_from_bytes(right)));
}

Bytes32 point_sub_keys(const Bytes32& left, const Bytes32& right) {
  return point_encode(point_add(point_from_bytes(left), point_negate(point_from_bytes(right))));
}

Bytes32 point_scalar_mul(const Bytes32& point, const Bytes32& scalar) {
  return point_encode(point_scalar(point_from_bytes(point), reduce_scalar(scalar)));
}

Bytes32 map_to_point(const Bytes32& uniform_bytes) {
  return point_encode(point_mul8(point_hash_to_curve(uniform_bytes)));
}

Bytes32 hash_to_point(const Bytes32& value) {
  return map_to_point(keccak_256(value.data(), value.size()));
}

Bytes32 value_generator() {
  return bytes32_from_hex("8b655970153799af2aeadc9ff1add0ea6c7251d54154cfa92c173a0dd39c1f94");
}

Bytes32 amount_commitment(const Bytes32& mask, std::uint64_t amount) {
  return point_add_keys(public_key_from_secret(mask), point_scalar_mul(value_generator(), scalar_from_uint64(amount)));
}

Bytes32 key_derivation(const Bytes32& transaction_public_key, const Bytes32& private_view_key) {
  return point_encode(point_mul8(point_scalar(point_from_bytes(transaction_public_key), reduce_scalar(private_view_key))));
}

Bytes32 derivation_scalar(const Bytes32& derivation, std::uint64_t output_index) {
  std::size_t encoded_size = 0;
  const auto encoded_index = varint(output_index, encoded_size);
  std::array<std::uint8_t, 42> data{};
  std::copy(derivation.begin(), derivation.end(), data.begin());
  std::copy(encoded_index.begin(), encoded_index.begin() + static_cast<std::ptrdiff_t>(encoded_size), data.begin() + 32);
  return reduce_scalar(keccak_256(data.data(), 32U + encoded_size));
}

Bytes32 derive_output_public_key(
  const Bytes32& derivation,
  std::uint64_t output_index,
  const Bytes32& public_spend_key
) {
  const auto offset = point_scalar_base(derivation_scalar(derivation, output_index));
  return point_encode(point_add(point_from_bytes(public_spend_key), offset));
}

Bytes32 derive_output_secret_key(
  const Bytes32& derivation,
  std::uint64_t output_index,
  const Bytes32& private_spend_key
) {
  return scalar_add(reduce_scalar(private_spend_key), derivation_scalar(derivation, output_index));
}

std::uint8_t derive_view_tag(const Bytes32& derivation, std::uint64_t output_index) {
  std::size_t encoded_size = 0;
  const auto encoded_index = varint(output_index, encoded_size);
  std::array<std::uint8_t, 50> data{};
  constexpr std::array<std::uint8_t, 8> salt = {'v', 'i', 'e', 'w', '_', 't', 'a', 'g'};
  std::copy(salt.begin(), salt.end(), data.begin());
  std::copy(derivation.begin(), derivation.end(), data.begin() + 8);
  std::copy(encoded_index.begin(), encoded_index.begin() + static_cast<std::ptrdiff_t>(encoded_size), data.begin() + 40);
  return keccak_256(data.data(), 40U + encoded_size)[0];
}

std::uint64_t decode_compact_amount(
  const Bytes32& derivation,
  std::uint64_t output_index,
  const std::array<std::uint8_t, 8>& encrypted_amount
) {
  const auto amount_key = derivation_scalar(derivation, output_index);
  std::array<std::uint8_t, 38> material{};
  constexpr std::array<std::uint8_t, 6> domain = {'a', 'm', 'o', 'u', 'n', 't'};
  std::copy(domain.begin(), domain.end(), material.begin());
  std::copy(amount_key.begin(), amount_key.end(), material.begin() + 6);
  const auto mask = keccak_256(material.data(), material.size());
  std::uint64_t amount = 0;
  for (unsigned index = 0; index < 8; ++index) {
    amount |= static_cast<std::uint64_t>(encrypted_amount[index] ^ mask[index]) << (index * 8U);
  }
  return amount;
}

std::array<std::uint8_t, 8> encode_compact_amount(
  const Bytes32& derivation,
  std::uint64_t output_index,
  std::uint64_t amount
) {
  const auto amount_key = derivation_scalar(derivation, output_index);
  std::array<std::uint8_t, 38> material{};
  constexpr std::array<std::uint8_t, 6> domain = {'a', 'm', 'o', 'u', 'n', 't'};
  std::copy(domain.begin(), domain.end(), material.begin());
  std::copy(amount_key.begin(), amount_key.end(), material.begin() + 6);
  const auto mask = keccak_256(material.data(), material.size());
  std::array<std::uint8_t, 8> encoded{};
  for (unsigned index = 0; index < encoded.size(); ++index) {
    encoded[index] = static_cast<std::uint8_t>((amount >> (index * 8U)) ^ mask[index]);
  }
  return encoded;
}

Bytes32 commitment_mask(const Bytes32& derivation, std::uint64_t output_index) {
  const auto amount_key = derivation_scalar(derivation, output_index);
  std::array<std::uint8_t, 47> material{};
  constexpr std::array<std::uint8_t, 15> domain = {
    'c', 'o', 'm', 'm', 'i', 't', 'm', 'e', 'n', 't', '_', 'm', 'a', 's', 'k',
  };
  std::copy(domain.begin(), domain.end(), material.begin());
  std::copy(amount_key.begin(), amount_key.end(), material.begin() + 15);
  return reduce_scalar(keccak_256(material.data(), material.size()));
}

Bytes32 key_image(const Bytes32& output_public_key, const Bytes32& output_secret_key) {
  const auto mapped = point_mul8(point_hash_to_curve(keccak_256(output_public_key.data(), output_public_key.size())));
  return point_encode(point_scalar(mapped, reduce_scalar(output_secret_key)));
}

std::string hex(const std::uint8_t* data, std::size_t size) {
  constexpr char alphabet[] = "0123456789abcdef";
  std::string output(size * 2U, '0');
  for (std::size_t index = 0; index < size; ++index) {
    output[index * 2U] = alphabet[data[index] >> 4U];
    output[index * 2U + 1U] = alphabet[data[index] & 0x0fU];
  }
  return output;
}

std::string hex(const Bytes32& value) {
  return hex(value.data(), value.size());
}

Bytes32 bytes32_from_hex(std::string_view value) {
  if (value.size() != 64) throw std::runtime_error("expected a 32-byte hexadecimal value");
  auto digit = [](char c) -> unsigned {
    if (c >= '0' && c <= '9') return static_cast<unsigned>(c - '0');
    if (c >= 'a' && c <= 'f') return static_cast<unsigned>(c - 'a' + 10);
    if (c >= 'A' && c <= 'F') return static_cast<unsigned>(c - 'A' + 10);
    throw std::runtime_error("invalid hexadecimal value");
  };
  Bytes32 output{};
  for (std::size_t index = 0; index < output.size(); ++index) {
    output[index] = static_cast<std::uint8_t>((digit(value[index * 2]) << 4U) | digit(value[index * 2 + 1]));
  }
  return output;
}

std::string mainnet_address(const Bytes32& public_spend, const Bytes32& public_view) {
  std::array<std::uint8_t, 69> payload{};
  payload[0] = 18;
  std::copy(public_spend.begin(), public_spend.end(), payload.begin() + 1);
  std::copy(public_view.begin(), public_view.end(), payload.begin() + 33);
  const auto checksum = keccak_256(payload.data(), 65);
  std::copy(checksum.begin(), checksum.begin() + 4, payload.begin() + 65);

  std::string address;
  address.reserve(95);
  for (std::size_t offset = 0; offset < payload.size(); offset += 8) {
    address += encode_base58_block(payload.data() + offset, std::min<std::size_t>(8, payload.size() - offset));
  }
  return address;
}

}  // namespace altbase::monero_clean
