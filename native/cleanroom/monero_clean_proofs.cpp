#include "monero_clean_proofs.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <limits>
#include <stdexcept>
#include <string>
#include <utility>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <bcrypt.h>
#elif defined(__APPLE__)
#include <stdlib.h>
#else
#include <sys/random.h>
#endif

namespace altbase::monero_clean {
namespace {

using ScalarVector = std::vector<Bytes32>;

bool is_zero(const Bytes32& value) {
  return std::all_of(value.begin(), value.end(), [](auto byte) { return byte == 0; });
}

Bytes32 identity_point() {
  Bytes32 point{};
  point[0] = 1;
  return point;
}

void append_varint(std::vector<std::uint8_t>& output, std::uint64_t value) {
  while (value >= 0x80U) {
    output.push_back(static_cast<std::uint8_t>((value & 0x7fU) | 0x80U));
    value >>= 7U;
  }
  output.push_back(static_cast<std::uint8_t>(value));
}

Bytes32 point_sum(const std::vector<std::pair<Bytes32, Bytes32>>& terms) {
  auto sum = identity_point();
  for (const auto& [scalar, point] : terms) {
    if (!is_zero(scalar)) sum = point_add_keys(sum, point_scalar_mul(point, scalar));
  }
  return sum;
}

Bytes32 exponent_point(std::size_t index) {
  std::vector<std::uint8_t> material;
  const auto generator = value_generator();
  constexpr char domain[] = "bulletproof_plus";
  material.reserve(generator.size() + sizeof(domain) - 1U + 10U);
  material.insert(material.end(), generator.begin(), generator.end());
  material.insert(material.end(), domain, domain + sizeof(domain) - 1U);
  append_varint(material, index);
  return hash_to_point(keccak_256(material.data(), material.size()));
}

Bytes32 transcript_start() {
  constexpr char domain[] = "bulletproof_plus_transcript";
  return hash_to_point(keccak_256(reinterpret_cast<const std::uint8_t*>(domain), sizeof(domain) - 1U));
}

Bytes32 transcript_update(Bytes32& transcript, const Bytes32& first) {
  transcript = hash_to_scalar(std::vector<Bytes32>{transcript, first});
  return transcript;
}

Bytes32 transcript_update(Bytes32& transcript, const Bytes32& first, const Bytes32& second) {
  transcript = hash_to_scalar(std::vector<Bytes32>{transcript, first, second});
  return transcript;
}

ScalarVector powers(const Bytes32& value, std::size_t count) {
  ScalarVector result(count);
  if (count == 0) return result;
  result[0] = scalar_from_uint64(1);
  for (std::size_t index = 1; index < count; ++index) {
    result[index] = scalar_mul_mod(result[index - 1U], value);
  }
  return result;
}

Bytes32 weighted_inner_product(
  const ScalarVector& left,
  std::size_t left_offset,
  const ScalarVector& right,
  std::size_t right_offset,
  std::size_t count,
  const Bytes32& weight
) {
  auto sum = scalar_from_uint64(0);
  auto power = scalar_from_uint64(1);
  for (std::size_t index = 0; index < count; ++index) {
    power = scalar_mul_mod(power, weight);
    const auto product = scalar_mul_mod(left[left_offset + index], right[right_offset + index]);
    sum = scalar_add_mod(sum, scalar_mul_mod(product, power));
  }
  return sum;
}

Bytes32 vector_commitment(
  const ScalarVector& left,
  const ScalarVector& right,
  const std::vector<Bytes32>& left_generators,
  const std::vector<Bytes32>& right_generators
) {
  if (left.size() != right.size() || left.size() != left_generators.size()
      || left.size() != right_generators.size()) {
    throw std::runtime_error("range proof vector dimensions do not match");
  }
  std::vector<std::pair<Bytes32, Bytes32>> terms;
  terms.reserve(left.size() * 2U);
  for (std::size_t index = 0; index < left.size(); ++index) {
    terms.emplace_back(left[index], left_generators[index]);
    terms.emplace_back(right[index], right_generators[index]);
  }
  return point_sum(terms);
}

Bytes32 inner_round_point(
  std::size_t count,
  const Bytes32& generator_weight,
  const std::vector<Bytes32>& left_generators,
  std::size_t left_generator_offset,
  const std::vector<Bytes32>& right_generators,
  std::size_t right_generator_offset,
  const ScalarVector& left_scalars,
  std::size_t left_scalar_offset,
  const ScalarVector& right_scalars,
  std::size_t right_scalar_offset,
  const Bytes32& inner_product,
  const Bytes32& blind,
  const Bytes32& inverse_eight
) {
  std::vector<std::pair<Bytes32, Bytes32>> terms;
  terms.reserve(count * 2U + 2U);
  for (std::size_t index = 0; index < count; ++index) {
    const auto left = scalar_mul_mod(
      scalar_mul_mod(left_scalars[left_scalar_offset + index], generator_weight),
      inverse_eight
    );
    const auto right = scalar_mul_mod(right_scalars[right_scalar_offset + index], inverse_eight);
    terms.emplace_back(left, left_generators[left_generator_offset + index]);
    terms.emplace_back(right, right_generators[right_generator_offset + index]);
  }
  terms.emplace_back(scalar_mul_mod(inner_product, inverse_eight), value_generator());
  terms.emplace_back(scalar_mul_mod(blind, inverse_eight), public_key_from_secret(scalar_from_uint64(1)));
  return point_sum(terms);
}

void fold_points(
  std::vector<Bytes32>& points,
  const Bytes32& left_weight,
  const Bytes32& right_weight
) {
  const auto half = points.size() / 2U;
  for (std::size_t index = 0; index < half; ++index) {
    points[index] = point_add_keys(
      point_scalar_mul(points[index], left_weight),
      point_scalar_mul(points[half + index], right_weight)
    );
  }
  points.resize(half);
}

ScalarVector fold_scalars(
  const ScalarVector& values,
  const Bytes32& left_weight,
  const Bytes32& right_weight
) {
  const auto half = values.size() / 2U;
  ScalarVector result(half);
  for (std::size_t index = 0; index < half; ++index) {
    result[index] = scalar_add_mod(
      scalar_mul_mod(values[index], left_weight),
      scalar_mul_mod(values[half + index], right_weight)
    );
  }
  return result;
}

Bytes32 domain_scalar(const char* domain, const std::vector<Bytes32>& values) {
  Bytes32 prefix{};
  const auto length = std::min<std::size_t>(std::strlen(domain), prefix.size());
  std::memcpy(prefix.data(), domain, length);
  std::vector<Bytes32> transcript;
  transcript.reserve(values.size() + 1U);
  transcript.push_back(prefix);
  transcript.insert(transcript.end(), values.begin(), values.end());
  return hash_to_scalar(transcript);
}

}  // namespace

Bytes32 secure_random_scalar() {
  for (;;) {
    Bytes32 value{};
#ifdef _WIN32
    const auto status = BCryptGenRandom(nullptr, value.data(), static_cast<ULONG>(value.size()),
                                       BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    if (status != 0) throw std::runtime_error("system random generator failed");
#elif defined(__APPLE__)
    arc4random_buf(value.data(), value.size());
#else
    std::size_t offset = 0;
    while (offset < value.size()) {
      const auto count = getrandom(value.data() + offset, value.size() - offset, 0);
      if (count < 0) {
        if (errno == EINTR) continue;
        throw std::runtime_error("system random generator failed");
      }
      if (count == 0) throw std::runtime_error("system random generator returned no bytes");
      offset += static_cast<std::size_t>(count);
    }
#endif
    value = reduce_scalar(value);
    if (!is_zero(value)) return value;
  }
}

BulletproofPlus create_bulletproof_plus(
  const std::vector<std::uint64_t>& amounts,
  const std::vector<Bytes32>& masks
) {
  if (amounts.empty() || amounts.size() != masks.size() || amounts.size() > 16U) {
    throw std::runtime_error("range proof requires between one and sixteen matched outputs");
  }

  constexpr std::size_t bits_per_amount = 64U;
  std::size_t padded_amounts = 1U;
  while (padded_amounts < amounts.size()) padded_amounts *= 2U;
  const auto vector_size = padded_amounts * bits_per_amount;
  const auto rounds = [&] {
    std::size_t value = vector_size;
    std::size_t count = 0;
    while (value > 1U) {
      value /= 2U;
      ++count;
    }
    return count;
  }();

  const auto zero = scalar_from_uint64(0);
  const auto one = scalar_from_uint64(1);
  const auto two = scalar_from_uint64(2);
  const auto inverse_eight = scalar_inverse(scalar_from_uint64(8));
  const auto minus_one = scalar_sub_mod(zero, one);
  const auto minus_inverse_eight = scalar_sub_mod(zero, inverse_eight);
  const auto base = public_key_from_secret(one);
  const auto amount_generator = value_generator();

  std::vector<Bytes32> left_generators(vector_size);
  std::vector<Bytes32> right_generators(vector_size);
  for (std::size_t index = 0; index < vector_size; ++index) {
    right_generators[index] = exponent_point(index * 2U);
    left_generators[index] = exponent_point(index * 2U + 1U);
  }

  ScalarVector bit_left(vector_size, zero);
  ScalarVector bit_right(vector_size, minus_one);
  ScalarVector bit_left_divided(vector_size, zero);
  ScalarVector bit_right_divided(vector_size, minus_inverse_eight);
  for (std::size_t amount_index = 0; amount_index < amounts.size(); ++amount_index) {
    for (std::size_t bit = 0; bit < bits_per_amount; ++bit) {
      const auto index = amount_index * bits_per_amount + bit;
      if (((amounts[amount_index] >> bit) & 1U) != 0) {
        bit_left[index] = one;
        bit_right[index] = zero;
        bit_left_divided[index] = inverse_eight;
        bit_right_divided[index] = zero;
      }
    }
  }

  BulletproofPlus proof;
  proof.commitments_divided_by_eight.reserve(amounts.size());
  for (std::size_t index = 0; index < amounts.size(); ++index) {
    proof.commitments_divided_by_eight.push_back(point_add_keys(
      public_key_from_secret(scalar_mul_mod(masks[index], inverse_eight)),
      point_scalar_mul(amount_generator, scalar_mul_mod(scalar_from_uint64(amounts[index]), inverse_eight))
    ));
  }

  for (unsigned attempt = 0; attempt < 64U; ++attempt) {
    auto transcript = transcript_start();
    transcript_update(transcript, hash_to_scalar(proof.commitments_divided_by_eight));

    const auto alpha = secure_random_scalar();
    proof.A = point_add_keys(
      vector_commitment(bit_left_divided, bit_right_divided, left_generators, right_generators),
      point_scalar_mul(base, scalar_mul_mod(alpha, inverse_eight))
    );

    const auto y = transcript_update(transcript, proof.A);
    if (is_zero(y)) continue;
    const auto z = hash_to_scalar(y.data(), y.size());
    transcript = z;
    if (is_zero(z)) continue;
    const auto z_squared = scalar_mul_mod(z, z);

    ScalarVector window(vector_size, zero);
    window[0] = z_squared;
    for (std::size_t bit = 1; bit < bits_per_amount; ++bit) {
      window[bit] = scalar_mul_mod(window[bit - 1U], two);
    }
    for (std::size_t amount_index = 1; amount_index < padded_amounts; ++amount_index) {
      for (std::size_t bit = 0; bit < bits_per_amount; ++bit) {
        window[amount_index * bits_per_amount + bit] = scalar_mul_mod(
          window[(amount_index - 1U) * bits_per_amount + bit], z_squared
        );
      }
    }

    const auto y_powers = powers(y, vector_size + 2U);
    ScalarVector left(vector_size);
    ScalarVector right(vector_size);
    for (std::size_t index = 0; index < vector_size; ++index) {
      left[index] = scalar_sub_mod(bit_left[index], z);
      const auto weighted_window = scalar_mul_mod(window[index], y_powers[vector_size - index]);
      right[index] = scalar_add_mod(scalar_add_mod(bit_right[index], z), weighted_window);
    }

    auto alpha_folded = alpha;
    auto z_amount_power = one;
    for (std::size_t index = 0; index < amounts.size(); ++index) {
      z_amount_power = scalar_mul_mod(z_amount_power, z_squared);
      const auto coefficient = scalar_mul_mod(y_powers[vector_size + 1U], z_amount_power);
      alpha_folded = scalar_add_mod(alpha_folded, scalar_mul_mod(coefficient, masks[index]));
    }

    auto folded_left_generators = left_generators;
    auto folded_right_generators = right_generators;
    auto folded_left = left;
    auto folded_right = right;
    auto inverse_y_powers = powers(scalar_inverse(y), vector_size);
    proof.L.clear();
    proof.R.clear();
    proof.L.reserve(rounds);
    proof.R.reserve(rounds);

    bool retry = false;
    while (folded_left.size() > 1U) {
      const auto half = folded_left.size() / 2U;
      const auto c_left = weighted_inner_product(folded_left, 0, folded_right, half, half, y);
      const auto c_right = weighted_inner_product(folded_left, half, folded_right, 0, half, y);
      const auto adjusted_c_right = scalar_mul_mod(c_right, y_powers[half]);
      const auto blind_left = secure_random_scalar();
      const auto blind_right = secure_random_scalar();

      proof.L.push_back(inner_round_point(
        half, inverse_y_powers[half], folded_left_generators, half,
        folded_right_generators, 0, folded_left, 0, folded_right, half,
        c_left, blind_left, inverse_eight
      ));
      proof.R.push_back(inner_round_point(
        half, y_powers[half], folded_left_generators, 0,
        folded_right_generators, half, folded_left, half, folded_right, 0,
        adjusted_c_right, blind_right, inverse_eight
      ));

      const auto challenge = transcript_update(transcript, proof.L.back(), proof.R.back());
      if (is_zero(challenge)) {
        retry = true;
        break;
      }
      const auto challenge_inverse = scalar_inverse(challenge);
      fold_points(
        folded_left_generators,
        challenge_inverse,
        scalar_mul_mod(inverse_y_powers[half], challenge)
      );
      fold_points(folded_right_generators, challenge, challenge_inverse);
      folded_left = fold_scalars(
        folded_left,
        challenge,
        scalar_mul_mod(challenge_inverse, y_powers[half])
      );
      folded_right = fold_scalars(folded_right, challenge_inverse, challenge);

      const auto challenge_squared = scalar_mul_mod(challenge, challenge);
      const auto challenge_inverse_squared = scalar_mul_mod(challenge_inverse, challenge_inverse);
      alpha_folded = scalar_add_mod(
        alpha_folded,
        scalar_add_mod(
          scalar_mul_mod(blind_left, challenge_squared),
          scalar_mul_mod(blind_right, challenge_inverse_squared)
        )
      );
    }
    if (retry) continue;

    const auto random_left = secure_random_scalar();
    const auto random_right = secure_random_scalar();
    const auto blind = secure_random_scalar();
    const auto final_blind = secure_random_scalar();
    const auto amount_term = scalar_add_mod(
      scalar_mul_mod(scalar_mul_mod(random_left, y), folded_right[0]),
      scalar_mul_mod(scalar_mul_mod(random_right, y), folded_left[0])
    );
    proof.A1 = point_sum({
      {scalar_mul_mod(random_left, inverse_eight), folded_left_generators[0]},
      {scalar_mul_mod(random_right, inverse_eight), folded_right_generators[0]},
      {scalar_mul_mod(blind, inverse_eight), base},
      {scalar_mul_mod(amount_term, inverse_eight), amount_generator},
    });
    proof.B = point_sum({
      {scalar_mul_mod(final_blind, inverse_eight), base},
      {scalar_mul_mod(scalar_mul_mod(scalar_mul_mod(random_left, y), random_right), inverse_eight), amount_generator},
    });

    const auto e = transcript_update(transcript, proof.A1, proof.B);
    if (is_zero(e)) continue;
    const auto e_squared = scalar_mul_mod(e, e);
    proof.r1 = scalar_add_mod(random_left, scalar_mul_mod(folded_left[0], e));
    proof.s1 = scalar_add_mod(random_right, scalar_mul_mod(folded_right[0], e));
    proof.d1 = scalar_add_mod(
      scalar_add_mod(final_blind, scalar_mul_mod(blind, e)),
      scalar_mul_mod(alpha_folded, e_squared)
    );
    return proof;
  }
  throw std::runtime_error("could not construct a non-degenerate range proof");
}

ClsagSignature create_clsag(
  const Bytes32& message,
  const std::vector<Bytes32>& public_keys,
  const std::vector<Bytes32>& commitments,
  const Bytes32& output_secret_key,
  const Bytes32& mask_difference,
  const std::vector<Bytes32>& original_commitments,
  const Bytes32& commitment_offset,
  std::size_t real_index
) {
  const auto ring_size = public_keys.size();
  if (ring_size < 2U || commitments.size() != ring_size || original_commitments.size() != ring_size
      || real_index >= ring_size) {
    throw std::runtime_error("CLSAG ring dimensions are invalid");
  }

  ClsagSignature signature;
  signature.responses.resize(ring_size);
  signature.key_image = key_image(public_keys[real_index], output_secret_key);
  const auto full_commitment_image = point_scalar_mul(hash_to_point(public_keys[real_index]), mask_difference);
  signature.commitment_image_divided_by_eight = point_scalar_mul(
    full_commitment_image, scalar_inverse(scalar_from_uint64(8))
  );

  std::vector<Bytes32> aggregation_material;
  aggregation_material.reserve(ring_size * 2U + 3U);
  aggregation_material.insert(aggregation_material.end(), public_keys.begin(), public_keys.end());
  aggregation_material.insert(aggregation_material.end(), original_commitments.begin(), original_commitments.end());
  aggregation_material.push_back(signature.key_image);
  aggregation_material.push_back(signature.commitment_image_divided_by_eight);
  aggregation_material.push_back(commitment_offset);
  const auto public_weight = domain_scalar("CLSAG_agg_0", aggregation_material);
  const auto commitment_weight = domain_scalar("CLSAG_agg_1", aggregation_material);

  std::vector<Bytes32> round_material;
  round_material.reserve(ring_size * 2U + 4U);
  round_material.insert(round_material.end(), public_keys.begin(), public_keys.end());
  round_material.insert(round_material.end(), original_commitments.begin(), original_commitments.end());
  round_material.push_back(commitment_offset);
  round_material.push_back(message);

  const auto nonce = secure_random_scalar();
  const auto nonce_base = public_key_from_secret(nonce);
  const auto nonce_hash = point_scalar_mul(hash_to_point(public_keys[real_index]), nonce);
  auto challenge_material = round_material;
  challenge_material.push_back(nonce_base);
  challenge_material.push_back(nonce_hash);
  auto challenge = domain_scalar("CLSAG_round", challenge_material);

  auto index = (real_index + 1U) % ring_size;
  if (index == 0) signature.challenge = challenge;
  while (index != real_index) {
    signature.responses[index] = secure_random_scalar();
    const auto public_challenge = scalar_mul_mod(challenge, public_weight);
    const auto commitment_challenge = scalar_mul_mod(challenge, commitment_weight);
    const auto left = point_sum({
      {signature.responses[index], public_key_from_secret(scalar_from_uint64(1))},
      {public_challenge, public_keys[index]},
      {commitment_challenge, commitments[index]},
    });
    const auto right = point_sum({
      {signature.responses[index], hash_to_point(public_keys[index])},
      {public_challenge, signature.key_image},
      {commitment_challenge, full_commitment_image},
    });
    challenge_material = round_material;
    challenge_material.push_back(left);
    challenge_material.push_back(right);
    challenge = domain_scalar("CLSAG_round", challenge_material);
    index = (index + 1U) % ring_size;
    if (index == 0) signature.challenge = challenge;
  }

  const auto secret_combination = scalar_add_mod(
    scalar_mul_mod(public_weight, output_secret_key),
    scalar_mul_mod(commitment_weight, mask_difference)
  );
  signature.responses[real_index] = scalar_sub_mod(nonce, scalar_mul_mod(challenge, secret_combination));
  return signature;
}

}  // namespace altbase::monero_clean
