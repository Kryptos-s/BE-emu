#pragma once

#include <array>
#include <cstdint>

namespace be::crypto {

using Block = std::array<uint8_t, 16>;
using Scalar = std::array<uint8_t, 256>;

void rsa_pub(const Scalar& msg, Scalar& out);

}
