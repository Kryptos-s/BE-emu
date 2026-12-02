#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

namespace be::crypto {

using Digest = std::array<uint8_t, 20>;

void sha1_digest(const uint8_t* p, size_t n, Digest& out);

}
