#pragma once

#include <array>
#include <cstdint>

#include "crypto/aes.hpp"
#include "crypto/sha1.hpp"

namespace be::crypto {

void oaep_encode(std::array<uint8_t, 256>& out, const Block& key, const Block& f1,
                 const Digest& seed);

}
