#pragma once

#include <cstddef>

#include "crypto/aes.hpp"

namespace be::crypto {

void eax_encrypt(const Block& key, const Block& nonce,
                 const uint8_t* hdr, size_t hdrlen,
                 const uint8_t* pt, size_t ptlen,
                 uint8_t* ct, Block& tag);

}
