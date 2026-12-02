#pragma once

#include <array>
#include <cstdint>

namespace be::crypto {

using Block = std::array<uint8_t, 16>;

struct Aes128 {
    std::array<uint8_t, 176> rk;
};

void aes128_init(Aes128& a, const Block& key);
void aes128_encrypt(const Aes128& a, const Block& in, Block& out);

}
