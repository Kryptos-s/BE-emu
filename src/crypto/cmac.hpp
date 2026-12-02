#pragma once

#include <cstddef>

#include "crypto/aes.hpp"

namespace be::crypto {

struct Cmac {
    Aes128 a;
    Block  k1;
    Block  k2;
    Block  x;
    Block  buf;
    size_t n;
};

void cmac_init(Cmac& c, const Block& key);
void cmac_update(Cmac& c, const uint8_t* p, size_t n);
void cmac_final(Cmac& c, Block& tag);

}
