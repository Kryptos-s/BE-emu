#include "crypto/aes.hpp"

#include <cstring>

#include "crypto/tables.hpp"

namespace be::crypto {
namespace {

uint8_t xt(uint8_t x) { return (uint8_t)((x << 1) ^ ((x >> 7) ? 0x1b : 0)); }

}

void aes128_init(Aes128& a, const Block& key)
{
    std::memcpy(a.rk.data(), key.data(), key.size());
    uint8_t rcon = 1;
    for (int i = 16; i < 176; i += 4) {
        uint8_t t0 = a.rk[i - 4], t1 = a.rk[i - 3], t2 = a.rk[i - 2], t3 = a.rk[i - 1];
        if (i % 16 == 0) {
            const uint8_t z = t0;
            t0 = (uint8_t)(kAesSbox[t1] ^ rcon);
            t1 = kAesSbox[t2];
            t2 = kAesSbox[t3];
            t3 = kAesSbox[z];
            rcon = xt(rcon);
        }
        a.rk[i]     = (uint8_t)(a.rk[i - 16] ^ t0);
        a.rk[i + 1] = (uint8_t)(a.rk[i - 15] ^ t1);
        a.rk[i + 2] = (uint8_t)(a.rk[i - 14] ^ t2);
        a.rk[i + 3] = (uint8_t)(a.rk[i - 13] ^ t3);
    }
}

void aes128_encrypt(const Aes128& a, const Block& in, Block& out)
{
    Block s, t;
    for (int i = 0; i < 16; i++) s[i] = (uint8_t)(in[i] ^ a.rk[i]);

    for (int r = 1; r <= 10; r++) {
        for (int c = 0; c < 4; c++)
            for (int rr = 0; rr < 4; rr++)
                t[c * 4 + rr] = kAesSbox[s[(((c + rr) & 3) * 4) + rr]];

        if (r < 10) {
            for (int c = 0; c < 4; c++) {
                const uint8_t a0 = t[c * 4], a1 = t[c * 4 + 1], a2 = t[c * 4 + 2], a3 = t[c * 4 + 3];
                const uint8_t x = (uint8_t)(a0 ^ a1 ^ a2 ^ a3);
                s[c * 4]     = (uint8_t)(a0 ^ x ^ xt((uint8_t)(a0 ^ a1)));
                s[c * 4 + 1] = (uint8_t)(a1 ^ x ^ xt((uint8_t)(a1 ^ a2)));
                s[c * 4 + 2] = (uint8_t)(a2 ^ x ^ xt((uint8_t)(a2 ^ a3)));
                s[c * 4 + 3] = (uint8_t)(a3 ^ x ^ xt((uint8_t)(a3 ^ a0)));
            }
        } else {
            s = t;
        }

        for (int i = 0; i < 16; i++) s[i] ^= a.rk[r * 16 + i];
    }
    out = s;
}

}
