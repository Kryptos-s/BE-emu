#include "crypto/cmac.hpp"

#include <cstring>

namespace be::crypto {
namespace {

void dbl(Block& out, const Block& in)
{
    const uint8_t carry = (uint8_t)(in[0] >> 7);
    for (int i = 0; i < 15; i++) out[i] = (uint8_t)((in[i] << 1) | (in[i + 1] >> 7));
    out[15] = (uint8_t)(in[15] << 1);
    if (carry) out[15] ^= 0x87;
}

void cmac_block(Cmac& c, const Block& blk)
{
    for (int i = 0; i < 16; i++) c.x[i] ^= blk[i];
    aes128_encrypt(c.a, c.x, c.x);
}

}

void cmac_init(Cmac& c, const Block& key)
{
    const Block z{};
    Block l;
    aes128_init(c.a, key);
    aes128_encrypt(c.a, z, l);
    dbl(c.k1, l);
    dbl(c.k2, c.k1);
    c.x.fill(0);
    c.n = 0;
}

void cmac_update(Cmac& c, const uint8_t* p, size_t n)
{
    while (n) {
        if (c.n == 16) {
            cmac_block(c, c.buf);
            c.n = 0;
        }
        size_t take = 16 - c.n;
        if (take > n) take = n;
        std::memcpy(c.buf.data() + c.n, p, take);
        c.n += take;
        p += take;
        n -= take;
    }
}

void cmac_final(Cmac& c, Block& tag)
{
    if (c.n == 16) {
        for (int i = 0; i < 16; i++) c.buf[i] ^= c.k1[i];
    } else {
        c.buf[c.n] = 0x80;
        for (size_t i = c.n + 1; i < 16; i++) c.buf[i] = 0;
        for (int i = 0; i < 16; i++) c.buf[i] ^= c.k2[i];
    }
    cmac_block(c, c.buf);
    tag = c.x;
}

}
