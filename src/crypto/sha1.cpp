#include "crypto/sha1.hpp"

#include <cstring>

namespace be::crypto {
namespace {

struct Sha1 {
    std::array<uint32_t, 5> h;
    uint64_t len;
    std::array<uint8_t, 64> buf;
    uint32_t n;
};

uint32_t rol(uint32_t x, int n) { return (x << n) | (x >> (32 - n)); }

void block(Sha1& c, const uint8_t* p)
{
    std::array<uint32_t, 80> w;
    for (int i = 0; i < 16; i++) {
        w[i] = (uint32_t)p[4 * i] << 24 | (uint32_t)p[4 * i + 1] << 16 |
               (uint32_t)p[4 * i + 2] << 8 | p[4 * i + 3];
    }
    for (int i = 16; i < 80; i++) w[i] = rol(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);

    uint32_t a = c.h[0], b = c.h[1], cc = c.h[2], d = c.h[3], e = c.h[4];
    for (int i = 0; i < 80; i++) {
        uint32_t f, k;
        if (i < 20)      { f = (b & cc) | ((~b) & d);         k = 0x5A827999; }
        else if (i < 40) { f = b ^ cc ^ d;                    k = 0x6ED9EBA1; }
        else if (i < 60) { f = (b & cc) | (b & d) | (cc & d); k = 0x8F1BBCDC; }
        else             { f = b ^ cc ^ d;                    k = 0xCA62C1D6; }

        const uint32_t t = rol(a, 5) + f + e + k + w[i];
        e = d; d = cc; cc = rol(b, 30); b = a; a = t;
    }
    c.h[0] += a; c.h[1] += b; c.h[2] += cc; c.h[3] += d; c.h[4] += e;
}

void init(Sha1& c)
{
    c.h = {0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0};
    c.len = 0;
    c.n = 0;
}

void update(Sha1& c, const uint8_t* p, size_t n)
{
    c.len += n;
    while (n) {
        uint32_t take = 64 - c.n;
        if (take > n) take = (uint32_t)n;
        std::memcpy(c.buf.data() + c.n, p, take);
        c.n += take;
        p += take;
        n -= take;
        if (c.n == 64) {
            block(c, c.buf.data());
            c.n = 0;
        }
    }
}

}

void sha1_digest(const uint8_t* p, size_t n, Digest& out)
{
    Sha1 c;
    init(c);
    update(c, p, n);

    const uint64_t bits = c.len * 8;
    std::array<uint8_t, 72> pad{};
    pad[0] = 0x80;
    const uint32_t padn = (c.n < 56) ? (uint32_t)(56 - c.n) : (uint32_t)(120 - c.n);
    update(c, pad.data(), padn);

    std::array<uint8_t, 8> lenb;
    for (int i = 0; i < 8; i++) lenb[i] = (uint8_t)(bits >> (56 - 8 * i));
    update(c, lenb.data(), 8);

    for (int i = 0; i < 5; i++) {
        out[4 * i]     = (uint8_t)(c.h[i] >> 24);
        out[4 * i + 1] = (uint8_t)(c.h[i] >> 16);
        out[4 * i + 2] = (uint8_t)(c.h[i] >> 8);
        out[4 * i + 3] = (uint8_t)c.h[i];
    }
}

}
