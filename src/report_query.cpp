#include <dlfcn.h>

#include <array>
#include <cstring>

#include "crypto/aes.hpp"
#include "crypto/eax.hpp"
#include "crypto/sha1.hpp"
#include "log.hpp"
#include "report.hpp"
#include "session.hpp"
#include "wire.hpp"

namespace be {

void qkey_mix(const uint8_t* tr, uint32_t n)
{
    std::array<uint8_t, 32> b;
    std::array<uint8_t, 4> tmp;
    std::memcpy(b.data(), G.qkey.data(), G.qkey.size());

    for (int i = 0; i < 32; i++) {
        uint32_t d, e;
        std::memcpy(tmp.data(), b.data() + 4 * (i & 7), 4);
        d = (uint32_t)tmp[0] | (uint32_t)tmp[1] << 8 | (uint32_t)tmp[2] << 16 | (uint32_t)tmp[3] << 24;
        std::memcpy(tmp.data(), b.data() + 4 * (b[i] & 7), 4);
        e = (uint32_t)tmp[0] | (uint32_t)tmp[1] << 8 | (uint32_t)tmp[2] << 16 | (uint32_t)tmp[3] << 24;
        d -= b[i] * e;
        std::memcpy(b.data() + 4 * (i & 7), &d, 4);

        uint8_t bl = (uint8_t)(b[31 - i] + 1);
        b[31 - i] = bl;
        bl = (uint8_t)(bl + tr[(31 - i) % n]);
        b[31 - i] = bl;

        const uint8_t r9 = b[i];
        const uint8_t al = (uint8_t)((uint8_t)(bl * tr[r9 % n]) ^ r9);
        b[i] = al;
        b[(~al) & 31] &= (uint8_t)~al;
        b[((tr[i % n] - i) & 0xff) & 31] ^= (uint8_t)~tr[b[(~i) & 31] % n];
    }
    std::memcpy(G.qkey.data(), b.data(), G.qkey.size());
}

void build_query(std::array<uint8_t, 151>& pt, const uint8_t* tail, uint32_t n)
{
    crypto::Digest sha;
    crypto::sha1_digest(tail, n, sha);
    qkey_mix(tail, n);

    pt.fill(0);
    pt[0] = 0;
    std::memcpy(pt.data() + 1, tail + 1, 4);
    std::memcpy(pt.data() + 5, sha.data(), 19);
    std::memcpy(pt.data() + 25, G.g710.data(), 19);

    {
        void* ih = dlopen("libInsTux.so", RTLD_LAZY | RTLD_NOLOAD);
        const uint16_t m = ih ? 0x4dc : 0xffff;
        pt[77] = (uint8_t)m;
        pt[78] = (uint8_t)(m >> 8);
    }
    for (int i = 0; i < 32; i++) {
        const uint32_t v = (uint32_t)std::rand() & 0xffff;
        pt[80 + 2 * i] = (uint8_t)v;
        pt[81 + 2 * i] = (uint8_t)(v >> 8);
    }
    pt[144] = 0xff;
    pt[145] = 0xff;
    pt[146] = 0;

    uint32_t v = (uint32_t)std::rand() & 0xffff;
    pt[147] = (uint8_t)v;
    pt[148] = (uint8_t)(v >> 8);
    v = (uint32_t)std::rand() & 0xffff;
    pt[149] = (uint8_t)v;
    pt[150] = (uint8_t)(v >> 8);

    for (int j = 5; j < 151; j++) pt[j] ^= G.qkey[(j - 5) & 31];
}

void send_query(const uint8_t* body, uint32_t blen)
{
    if (!G.skey_ok || blen < 22 + 256) return;

    std::array<uint8_t, 151> pt, ct;
    std::array<uint8_t, 3 + 167> pkt;
    crypto::Block tag, k, f1;
    std::memcpy(k.data(), G.skey.data(), G.skey.size());
    std::memcpy(f1.data(), G.sf1.data(), G.sf1.size());

    build_query(pt, body + 256, blen - 256);
    crypto::eax_encrypt(k, f1, nullptr, 0, pt.data(), pt.size(), ct.data(), tag);

    pkt[0] = 0x05;
    pkt[1] = tx_seq_next();
    pkt[2] = 0x00;
    std::memcpy(pkt.data() + 3, tag.data(), tag.size());
    std::memcpy(pkt.data() + 19, ct.data(), ct.size());
    tx_raw(pkt.data(), pkt.size());
    lg("query reply seq=%02x id=%02x%02x%02x%02x", pkt[1], body[257], body[258], body[259], body[260]);
}

}
