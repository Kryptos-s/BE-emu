#include <array>
#include <cstring>
#include <ctime>

#include "crypto/aes.hpp"
#include "crypto/eax.hpp"
#include "crypto/oaep.hpp"
#include "crypto/rsa.hpp"
#include "crypto/sha1.hpp"
#include "log.hpp"
#include "platform.hpp"
#include "report.hpp"
#include "session.hpp"
#include "wire.hpp"

namespace be {
namespace {

void fallback_random(uint8_t* p, size_t n)
{
    timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    uint64_t x = (uint64_t)ts.tv_nsec ^ ((uint64_t)ts.tv_sec << 20) ^ (uintptr_t)p;
    for (size_t i = 0; i < n; i++) {
        x = x * 6364136223846793005ULL + 1442695040888963407ULL;
        p[i] = (uint8_t)(x >> 33);
    }
}

}

void keyex_fill(uint8_t* out, const uint8_t* trailer)
{
    std::array<uint8_t, 32> all;
    crypto::Digest seed;
    crypto::Scalar em, enc;
    std::array<uint8_t, 33> src{}, ct;
    crypto::Block tag, k, f1;

    if (!random_bytes(all.data(), all.size())) fallback_random(all.data(), all.size());
    std::memcpy(G.skey.data(), all.data(), 16);
    std::memcpy(G.sf1.data(), all.data() + 16, 16);
    G.skey_ok = 1;

    if (!random_bytes(seed.data(), seed.size())) fallback_random(seed.data(), seed.size());

    std::memcpy(k.data(), G.skey.data(), G.skey.size());
    std::memcpy(f1.data(), G.sf1.data(), G.sf1.size());

    crypto::oaep_encode(em, k, f1, seed);
    crypto::rsa_pub(em, enc);
    std::memcpy(out, enc.data(), enc.size());

    src[0] = trailer[1];
    src[1] = trailer[2];
    src[2] = trailer[3];
    src[3] = trailer[4];
    src[4] = 3;
    src[5] = 0xfa;

    crypto::Digest th;
    crypto::sha1_digest(trailer, 5, th);
    std::memcpy(src.data() + 13, th.data(), th.size());

    crypto::eax_encrypt(k, f1, nullptr, 0, src.data(), src.size(), ct.data(), tag);
    std::memcpy(out + 256, tag.data(), tag.size());
    std::memcpy(out + 272, ct.data(), ct.size());
}

void send_keyex(const uint8_t* trailer)
{
    static const std::array<uint8_t, 5> zero5{};
    std::array<uint8_t, 3 + 305> pkt;

    pkt[0] = 0x05;
    pkt[1] = tx_seq_next();
    pkt[2] = 0x00;
    keyex_fill(pkt.data() + 3, trailer ? trailer : zero5.data());
    tx_raw(pkt.data(), pkt.size());
    lg("keyex report seq=%02x (%u bytes)", pkt[1], (unsigned)pkt.size());
}

}
