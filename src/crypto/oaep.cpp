#include "crypto/oaep.hpp"

#include <cstring>

namespace be::crypto {

void oaep_encode(std::array<uint8_t, 256>& out, const Block& key, const Block& f1,
                 const Digest& seed)
{
    std::array<uint8_t, 235> m{};
    std::array<uint8_t, 240> s{};
    std::array<uint8_t, 235> b;
    std::array<uint8_t, 24> msg;
    Digest h0, h;

    sha1_digest(nullptr, 0, h0);
    std::memcpy(m.data(), h0.data(), h0.size());

    m[202] = 0x01;
    std::memcpy(m.data() + 203, key.data(), key.size());
    std::memcpy(m.data() + 219, f1.data(), f1.size());

    for (int i = 0; i < 12; i++) {
        std::memcpy(msg.data(), seed.data(), seed.size());
        msg[20] = (uint8_t)(i >> 24);
        msg[21] = (uint8_t)(i >> 16);
        msg[22] = (uint8_t)(i >> 8);
        msg[23] = (uint8_t)i;
        Digest t;
        sha1_digest(msg.data(), msg.size(), t);
        std::memcpy(s.data() + i * 20, t.data(), t.size());
    }

    for (int i = 0; i < 235; i++) b[i] = (uint8_t)(m[i] ^ s[i]);

    std::array<uint8_t, 239> hb;
    std::memcpy(hb.data(), b.data(), b.size());
    std::memset(hb.data() + 235, 0, 4);
    sha1_digest(hb.data(), hb.size(), h);

    out[0] = 0;
    for (int i = 0; i < 20; i++) out[1 + i] = (uint8_t)(h[i] ^ seed[i]);
    std::memcpy(out.data() + 21, b.data(), b.size());
}

}
