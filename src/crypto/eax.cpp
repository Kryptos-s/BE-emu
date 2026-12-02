#include "crypto/eax.hpp"

#include <cstring>

#include "crypto/cmac.hpp"

namespace be::crypto {

void eax_encrypt(const Block& key, const Block& nonce,
                 const uint8_t* hdr, size_t hdrlen,
                 const uint8_t* pt, size_t ptlen,
                 uint8_t* ct, Block& tag)
{
    Block n{}, h{}, c{}, ctr{}, ks{}, blk{};
    Cmac cm;

    cmac_init(cm, key);
    cmac_update(cm, blk.data(), 16);
    cmac_update(cm, nonce.data(), 16);
    cmac_final(cm, n);

    blk.fill(0);
    blk[15] = 1;
    cmac_init(cm, key);
    cmac_update(cm, blk.data(), 16);
    if (hdr && hdrlen) cmac_update(cm, hdr, hdrlen);
    cmac_final(cm, h);

    Aes128 a;
    aes128_init(a, key);
    ctr = n;
    for (size_t off = 0; off < ptlen; off += 16) {
        aes128_encrypt(a, ctr, ks);
        size_t take = ptlen - off;
        if (take > 16) take = 16;
        for (size_t i = 0; i < take; i++) ct[off + i] = (uint8_t)(pt[off + i] ^ ks[i]);
        for (int i = 15; i >= 0; i--) {
            if (++ctr[i]) break;
        }
    }

    blk.fill(0);
    blk[15] = 2;
    cmac_init(cm, key);
    cmac_update(cm, blk.data(), 16);
    cmac_update(cm, ct, ptlen);
    cmac_final(cm, c);

    for (int i = 0; i < 16; i++) tag[i] = (uint8_t)(n[i] ^ h[i] ^ c[i]);
}

}
