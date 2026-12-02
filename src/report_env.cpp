#include <unistd.h>

#include <array>
#include <cstring>

#include "crypto/aes.hpp"
#include "crypto/eax.hpp"
#include "log.hpp"
#include "platform.hpp"
#include "report.hpp"
#include "session.hpp"
#include "wire.hpp"

namespace be {
namespace {

constexpr uint32_t kLargeMax = 16 + 70000;

}

void send_large(uint8_t seq)
{
    tx2(0x04, seq);
    if (G.lg_sent || !G.skey_ok) return;
    G.lg_sent = 1;

    const uint8_t* ps = nullptr;
    uint32_t plen = proc_section_build(&ps);

    std::array<uint8_t, kLargeMax> body{};
    uint8_t* pt = body.data() + 16;
    uint32_t o = 0;

    pt[o++] = 2;
    o += put_u64(pt + o, cpu_bench());
    o += put_u64(pt + o, cpu_bench());
    o += put_u64(pt + o, cpu_bench());

    {
        unsigned a, b, c, d;
        cpuinfo(1, a, b, c, d);
        o += put_u64(pt + o, ((uint64_t)b << 32) | a);
        o += put_u64(pt + o, ((uint64_t)d << 32) | c);
    }

    std::memset(pt + o, 0, 12);
    o += 12;

    {
        std::array<uint8_t, 48> brand;
        for (int i = 0; i < 3; i++) {
            unsigned a, b, c, d;
            cpuinfo(0x80000002u + (unsigned)i, a, b, c, d);
            std::memcpy(brand.data() + 16 * i, &a, 4);
            std::memcpy(brand.data() + 16 * i + 4, &b, 4);
            std::memcpy(brand.data() + 16 * i + 8, &c, 4);
            std::memcpy(brand.data() + 16 * i + 12, &d, 4);
        }
        std::memcpy(pt + o, brand.data(), 47);
        pt[o + 47] = 0;
        o += 48;
    }

    {
        std::array<uint8_t, 256> t;
        const uint32_t n = file_str("/proc/version", t.data(), 255);
        pt[o++] = (uint8_t)n;
        std::memcpy(pt + o, t.data(), n);
        o += n;
    }

    {
        std::array<uint8_t, 256> t;
        const uint32_t n = file_str("/proc/cmdline", t.data(), 255);
        pt[o++] = (uint8_t)n;
        std::memcpy(pt + o, t.data(), n);
        o += n;
    }

    {
        std::array<char, 256> hn{};
        gethostname(hn.data(), hn.size());
        hn[255] = 0;
        const uint32_t n = (uint32_t)std::strlen(hn.data());
        pt[o++] = (uint8_t)n;
        std::memcpy(pt + o, hn.data(), n);
        o += n;
    }

    if (o + 2u + plen > 65535u) {
        lg("warning: process section %u does not fit the u16 field, sending 0", plen);
        plen = 0;
    }
    pt[o] = (uint8_t)plen;
    pt[o + 1] = (uint8_t)(plen >> 8);
    o += 2;
    if (plen) {
        std::memcpy(pt + o, ps, plen);
        o += plen;
    }
    lg("large report: generated %u bytes (process section %u)", o, plen);

    crypto::Block k, f1, tag;
    std::memcpy(k.data(), G.skey.data(), G.skey.size());
    std::memcpy(f1.data(), G.sf1.data(), G.sf1.size());
    crypto::eax_encrypt(k, f1, nullptr, 0, pt, o, pt, tag);
    std::memcpy(body.data(), tag.data(), tag.size());

    const uint32_t total = 16u + o;
    const uint32_t count = (total + 1023u) / 1024u;
    const std::array<uint8_t, 4> hdr{0x05, tx_seq_next(), (uint8_t)count, 0};

    std::array<uint8_t, 4 + 1024> pkt;
    std::memcpy(pkt.data(), hdr.data(), hdr.size());
    for (uint32_t i = 0; i < count; i++) {
        const uint32_t off = i * 1024u;
        uint32_t n = total - off;
        if (n > 1024u) n = 1024u;
        pkt[3] = (uint8_t)i;
        std::memcpy(pkt.data() + 4, body.data() + off, n);
        tx_raw(pkt.data(), 4u + n);
    }
    lg("large report seq=%02x (%u fragments, %u bytes)", hdr[1], count, o);
}

}
