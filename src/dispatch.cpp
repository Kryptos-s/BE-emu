#include "dispatch.hpp"

#include <array>
#include <cctype>
#include <cstdlib>
#include <cstring>

#include "crypto/sha1.hpp"
#include "log.hpp"
#include "report.hpp"
#include "session.hpp"
#include "wire.hpp"

namespace be {
namespace {

constexpr uint32_t kFragBuf = 0x10000u;
constexpr int kFragSlots = 4;

struct FragSlot {
    int active;
    uint8_t id, seq, count, next;
    uint32_t len;
    std::array<uint8_t, kFragBuf> buf;
};

std::array<FragSlot, kFragSlots> frag;

}

void reply_packet(const uint8_t* pkt, uint32_t len)
{
    if (len < 1) return;
    const uint8_t id = pkt[0];
    const uint8_t seq = (len >= 2) ? pkt[1] : 0;

    if (id == 0x04 && len >= 4 && pkt[2] != 0) {
        const uint8_t count = pkt[2], idx = pkt[3];
        int slot = -1;
        for (int i = 0; i < kFragSlots; i++) {
            if (frag[i].active && frag[i].id == id && frag[i].seq == seq) {
                slot = i;
                break;
            }
        }
        if (slot < 0 && idx == 0) {
            for (int i = 0; i < kFragSlots; i++) {
                if (!frag[i].active) {
                    slot = i;
                    break;
                }
            }
            if (slot < 0) {
                lg("frag: no free slot, dropping id=%02x seq=%02x", id, seq);
                return;
            }
            frag[slot].active = 1;
            frag[slot].id = id;
            frag[slot].seq = seq;
            frag[slot].count = count;
            frag[slot].next = 0;
            frag[slot].len = 0;
        }
        if (slot < 0) {
            lg("frag orphan id=%02x seq=%02x idx=%u", id, seq, idx);
            return;
        }
        if (idx != frag[slot].next) {
            lg("frag out-of-order id=%02x seq=%02x idx=%u want=%u", id, seq, idx, frag[slot].next);
            frag[slot].active = 0;
            return;
        }
        if (frag[slot].len + (len - 4) <= frag[slot].buf.size()) {
            std::memcpy(frag[slot].buf.data() + frag[slot].len, pkt + 4, len - 4);
            frag[slot].len += len - 4;
        }
        frag[slot].next++;
        if (idx != count - 1) return;
        frag[slot].active = 0;

        if (frag[slot].len >= 5) {
            if (seq == 2) {
                if (frag[slot].len > 256)
                    crypto::sha1_digest(frag[slot].buf.data() + 256, frag[slot].len - 256, G.g710);
                send_large(seq);
                return;
            }
            tx2(0x04, seq);
            if (seq >= 3 && frag[slot].len >= 256 + 22) {
                send_query(frag[slot].buf.data(), frag[slot].len);
                return;
            }
            const uint8_t* tr = frag[slot].buf.data() + frag[slot].len - 5;
            send_keyex(tr);
            if (tr[0] == 0) {
                G.qkey.fill(0xa5);
                (void)std::rand();
            }
            return;
        }
        tx2(0x04, seq);
        return;
    }

    if (id == 0x04 && len >= 28) {
        const uint8_t* body = pkt + 3;
        const uint32_t blen = len - 3;
        if (seq == 2) {
            if (blen > 256) crypto::sha1_digest(body + 256, blen - 256, G.g710);
            send_large(seq);
            return;
        }
        tx2(0x04, seq);
        if (seq >= 3 && blen >= 256 + 22) {
            send_query(body, blen);
            return;
        }
        if (blen >= 5) {
            send_keyex(body + blen - 5);
            if (body[blen - 5] == 0) {
                G.qkey.fill(0xa5);
                (void)std::rand();
            }
        }
        return;
    }

    switch (id) {
    case 0x00:
        G.tx_seq = 0;
        G.lg_sent = 0;
        frag = {};
        G.qkey.fill(0xa5);
        G.skey_ok = 0;
        G.g710.fill(0);
        lg("session start: tx_seq/session state reset");
        tx2(0x00, 0x03);
        return;
    case 0x01:
        if (len == 5 || (len >= 10 && (len % 4) == 2)) tx2(0x01, 0x07);
        else tx2(0x01, 0x01);
        return;
    case 0x03:
        if (len == 2) {
            const std::array<uint8_t, 5> r{0x03, 0, 0, 0, 0};
            tx_raw(r.data(), r.size());
        } else {
            tx2(0x03, 0x01);
        }
        return;
    case 0x09:
        tx_raw(pkt, len);
        return;
    case 0x02:
        if (len >= 35) {
            std::array<char, 33> g;
            std::memcpy(g.data(), pkt + 3, 32);
            g[32] = 0;
            bool ok = true;
            for (int i = 0; i < 32; i++) {
                if (!std::isxdigit((unsigned char)g[i])) {
                    ok = false;
                    break;
                }
            }
            if (ok) {
                std::memcpy(G.guid.data(), g.data(), g.size());
                lg("server guid: %s", g.data());
                tx2(0x02, seq);
                return;
            }
        }
        return;
    case 0x05:
    case 0x06:
    case 0x07:
    case 0x08:
    case 0x0a:
        return;
    case 0x04:
        if (len >= 28) tx2(0x04, seq);
        return;
    default:
        tx2(id, 0x01);
        return;
    }
}

}
