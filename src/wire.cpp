#include "wire.hpp"

#include <array>

#include "log.hpp"
#include "session.hpp"

namespace be {

void tx_raw(const uint8_t* b, uint32_t n)
{
    if (!G.send || !n) return;
    log_pkt("tx", b, n);
    G.send(b, n);
}

void tx2(uint8_t id, uint8_t seq)
{
    const std::array<uint8_t, 2> r{id, seq};
    tx_raw(r.data(), r.size());
}

uint8_t tx_seq_next()
{
    const uint8_t s = G.tx_seq++;
    if (G.tx_seq == 0) lg("warning: tx_seq wrapped to 0 (256 outgoing packets in one session)");
    return s;
}

}
