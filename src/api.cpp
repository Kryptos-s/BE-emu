#include <array>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "dispatch.hpp"
#include "log.hpp"
#include "platform.hpp"
#include "session.hpp"

namespace be {
namespace {

struct BeclGameData {
    const char* game_version;
    uint32_t addr;
    uint16_t port;
    void (*print)(const char*, uint32_t, uint32_t);
    void (*restart)(const char*, uint32_t);
    void (*send)(const void*, uint32_t);
    void (*disconnect)(void*, uint32_t);
};

static_assert(offsetof(BeclGameData, game_version) == 0x00);
static_assert(offsetof(BeclGameData, addr) == 0x08);
static_assert(offsetof(BeclGameData, port) == 0x0c);
static_assert(offsetof(BeclGameData, print) == 0x10);
static_assert(offsetof(BeclGameData, restart) == 0x18);
static_assert(offsetof(BeclGameData, send) == 0x20);
static_assert(offsetof(BeclGameData, disconnect) == 0x28);

int api_exit()
{
    lg("api exit");
    G.exited = 1;
    return 1;
}

int api_run()
{
    static unsigned n;
    if (n < 3 || (n % 500) == 0) lg("api run #%u", n);
    n++;
    return 1;
}

int api_command(const char* cmd)
{
    lg("api command: %s", cmd ? cmd : "(null)");
    if (!cmd) return 0;
    if (!std::strcmp(cmd, "guid")) {
        if (G.print) {
            std::array<char, 128> buf;
            std::snprintf(buf.data(), buf.size(), "My GUID: %s", G.guid.data());
            G.print(buf.data(), 0, 0);
        }
        return 0;
    }
    if (!std::strcmp(cmd, "players")) return 0;
    if (G.print) G.print("Unknown command", 0, 0);
    return 0;
}

int api_recv(const void* data, uint32_t len)
{
    if (!data || len < 1 || len > kMaxPacket) {
        lg("api recv rejected data=%p len=%u", data, len);
        return 0;
    }
    log_pkt("rx", static_cast<const uint8_t*>(data), len);
    reply_packet(static_cast<const uint8_t*>(data), len);
    return 0;
}

int api_auth(const void* data, uint32_t len)
{
    lg("api auth len=%u", len);
    if (!data) return 0;
    if (len > kMaxTicket) len = kMaxTicket;
    std::memcpy(G.ticket.data(), data, len);
    G.ticket_len = len;
    return 0;
}

int api_add_peer(const void* data, uint32_t len)
{
    lg("api add_peer len=%u", len);
    if (!data) return 0;
    if (len > kMaxPeerLen) len = kMaxPeerLen;
    for (int i = 0; i < kMaxPeers; i++) {
        if (G.peer_len[i] == len && !std::memcmp(G.peers[i].data(), data, len)) return 0;
    }
    for (int i = 0; i < kMaxPeers; i++) {
        if (!G.peer_len[i]) {
            std::memcpy(G.peers[i].data(), data, len);
            G.peer_len[i] = len;
            return 0;
        }
    }
    return 0;
}

int api_remove_peer(const void* data, uint32_t len)
{
    lg("api remove_peer len=%u", len);
    if (!data) return 0;
    if (len > kMaxPeerLen) len = kMaxPeerLen;
    for (int i = 0; i < kMaxPeers; i++) {
        if (G.peer_len[i] == len && !std::memcmp(G.peers[i].data(), data, len)) {
            G.peer_len[i] = 0;
            return 0;
        }
    }
    return 0;
}

}

extern "C" __attribute__((visibility("default"))) unsigned GetVer(void)
{
    lg("api GetVer");
    return 250u;
}

extern "C" __attribute__((visibility("default"))) int Init(uint32_t api, void* params, void* funcs_out)
{
    {
        static unsigned n;
        lg("api Init call #%u api=%u", n++, api);
    }
    if (G.inited) return 1;
    if (!params || !funcs_out) return 0;

    const auto* p = static_cast<const uint8_t*>(params);
    std::memcpy(&G.game_version, p + offsetof(BeclGameData, game_version), sizeof G.game_version);
    std::memcpy(&G.addr, p + offsetof(BeclGameData, addr), sizeof G.addr);
    std::memcpy(&G.port, p + offsetof(BeclGameData, port), sizeof G.port);
    std::memcpy(&G.print, p + offsetof(BeclGameData, print), sizeof G.print);
    std::memcpy(&G.restart, p + offsetof(BeclGameData, restart), sizeof G.restart);
    std::memcpy(&G.send, p + offsetof(BeclGameData, send), sizeof G.send);
    std::memcpy(&G.disconnect, p + offsetof(BeclGameData, disconnect), sizeof G.disconnect);
    if (!G.send) return 0;

    const char* logp = std::getenv("BE_EMU_LOG");
    if (logp && *logp) {
        G.log = std::fopen(logp, "a");
    } else {
        const char* tcp = std::getenv("BE_EMU_TCP");
#if defined(BE_TCP_DEFAULT)
        if (!tcp || !*tcp) tcp = BE_TCP_DEFAULT;
#endif
        if (tcp && *tcp) G.log = open_tcp_log(tcp);
    }

    lg("init api=%u game_version=%p addr=%u port=%u",
       api, (const void*)G.game_version, G.addr, G.port);

    void** out = static_cast<void**>(funcs_out);
    out[0] = reinterpret_cast<void*>(api_exit);
    out[1] = reinterpret_cast<void*>(api_run);
    out[2] = reinterpret_cast<void*>(api_command);
    out[3] = reinterpret_cast<void*>(api_recv);
    out[4] = reinterpret_cast<void*>(api_auth);
    out[5] = reinterpret_cast<void*>(api_add_peer);
    out[6] = reinterpret_cast<void*>(api_remove_peer);

    G.inited = 1;
    if (G.print) G.print("Initialized (v1.250)", 0, 0);
    return 1;
}

}
