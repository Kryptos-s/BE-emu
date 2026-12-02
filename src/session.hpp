#pragma once

#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>

namespace be {

inline constexpr uint32_t kMaxPacket = 64u * 1024u;
inline constexpr uint32_t kMaxTicket = 0x1024u;
inline constexpr int kMaxPeers = 64;
inline constexpr uint32_t kMaxPeerLen = 0x40u;

struct Context {
    const char* game_version;
    uint32_t addr;
    uint16_t port;
    void (*print)(const char*, uint32_t, uint32_t);
    void (*restart)(const char*, uint32_t);
    void (*send)(const void*, uint32_t);
    void (*disconnect)(void*, uint32_t);
    int inited;
    int exited;
    std::array<char, 64> guid;
    uint32_t guid_len;
    std::array<std::array<uint8_t, kMaxPeerLen>, kMaxPeers> peers;
    std::array<uint32_t, kMaxPeers> peer_len;
    std::array<uint8_t, kMaxTicket> ticket;
    uint32_t ticket_len;
    uint8_t tx_seq;
    FILE* log;
    std::array<uint8_t, 16> skey;
    std::array<uint8_t, 16> sf1;
    int skey_ok;
    std::array<uint8_t, 32> qkey;
    std::array<uint8_t, 20> g710;
    int lg_sent;
};

extern Context G;

}
