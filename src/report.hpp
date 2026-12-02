#pragma once

#include <array>
#include <cstdint>

namespace be {

void keyex_fill(uint8_t* out, const uint8_t* trailer);
void send_keyex(const uint8_t* trailer);

void send_large(uint8_t seq);

void qkey_mix(const uint8_t* tr, uint32_t n);
void build_query(std::array<uint8_t, 151>& pt, const uint8_t* tail, uint32_t n);
void send_query(const uint8_t* body, uint32_t blen);

}
