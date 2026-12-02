#pragma once

#include <cstdint>

namespace be {

void tx_raw(const uint8_t* b, uint32_t n);
void tx2(uint8_t id, uint8_t seq);
uint8_t tx_seq_next();

}
