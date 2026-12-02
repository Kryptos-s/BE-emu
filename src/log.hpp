#pragma once

#include <cstdint>

namespace be {

void lg(const char* fmt, ...) __attribute__((format(printf, 1, 2)));
void log_pkt(const char* dir, const uint8_t* b, uint32_t n);

}
