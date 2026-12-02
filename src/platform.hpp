#pragma once

#include <cstddef>
#include <cstdint>
#include <cstdio>

namespace be {

void cpuinfo(unsigned leaf, unsigned& a, unsigned& b, unsigned& c, unsigned& d);
uint64_t cpu_bench();

uint32_t put_u64(uint8_t* p, uint64_t v);
uint32_t file_str(const char* path, uint8_t* out, uint32_t max);

uint32_t proc_section_build(const uint8_t** out);

bool random_bytes(uint8_t* p, size_t n);
FILE* open_tcp_log(const char* spec);

}
