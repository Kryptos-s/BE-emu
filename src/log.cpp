#include "log.hpp"

#include <cstdarg>
#include <cstdio>
#include <ctime>

#include "session.hpp"

namespace be {

void lg(const char* fmt, ...)
{
    if (!G.log) return;
    timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    std::fprintf(G.log, "%.6f ", t.tv_sec + t.tv_nsec / 1e9);
    va_list ap;
    va_start(ap, fmt);
    std::vfprintf(G.log, fmt, ap);
    va_end(ap);
    std::fputc('\n', G.log);
    std::fflush(G.log);
}

void log_pkt(const char* dir, const uint8_t* b, uint32_t n)
{
    if (!G.log) return;
    std::fprintf(G.log, "%s len=%u ", dir, n);
    for (uint32_t i = 0; i < n; i++) std::fprintf(G.log, "%02x", b[i]);
    std::fputc('\n', G.log);
    std::fflush(G.log);
}

}
