#include "platform.hpp"

#include <arpa/inet.h>
#include <dirent.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <vector>

namespace be {
namespace {

constexpr uint32_t kBenchIterations = 0x6590;
constexpr uint32_t kPsMax = 400000u;

std::array<uint8_t, kPsMax> ps_buf;

uint32_t rec_pid(const std::vector<uint8_t>& r)
{
    return (uint32_t)r[0] | (uint32_t)r[1] << 8 | (uint32_t)r[2] << 16 | (uint32_t)r[3] << 24;
}

}

void cpuinfo(unsigned leaf, unsigned& a, unsigned& b, unsigned& c, unsigned& d)
{
    unsigned eax = leaf, ebx = 0, ecx = 0, edx = 0;
    __asm__ volatile("cpuid" : "+a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx));
    a = eax; b = ebx; c = ecx; d = edx;
}

uint64_t cpu_bench()
{
    timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (uint32_t i = 0; i < kBenchIterations; i++) {
        unsigned a, b, c, d;
        __asm__ volatile("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "a"(0u));
    }
    clock_gettime(CLOCK_MONOTONIC, &t1);
    const int64_t ns = (int64_t)(t1.tv_sec - t0.tv_sec) * 1000000000LL + (t1.tv_nsec - t0.tv_nsec);
    return (uint64_t)(ns / 10000);
}

uint32_t put_u64(uint8_t* p, uint64_t v)
{
    for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (8 * i));
    return 8;
}

uint32_t file_str(const char* path, uint8_t* out, uint32_t max)
{
    FILE* f = std::fopen(path, "rb");
    if (!f) return 0;
    uint32_t n = (uint32_t)std::fread(out, 1, max, f);
    std::fclose(f);
    while (n && (out[n - 1] == '\n' || out[n - 1] == '\r')) n--;
    return n;
}

uint32_t proc_section_build(const uint8_t** out)
{
    *out = nullptr;
    DIR* d = opendir("/proc");
    if (!d) return 0;

    std::vector<std::vector<uint8_t>> rec;
    uint32_t total = 0;

    while (dirent* e = readdir(d)) {
        if (e->d_name[0] < '0' || e->d_name[0] > '9') continue;

        std::array<char, 300> path;
        std::snprintf(path.data(), path.size(), "/proc/%s/cmdline", e->d_name);
        FILE* f = std::fopen(path.data(), "rb");
        if (!f) continue;

        std::array<uint8_t, 256> buf;
        size_t k = std::fread(buf.data(), 1, buf.size(), f);
        std::fclose(f);

        while (k && buf[k - 1] == 0) k--;
        for (size_t i = 0; i < k; i++) {
            if (buf[i] == 0) buf[i] = ' ';
        }
        if (k == 0) continue;
        if (k > 255) k = 255;

        const uint32_t need = 5 + (uint32_t)k;
        if (total + need > 65535u || total + need > kPsMax) continue;

        std::vector<uint8_t> r(need);
        const uint32_t pid = (uint32_t)std::strtoul(e->d_name, nullptr, 10);
        r[0] = (uint8_t)pid;
        r[1] = (uint8_t)(pid >> 8);
        r[2] = (uint8_t)(pid >> 16);
        r[3] = (uint8_t)(pid >> 24);
        r[4] = (uint8_t)k;
        std::memcpy(r.data() + 5, buf.data(), k);

        rec.push_back(std::move(r));
        total += need;
    }
    closedir(d);

    std::sort(rec.begin(), rec.end(), [](const auto& a, const auto& b) {
        return rec_pid(a) < rec_pid(b);
    });

    uint32_t off = 0;
    for (const auto& r : rec) {
        std::memcpy(ps_buf.data() + off, r.data(), r.size());
        off += (uint32_t)r.size();
    }
    *out = ps_buf.data();
    return off;
}

bool random_bytes(uint8_t* p, size_t n)
{
    const int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) return false;
    size_t got = 0;
    while (got < n) {
        const ssize_t r = read(fd, p + got, n - got);
        if (r <= 0) {
            close(fd);
            return false;
        }
        got += (size_t)r;
    }
    close(fd);
    return true;
}

FILE* open_tcp_log(const char* spec)
{
    std::array<char, 128> host;
    const char* colon = std::strrchr(spec, ':');
    if (!colon || (size_t)(colon - spec) >= host.size()) return nullptr;
    std::memcpy(host.data(), spec, (size_t)(colon - spec));
    host[colon - spec] = 0;

    const int port = std::atoi(colon + 1);
    if (port <= 0 || port > 65535) return nullptr;

    const int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return nullptr;

    sockaddr_in sa;
    std::memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, host.data(), &sa.sin_addr) != 1 ||
        connect(fd, (sockaddr*)&sa, sizeof sa) != 0) {
        close(fd);
        return nullptr;
    }
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    return fdopen(fd, "w");
}

}
