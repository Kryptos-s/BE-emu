#include "crypto/rsa.hpp"

#include <array>
#include <cstring>

#include "crypto/tables.hpp"

namespace be::crypto {
namespace {

constexpr int kLimbs = 64;
using Limbs = std::array<uint32_t, kLimbs>;
using Wide = std::array<uint32_t, 2 * kLimbs>;

std::array<uint32_t, kLimbs + 2> n_limbs;

void from_bytes(Limbs& a, const uint8_t* b)
{
    for (int i = 0; i < kLimbs; i++) {
        const uint8_t* p = b + (kLimbs - 1 - i) * 4;
        a[i] = (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
    }
}

void to_bytes(uint8_t* b, const Limbs& a)
{
    for (int i = 0; i < kLimbs; i++) {
        uint8_t* p = b + (kLimbs - 1 - i) * 4;
        p[0] = (uint8_t)(a[i] >> 24);
        p[1] = (uint8_t)(a[i] >> 16);
        p[2] = (uint8_t)(a[i] >> 8);
        p[3] = (uint8_t)a[i];
    }
}

void mul(Wide& r, const Limbs& a, const Limbs& b)
{
    r.fill(0);
    for (int i = 0; i < kLimbs; i++) {
        uint64_t carry = 0;
        for (int j = 0; j < kLimbs; j++) {
            const uint64_t t = (uint64_t)a[i] * b[j] + r[i + j] + carry;
            r[i + j] = (uint32_t)t;
            carry = t >> 32;
        }
        r[i + kLimbs] = (uint32_t)carry;
    }
}

int cmp(const std::array<uint32_t, kLimbs + 2>& a,
        const std::array<uint32_t, kLimbs + 2>& b)
{
    for (int i = kLimbs + 1; i >= 0; i--) {
        if (a[i] != b[i]) return a[i] > b[i] ? 1 : -1;
    }
    return 0;
}

void sub(std::array<uint32_t, kLimbs + 2>& a,
         const std::array<uint32_t, kLimbs + 2>& b)
{
    uint64_t borrow = 0;
    for (int i = 0; i < kLimbs + 2; i++) {
        const uint64_t t = (uint64_t)a[i] - b[i] - borrow;
        a[i] = (uint32_t)t;
        borrow = (t >> 32) & 1;
    }
}

void mod(Limbs& r, const Wide& x)
{
    std::array<uint32_t, kLimbs + 2> rem{};
    for (int bit = 2 * kLimbs * 32 - 1; bit >= 0; bit--) {
        uint32_t carry = 0;
        for (int k = 0; k < kLimbs + 2; k++) {
            const uint32_t nc = rem[k] >> 31;
            rem[k] = (rem[k] << 1) | carry;
            carry = nc;
        }
        rem[0] |= (x[bit / 32] >> (bit % 32)) & 1u;
        if (cmp(rem, n_limbs) >= 0) sub(rem, n_limbs);
    }
    std::memcpy(r.data(), rem.data(), kLimbs * sizeof(uint32_t));
}

void init_modulus()
{
    static bool done;
    if (done) return;

    Limbs n;
    from_bytes(n, kRsaModulus.data());
    std::memcpy(n_limbs.data(), n.data(), kLimbs * sizeof(uint32_t));
    n_limbs[kLimbs] = 0;
    n_limbs[kLimbs + 1] = 0;
    done = true;
}

}

void rsa_pub(const Scalar& msg, Scalar& out)
{
    init_modulus();

    Limbs m, r;
    Wide t;
    from_bytes(m, msg.data());
    r = m;
    for (int i = 0; i < 16; i++) {
        mul(t, r, r);
        mod(r, t);
    }
    mul(t, r, m);
    mod(r, t);
    to_bytes(out.data(), r);
}

}
