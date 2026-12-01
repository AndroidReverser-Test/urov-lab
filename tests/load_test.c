/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../module/load_exec.h"
#include "../module/load_address.h"
#include "../module/emulate.h"

static unsigned long checks;
#define CHECK(x) do { ++checks; if (!(x)) { fprintf(stderr, "FAIL line=%d %s\n", __LINE__, #x); exit(1); } } while (0)
static struct uro_regs regs(void)
{
    struct uro_regs r = {{0}, 0x20000, 0x80000, 0xa0000000U};
    for (unsigned i = 0; i < 31; ++i) r.x[i] = 0x10000 + 0x100 * i;
    return r;
}
static struct uro_load decode(uint32_t insn, struct uro_regs *r)
{
    struct uro_load d;
    CHECK(!uro_decode(insn, r, &d));
    return d;
}
static void reject(uint32_t insn, struct uro_regs *r)
{
    struct uro_load d, saved;
    struct uro_regs before = *r;
    memset(&d, 0xa5, sizeof(d));
    saved = d;
    CHECK(uro_decode(insn, r, &d) == -1);
    CHECK(!memcmp(&d, &saved, sizeof(d)) && !memcmp(r, &before, sizeof(before)));
}
int main(void)
{
    struct uro_regs r = regs();
    struct uro_load d;
    uint8_t bytes[64], v[32][16], before[32][16];
    for (unsigned i = 0; i < 64; ++i) bytes[i] = (uint8_t)(i * 13 + 0x80);
    CHECK(sizeof(d) <= 64);
    /* Independently assembled optional instructions: absent features must
     * decline ahead-of-PC emulation, preserving a native undefined trap. */
    {
        static const struct { uint32_t insn; unsigned feature; } cases[] = {
            {0xf9400002U, URO_LOAD_BASE}, {0xc8dffc02U, URO_LOAD_BASE},
            {0xc8df7c02U, URO_LOAD_LOR}, {0xf8bfc002U, URO_LOAD_RCPC},
            {0xd9400002U, URO_LOAD_RCPC2}, {0xd9c00802U, URO_LOAD_RCPC3},
            {0xd9430802U, URO_LOAD_RCPC3}, {0x1ddf0802U, URO_LOAD_RCPC3},
            {0x4d41841fU, URO_LOAD_RCPC3},
        };
        for (unsigned i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
            d = decode(cases[i].insn, &r);
            CHECK(d.feature == cases[i].feature);
            for (unsigned rcpc = 0; rcpc <= 3; ++rcpc)
                for (unsigned lor = 0; lor <= 1; ++lor) {
                    int supported = cases[i].feature == URO_LOAD_BASE ||
                        (cases[i].feature == URO_LOAD_LOR ? lor != 0 : rcpc >= cases[i].feature);
                    CHECK(uro_load_feature_supported(&d, (uint64_t)rcpc << 20,
                                                      (uint64_t)lor << 16) == supported);
                }
        }
    }
    /* Translation differs from register writeback. TBI cannot erase invalid
     * VA bits, bypass active MTE checks, or broaden the control-pointer ABI. */
    for (unsigned tag = 0; tag < 256; ++tag) {
        uint64_t raw = ((uint64_t)tag << 56) | 0x12340U, at = 0;
        CHECK(!uro_load_address(raw, 64, 4096, UINT64_C(1) << 48,
                               UINT64_C(1) << 37, 0, &at) && at == 0x12340U);
        if (tag) {
            at = 0xfeed;
            CHECK(uro_load_address(raw, 64, 4096, UINT64_C(1) << 48, 0, 0, &at) == -1);
            CHECK(at == 0xfeed);
            for (unsigned tcf = 1; tcf < 4; ++tcf)
                CHECK(uro_load_address(raw, 64, 4096, UINT64_C(1) << 48,
                    UINT64_C(1) << 37, (uint64_t)tcf << 38, &at) == -1);
        }
        CHECK(uro_load_address(raw | (UINT64_C(1) << 55), 64, 4096,
                              UINT64_C(1) << 48, UINT64_C(1) << 37, 0, &at) == -1);
    }
    for (unsigned width = 1; width <= 16; width <<= 1)
        for (unsigned off = 0; off < 32; ++off) {
            int aligned = (off % width) == 0;
            CHECK(uro_load_ordered_aligned(off, width, 0, 0) == aligned);
            CHECK(uro_load_ordered_aligned(off, width, UINT64_C(1) << 32, 0) ==
                  (off % 16 + width <= 16));
            CHECK(uro_load_ordered_aligned(off, width, UINT64_C(1) << 32, 64));
            CHECK(uro_load_ordered_aligned(off, width, UINT64_C(1) << 32, 66) == aligned);
        }
    /* RCpc3 pair alignment is per destination, not total width. An X pair
     * at +8 is legal; at +4 its second element crosses a 16-byte block. */
    d = decode(0xd9430802U, &r);
    d.address += 8;
    CHECK(uro_load_ordered_plan_aligned(&d, UINT64_C(1) << 32, 0));
    d.address -= 4;
    CHECK(!uro_load_ordered_plan_aligned(&d, UINT64_C(1) << 32, 0));
    CHECK(uro_load_ordered_plan_aligned(&d, UINT64_C(1) << 32, 64));
    d = decode(0x4d41841fU, &r);
    d.address += 8;
    CHECK(uro_load_ordered_plan_aligned(&d, UINT64_C(1) << 32, 0));
    /* Literal forms: positive and negative signed imm19, all GPR/SIMD widths. */
    for (unsigned vec = 0; vec < 2; ++vec) {
        for (unsigned opc = 0; opc < 4; ++opc) {
            for (unsigned neg = 0; neg < 2; ++neg) {
                uint32_t insn = 0x18000002U | (vec << 26) | (opc << 30) |
                                ((neg ? 0x7ffffU : 3U) << 5);
                if (opc == 3) { reject(insn, &r); continue; }
                d = decode(insn, &r);
                CHECK(d.address == r.pc + (neg ? (uint64_t)-4 : 12));
                CHECK(!d.writeback && d.vector == vec);
                CHECK(d.size == (vec ? 4U << opc : opc == 1 ? 8U : 4U));
            }
        }
    }
    /* Complete size/opc matrices, including all LDTR sign/width variants and
     * the unallocated SIMD mode 10 which the old alias helper accepted. */
    for (unsigned vec = 0; vec < 2; ++vec)
        for (unsigned size = 0; size < 4; ++size)
            for (unsigned opc = 0; opc < 4; ++opc)
                for (unsigned mode = 0; mode < 4; ++mode) {
                    uint32_t insn = 0x38000002U | vec << 26 | size << 30 | opc << 22 | mode << 10;
                    int valid = vec ? ((opc == 1 || (opc == 3 && !size)) && mode != 2) :
                                (opc == 1 || (opc == 2 && size < 3) || (opc == 3 && size < 2));
                    if (!valid) { reject(insn, &r); continue; }
                    d = decode(insn, &r);
                    CHECK(d.address == r.x[0] && d.writeback == (mode == 1 || mode == 3));
                    CHECK(d.size == (vec && opc == 3 ? 16U : 1U << size));
                }
    /* Acquire and exclusive masks must not swallow CAS, reserved encodings,
     * duplicate destinations or misalignment. */
    for (unsigned sz = 0; sz < 4; ++sz) {
        for (unsigned a = 0; a < 2; ++a) {
            uint32_t x = 0x085f7c02U | sz << 30 | a << 15;
            d = decode(x, &r);
            CHECK(d.excl == 1 && d.acquire == a && d.size == (1U << sz));
            reject(x ^ (1U << 16), &r);
            x = 0x087f0c02U | sz << 30 | a << 15;
            if (sz < 2) reject(x, &r);
            else {
                d = decode(x, &r);
                CHECK(d.excl == 2 && d.count == 2 && d.rt2 == 3);
                reject(x ^ (1U << 16), &r);
                reject(x ^ (1U << 23), &r);
                reject((x & ~0x7c00U) | 2U << 10, &r);
                r.x[0] += 4;
                reject(x, &r);
                r.x[0] -= 4;
            }
        }
        d = decode(0x08dffc02U | sz << 30, &r);
        CHECK(d.acquire && !d.excl);
        d = decode(0x38bfc002U | sz << 30, &r);
        CHECK(d.acquire && !d.excl);
        {
            struct uro_atomic atomic;
            CHECK(uro_decode_atomic(0x38bfc002U | sz << 30, &r, &atomic) == -1);
        }
    }
    for (unsigned size = 0; size < 4; ++size)
        for (unsigned opc = 0; opc < 4; ++opc) {
            uint32_t insn = 0x191ff002U | size << 30 | opc << 22; /* imm9=-1 */
            int valid = opc == 1 || (opc == 2 && size < 3) || (opc == 3 && size < 2);
            if (!valid) { reject(insn, &r); continue; }
            d = decode(insn, &r);
            CHECK(d.address == r.x[0] - 1 && d.acquire && !d.writeback);
            CHECK(d.sign_extend == (opc != 1));
            CHECK(d.dest_bits == ((opc == 2 || (opc == 1 && size == 3)) ? 64 : 32));
            reject(insn | 0x400U, &r);
            reject(insn | (1U << 21), &r);
        }
    {
        /* Independent LLVM-assembled CAS/CASP/STADD/SWP fixtures. The RMW
         * fallback must never reinterpret ordered or exclusive pure loads. */
        static const struct { uint32_t word; unsigned size, count, acq, rel; } cases[] = {
            {0x08a27c03U, 1, 1, 0, 0}, {0x48e27c03U, 2, 1, 1, 0},
            {0xc8e2fc03U, 8, 1, 1, 1}, {0x08227c04U, 4, 2, 0, 0},
            {0x4862fc04U, 8, 2, 1, 1}, {0xf822001fU, 8, 1, 0, 0},
            {0xf8e2801fU, 8, 1, 0, 1}
        };
        struct uro_atomic a;
        for (unsigned i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
            CHECK(!uro_decode_atomic(cases[i].word, &r, &a));
            CHECK(a.size == cases[i].size && a.count == cases[i].count &&
                  a.acquire == cases[i].acq && a.release == cases[i].rel);
            reject(cases[i].word, &r);
        }
        CHECK(uro_decode_atomic(0xc87f7c02U, &r, &a) == -1); /* LDXP x2,xzr */
        CHECK(uro_decode_atomic(0xc87ffc02U, &r, &a) == -1); /* LDAXP x2,xzr */
        CHECK(uro_decode_atomic(0xc85f7c02U, &r, &a) == -1);
        CHECK(uro_decode_atomic(0xf83fd020U, &r, &a) == -1); /* LD64B */
    }
    /* ZR versus SP, sign extension, original base, negative register offset. */
    d = decode(0xf94003ffU, &r); /* ldr xzr,[sp] */
    CHECK(d.address == r.sp && d.rt == 31);
    r.sp += 8;
    reject(0xf94003ffU, &r);
    r = regs();
    r.x[1] = (uint64_t)-4;
    d = decode(0xf861f802U, &r); /* ldr x2,[x0,x1,sxtx #3] */
    CHECK(d.address == r.x[0] - 32);
    d = decode(0xf8617802U, &r); /* ldr x2,[x0,x1,lsl #3], X1=-4 */
    CHECK(d.address == r.x[0] - 32);
    CHECK(uro_load_value(bytes, 1, 1, 32) == 0xffffff80U);
    CHECK(uro_load_value(bytes, 1, 1, 64) == UINT64_C(0xffffffffffffff80));
    reject(0xf8408400U, &r); /* writeback overlaps destination */
    reject(0xa9400802U, &r); /* duplicate pair destinations */
    r.x[0] = UINT64_MAX - 3;
    reject(0xf9400002U, &r); /* last byte overflow */
    r.x[0] = 0;
    reject(0xf85ff002U, &r); /* negative unscaled address underflow */
    r = regs();
    r.pc |= 1;
    reject(0xf9400002U, &r);
    r = regs();
    /* Single-lane preserving every other byte, register wrap and negative
     * post-index. LD4 {v31.d,v0.d,v1.d,v2.d}[1],[x0],x1. */
    r.x[1] = (uint64_t)-32;
    d = decode(0x4de1a41fU, &r);
    CHECK(d.lane == 9 && d.esize == 8 && d.count == 4 && d.total == 32);
    CHECK(d.wb == r.x[0] - 32);
    memset(v, 0xa5, sizeof(v)); memcpy(before, v, sizeof(v));
    uro_load_commit_vector(&d, bytes, v);
    for (unsigned reg = 0; reg < 32; ++reg)
        for (unsigned b = 0; b < 16; ++b) {
            unsigned index = (reg + 1U) & 31U;
            CHECK(v[reg][b] == (index < 4 && b >= 8 ? bytes[index * 8 + b - 8] : before[reg][b]));
        }
    d = decode(0x0cc07000U, &r); /* ld1 {v0.8b},[x0],x0: legal overlap */
    CHECK(d.wb == 2 * r.x[0]);

    /* RCpc3 encodings independently assembled by NDK LLVM. */
    d = decode(0xd9c00802U, &r); /* ldapr x2,[x0],#8 */
    CHECK(d.acquire && d.size == 8 && d.count == 1 && d.writeback && d.wb == r.x[0] + 8);
    reject(0xd9c00800U, &r); /* base/destination writeback overlap */
    d = decode(0x99431802U, &r); /* ldiapp w2,w3,[x0] */
    CHECK(d.acquire && d.size == 4 && d.total == 8 && d.rt2 == 3 && !d.writeback);
    d = decode(0xd9430802U, &r); /* ldiapp x2,x3,[x0],#16 */
    CHECK(d.acquire && d.total == 16 && d.rt2 == 3 && d.wb == r.x[0] + 16);
    reject(0xd9420802U, &r); /* duplicate pair destinations */
    reject(0xd9432802U, &r); /* reserved opc2 */
    reject(0x19431802U, &r); /* reserved size */
    d = decode(0x1ddf0802U, &r); /* ldapur q2,[x0,#-16] */
    CHECK(d.vector && d.acquire && d.size == 16 && d.address == r.x[0] - 16);
    reject(0x5dc00802U, &r); /* reserved vector size/opc */
    reject(0x1d400002U, &r); /* reserved mode */
    d = decode(0x4d41841fU, &r); /* ldap1 {v31.d}[1],[x0] */
    CHECK(d.vector && d.acquire && d.lane == 9 && d.esize == 8 && d.total == 8);
    reject(0x4d41801fU, &r); /* no invented S lane or adjacent structure alias */
    r.x[0] = UINT64_C(0xff00000000010000);
    r.x[1] = UINT64_C(0x1000000000000000);
    d = decode(0x4cc17000U, &r); /* ld1 {v0.16b},[x0],x1 */
    CHECK(d.address == r.x[0] && d.wb == r.x[0] + r.x[1]);
    uro_load_commit_gpr(&d, bytes, r.x, &r.sp, &r.pc);
    CHECK(r.x[0] == UINT64_C(0x0f00000000010000));
    r = regs();

    /* Deterministic broad decoder fuzzing: untouched output on reject; every
     * accepted plan fits bounded snapshots/register files and can be committed
     * under ASan/UBSan. Native differential tests are the semantic oracle. */
    {
        uint32_t seed = 0x731a928bU;
        unsigned accepted = 0;
        for (unsigned i = 0; i < 1000000; ++i) {
            struct uro_load saved;
            r = regs();
            seed ^= seed << 13; seed ^= seed >> 17; seed ^= seed << 5;
            memset(&d, 0x5a, sizeof(d)); saved = d;
            if (uro_decode(seed, &r, &d)) { CHECK(!memcmp(&d, &saved, sizeof(d))); continue; }
            ++accepted;
            CHECK(d.total > 0 && d.total <= 64 && d.count >= 1 && d.count <= 4);
            CHECK(d.rn < 32 && d.rt < 32 && d.rt2 < 32);
            if (d.vector) {
                CHECK(d.size <= 16);
                if (d.multi || d.lane || d.replicate) {
                    CHECK(d.esize && d.esize <= 8 && d.selem && d.selem <= 4);
                    for (unsigned j = 0; j < d.count; ++j) CHECK(d.dst[j] < 32);
                    if (d.lane) CHECK(d.lane - 1U + d.esize <= 16);
                }
                memset(v, 0xa5, sizeof(v));
                uro_load_commit_vector(&d, bytes, v);
            } else CHECK(d.size <= 8 && d.count <= 2);
            uro_load_commit_gpr(&d, bytes, r.x, &r.sp, &r.pc);
            CHECK(r.pc == 0x80004 && r.pstate == 0xa0000000U);
        }
        printf("PASS load checks=%lu fuzz=1000000 accepted=%u descriptor=%zu\n", checks, accepted, sizeof(d));
    }
    return 0;
}
