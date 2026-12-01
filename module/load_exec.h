/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef URO_LOAD_EXEC_H
#define URO_LOAD_EXEC_H
#include "decode.h"

/* A decoded optional instruction must not bypass its native SIGILL when a
 * LL/SC window models it before the CPU reaches it. These are unsigned ID
 * fields: ID_AA64ISAR1_EL1.LRCPC[23:20], ID_AA64MMFR1_EL1.LO[19:16]. */
static inline int uro_load_feature_supported(const struct uro_load *d,
                                               uint64_t isar1, uint64_t mmfr1)
{
    if (d->feature == URO_LOAD_BASE) return 1;
    if (d->feature == URO_LOAD_LOR) return ((mmfr1 >> 16) & 15U) >= 1U;
    if (d->feature <= URO_LOAD_RCPC3)
        return ((isar1 >> 20) & 15U) >= d->feature;
    return 0;
}

/* Apply only a successful uro_decode[_load] plan to a complete, stable byte
 * snapshot. These helpers cannot fail or touch user memory. The backend must
 * finish range/FAR/feature checks and FPSIMD snapshot before calling them.
 * Explicit constant-size builtins are alignment/alias safe and compile to
 * scalar word accesses even in the freestanding -mgeneral-regs-only build. */
static inline void uro_load_copy(void *dst, const void *src, unsigned size)
{
    switch (size) {
    case 1: __builtin_memcpy(dst, src, 1); break;
    case 2: __builtin_memcpy(dst, src, 2); break;
    case 4: __builtin_memcpy(dst, src, 4); break;
    case 8: __builtin_memcpy(dst, src, 8); break;
    case 16: __builtin_memcpy(dst, src, 16); break;
    }
}

static inline uint64_t uro_load_value(const uint8_t *bytes, unsigned size,
                                      unsigned sign, unsigned bits)
{
    uint64_t value = 0;
    switch (size) {
    case 1: value = bytes[0]; break;
    case 2: {
        uint16_t v;
        __builtin_memcpy(&v, bytes, 2);
#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
        v = __builtin_bswap16(v);
#endif
        value = v;
        break;
    }
    case 4: {
        uint32_t v;
        __builtin_memcpy(&v, bytes, 4);
#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
        v = __builtin_bswap32(v);
#endif
        value = v;
        break;
    }
    case 8:
        __builtin_memcpy(&value, bytes, 8);
#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
        value = __builtin_bswap64(value);
#endif
        break;
    }
    if (sign && size < 8U) {
        uint64_t high = (uint64_t)1 << (size * 8U - 1U);
        value = (value ^ high) - high;
    }
    return bits == 32U ? (uint32_t)value : value;
}

/* The only GPR/writeback/PC commit path, shared with the legacy view emulator
 * and LL/SC window model. Unrelated registers and PSTATE are never rewritten. */
static inline void uro_load_commit_gpr(const struct uro_load *d,
                                        const uint8_t *bytes, uint64_t x[31],
                                        uint64_t *sp, uint64_t *pc)
{
    if (!d->vector) {
        uint64_t first = uro_load_value(bytes, d->size, d->sign_extend, d->dest_bits);
        uint64_t second = d->count == 2U ?
            uro_load_value(bytes + d->size, d->size, d->sign_extend, d->dest_bits) : 0;
        if (d->rt != 31U) x[d->rt] = first;
        if (d->count == 2U && d->rt2 != 31U) x[d->rt2] = second;
    }
    if (d->writeback) {
        if (d->rn == 31U) *sp = d->wb;
        else x[d->rn] = d->wb;
    }
    *pc += 4U;
}

/* A private FPSIMD image: the caller publishes it only after this completes.
 * FPSR/FPCR and untouched vector registers retain their original values. */
static inline void uro_load_commit_vector(const struct uro_load *d,
                                           const uint8_t *bytes, uint8_t v[32][16])
{
    unsigned i, e;
    for (i = 0; i < d->count; ++i) {
        unsigned rt = (d->multi || d->lane || d->replicate) ?
                      d->dst[i] : (i ? d->rt2 : d->rt);
        uint8_t *dst = v[rt];
        if (d->lane) {
            uro_load_copy(dst + d->lane - 1U, bytes + i * d->esize, d->esize);
            continue;
        }
        /* This also implements the architectural upper-half clearing for
         * B/H/S/D, 64-bit LD1..4 and 64-bit LD1R..4R destinations. */
        if (d->size < 16U) __builtin_memset(dst, 0, 16);
        if (d->replicate) {
            for (e = 0; e < d->size; e += d->esize)
                uro_load_copy(dst + e, bytes + i * d->esize, d->esize);
        } else if (d->multi && d->selem > 1U) {
            for (e = 0; e < d->elements; ++e)
                uro_load_copy(dst + e * d->esize,
                              bytes + (e * d->selem + i) * d->esize, d->esize);
        } else {
            /* Scalar/pair SIMD and contiguous LD1 (1..4 registers). */
            uro_load_copy(dst, bytes + i * d->size, d->size);
        }
    }
}
#endif
