/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef URO_LOAD_ADDRESS_H
#define URO_LOAD_ADDRESS_H
#include "decode.h"

/* Translate an EL0 data address, never an architectural register value.
 * TBI only removes bits 63:56; invalid bits 55:VA_BITS remain invalid. Do not
 * turn MTE-checked tagged accesses into unchecked kernel copies. Control ABI
 * pointers and instruction PCs deliberately keep their separate contracts. */
static inline int uro_load_address(uint64_t address, uint64_t bytes,
                                    uint64_t minimum, uint64_t limit,
                                    uint64_t tcr, uint64_t sctlr, uint64_t *out)
{
    if (address >> 56) {
        if (!(tcr & (UINT64_C(1) << 37)) || ((sctlr >> 38) & 3U)) return -1;
        address &= UINT64_C(0x00ffffffffffffff);
    }
    if (!bytes || address < minimum || address >= limit || bytes > limit - address)
        return -1;
    *out = address;
    return 0;
}

/* AccType_ORDERED alignment for one destination's memory element. LDIAPP
 * checks each register separately; LDAP1 checks its eight-byte lane. LSE2
 * permits an unaligned element contained in one 16-byte block; nAA lifts
 * that restriction, while SCTLR.A still requires natural alignment. */
static inline int uro_load_ordered_aligned(uint64_t address, unsigned bytes,
                                            uint64_t mmfr2, uint64_t sctlr)
{
    if (!(address & (bytes - 1U))) return 1;
    if ((sctlr & 2U) || ((mmfr2 >> 32) & 15U) < 1U) return 0;
    return (sctlr & (UINT64_C(1) << 6)) || (address & 15U) + bytes <= 16U;
}

static inline int uro_load_ordered_plan_aligned(const struct uro_load *d,
                                                 uint64_t mmfr2, uint64_t sctlr)
{
    unsigned bytes = (unsigned)d->total / d->count;
    for (unsigned i = 0; i < d->count; ++i)
        if (!uro_load_ordered_aligned(d->address + i * bytes, bytes, mmfr2, sctlr))
            return 0;
    return 1;
}
#endif
