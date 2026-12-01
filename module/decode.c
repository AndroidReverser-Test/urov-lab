/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "decode.h"

#define URO_U64_MAX (~(uint64_t)0)

static int add_magnitude(uint64_t base, uint64_t magnitude, int negative,
                         uint64_t *result)
{
    if (negative) {
        if (base < magnitude)
            return -1;
        *result = base - magnitude;
    } else {
        if (magnitude > URO_U64_MAX - base)
            return -1;
        *result = base + magnitude;
    }
    return 0;
}

/* Two's-complement displacement, without signed shifts or signed overflow. */
static int add_immediate(uint64_t base, unsigned field, unsigned bits,
                         unsigned scale, uint64_t *result)
{
    unsigned sign = 1U << (bits - 1);
    unsigned mask = (1U << bits) - 1U;
    int negative = (field & sign) != 0;
    uint64_t magnitude = negative ? ((~field + 1U) & mask) : field;
    return add_magnitude(base, magnitude << scale, negative, result);
}

static int load_base(const uint64_t *x, uint64_t sp, unsigned rn, uint64_t *base)
{
    *base = rn == 31 ? sp : x[rn];
    /* CheckSPAlignment tests SP itself, not the effective address. */
    return rn == 31 && (*base & 15U) ? -1 : 0;
}

static int base_value(const struct uro_regs *regs, unsigned rn, uint64_t *base)
{
    return load_base(regs->x, regs->sp, rn, base);
}

static int single_type(uint32_t insn, struct uro_load *load)
{
    unsigned size_log2 = insn >> 30;
    unsigned opc = (insn >> 22) & 3U;
    load->size = 1U << size_log2;
    load->count = 1;
    if (opc == 1) {
        load->dest_bits = size_log2 == 3 ? 64 : 32;
        return 0;
    }
    if (opc == 2 && size_log2 < 3) {
        load->sign_extend = 1;
        load->dest_bits = 64;
        return 0;
    }
    if (opc == 3 && size_log2 < 2) {
        load->sign_extend = 1;
        load->dest_bits = 32;
        return 0;
    }
    return -1; /* Stores, prefetches, and reserved size/opc combinations. */
}

static inline __attribute__((always_inline)) int load_register_offset(uint32_t insn, const uint64_t *x,
                            uint64_t base, unsigned shift, uint64_t *address)
{
    unsigned rm = (insn >> 16) & 31U;
    unsigned option = (insn >> 13) & 7U;
    uint64_t value = rm == 31 ? 0 : x[rm];
    uint64_t magnitude;
    int negative = 0;
    switch (option) {
    case 2: /* UXTW */
        value &= 0xffffffffU;
        break;
    case 6: /* SXTW */
        value &= 0xffffffffU;
        negative = (value & 0x80000000U) != 0;
        if (negative)
            value = ((~value) + 1U) & 0xffffffffU;
        break;
    case 3: /* LSL/UXTX and SXTX have identical 64-bit offset bits. */
    case 7: /* Interpret a negative two's-complement offset before scaling. */
        negative = (value >> 63) != 0;
        if (negative)
            value = (~value) + 1U;
        break;
    default:
        return -1;
    }
    magnitude = value;
    if (magnitude > (URO_U64_MAX >> shift))
        return -1;
    return add_magnitude(base, magnitude << shift, negative, address);
}

static int register_offset(uint32_t insn, const struct uro_regs *regs,
                            uint64_t base, unsigned shift, uint64_t *address)
{
    return load_register_offset(insn, regs->x, base, shift, address);
}

/* Shared by SIMD and GPR immediate/register loads. */
static inline __attribute__((always_inline)) int load_single_type(uint32_t insn, struct uro_load *d, unsigned *scale)
{
    unsigned opc = (insn >> 22) & 3U;
    *scale = insn >> 30;
    d->count = 1;
    if (!d->vector) return single_type(insn, d);
    if (!(opc & 1U) || ((opc & 2U) && *scale)) return -1;
    if (opc & 2U) *scale = 4;
    d->size = 1U << *scale;
    d->dest_bits = d->size * 8U;
    return 0;
}

static inline __attribute__((always_inline)) int load_index(uint64_t base, unsigned field, unsigned bits,
                       unsigned scale, unsigned mode, struct uro_load *d)
{
    uint64_t offset_address;
    d->writeback = mode == 1U || mode == 3U;
    if (d->writeback && !d->vector && d->rn != 31U &&
        (d->rn == d->rt || (d->count == 2U && d->rn == d->rt2))) return -1;
    if (mode == 1U) {
        uint64_t sign = (uint64_t)1 << (bits - 1U);
        /* Post-index writeback is modulo register arithmetic, not a second
         * memory access. It may legitimately produce an unmapped pointer. */
        d->address = base;
        d->wb = base + ((((uint64_t)field ^ sign) - sign) << scale);
        return 0;
    }
    if (add_immediate(base, field, bits, scale, &offset_address)) return -1;
    d->address = mode == 1U ? base : offset_address;
    if (d->writeback) d->wb = offset_address;
    return 0;
}

/* All AdvSIMD structures share base/post-index calculation. Rm==Rn is legal:
 * both operands are sampled before writeback (including a negative offset).
 * Unlike GPR writeback, a V destination never aliases the base. */
static int structure_address(uint32_t insn, const uint64_t *x, uint64_t sp,
                              struct uro_load *d)
{
    unsigned rm = (insn >> 16) & 31U, post = (insn >> 23) & 1U;
    uint64_t offset;
    if ((!post && rm) || load_base(x, sp, d->rn, &d->address)) return -1;
    if (post) {
        offset = rm == 31U ? d->total : x[rm];
        d->wb = d->address + offset;
        d->writeback = 1;
    }
    return 0;
}

static inline __attribute__((always_inline)) int load_structure(uint32_t insn, const uint64_t *x, uint64_t sp,
                           struct uro_load *d)
{
    unsigned q = (insn >> 30) & 1U, sz = (insn >> 10) & 3U;
    unsigned op = (insn >> 12) & 15U, scale = sz;
    if (!(insn & (1U << 22))) return -1;
    d->vector = 1;
    d->size = 8U << q;
    d->nregs = 1;
    if (!(insn & (1U << 24))) {
        if (insn & (1U << 21)) return -1;
        switch (op) {
        case 0x2: d->nregs = 4; d->selem = 1; break;
        case 0x6: d->nregs = 3; d->selem = 1; break;
        case 0xa: d->nregs = 2; d->selem = 1; break;
        case 0x7: d->selem = 1; break;
        case 0x8: d->selem = 2; break;
        case 0x4: d->selem = 3; break;
        case 0x0: d->selem = 4; break;
        default: return -1;
        }
        if (sz == 3U && !q && d->selem > 1U) return -1;
        d->multi = 1;
        d->esize = 1U << sz;
        d->count = d->nregs * d->selem;
        d->total = d->count * d->size;
    } else {
        unsigned s = (insn >> 12) & 1U;
        unsigned index = (q << 3) | (s << 2) | sz;
        scale = (insn >> 14) & 3U;
        d->selem = (((insn >> 13) & 1U) << 1) + ((insn >> 21) & 1U) + 1U;
        d->count = d->selem;
        if (scale == 3U) {
            if (s) return -1;
            d->replicate = 1;
            scale = sz;
        } else {
            if (scale == 1U && (sz & 1U)) return -1;
            if (scale == 2U) {
                if (sz & 2U) return -1;
                if (sz & 1U) {
                    if (s) return -1;
                    scale = 3U;
                }
            }
            index >>= scale;
            d->lane = (index << scale) + 1U;
            d->size = 16; /* lane insertion preserves the whole V register */
        }
        d->esize = 1U << scale;
        d->total = d->count * d->esize;
    }
    d->elements = d->size >> scale;
    d->dest_bits = d->size * 8U;
    /* Fixed slots keep the plan in scalar temporaries. A variable-index store
     * here forces the whole descriptor onto the stack in the kernel build. */
    d->dst[0] = d->rt;
    d->dst[1] = d->count > 1U ? (d->rt + 1U) & 31U : 0;
    d->dst[2] = d->count > 2U ? (d->rt + 2U) & 31U : 0;
    d->dst[3] = d->count > 3U ? (d->rt + 3U) & 31U : 0;
    return structure_address(insn, x, sp, d);
}

int uro_decode_load(uint32_t insn, const uint64_t x[31], uint64_t sp,
                    uint64_t pc, struct uro_load *out)
{
    struct uro_load d = {0};
    uint64_t base;
    unsigned group = (insn >> 24) & 0x3fU;
    unsigned mode, opc, scale;
    if (!x || !out || (pc & 3U)) return -1;
    d.rt = insn & 31U;
    d.rt2 = 31;
    d.rn = (insn >> 5) & 31U;
    d.vector = (insn >> 26) & 1U;

    /* Group by addressing family without an indirect branch in the hot path. */
    if ((group & ~5U) == 0x38U) {
        /* LDAPR shares the register-offset major group with LDR. */
        if ((insn & 0x3ffffc00U) == 0x38bfc000U) {
            d.feature = URO_LOAD_RCPC;
            d.size = 1U << (insn >> 30);
            d.count = 1;
            d.dest_bits = d.size == 8 ? 64 : 32;
            d.acquire = 1;
            if (load_base(x, sp, d.rn, &d.address)) return -1;
        } else {
            if (load_single_type(insn, &d, &scale) || load_base(x, sp, d.rn, &base)) return -1;
            if (insn & (1U << 24)) {
                if (add_magnitude(base, (uint64_t)((insn >> 10) & 4095U) << scale,
                                  0, &d.address)) return -1;
            } else if (insn & (1U << 21)) {
                if ((insn & 0xc00U) != 0x800U ||
                    load_register_offset(insn, x, base,
                                         (insn & 0x1000U) ? scale : 0U, &d.address)) return -1;
            } else {
                mode = (insn >> 10) & 3U;
                /* LDTR[B/H/SB/SH/SW] is ordinary unscaled access at EL0.
                 * SIMD mode 10 is unallocated, NOT a vector LDTR alias. */
                if (d.vector && mode == 2U) return -1;
                if (load_index(base, (insn >> 12) & 511U, 9, 0, mode, &d)) return -1;
            }
        }
    } else if ((group & ~4U) == 0x18U) { /* GPR/SIMD literal */
        opc = insn >> 30;
        if (opc == 3U) return -1;
        d.count = 1;
        d.rn = 31;
        d.size = d.vector ? (4U << opc) : (opc == 1U ? 8U : 4U);
        d.dest_bits = d.vector ? d.size * 8U : (opc == 0U ? 32U : 64U);
        d.sign_extend = !d.vector && opc == 2U;
        if (add_immediate(pc, (insn >> 5) & 0x7ffffU, 19, 2, &d.address)) return -1;
    } else if ((group & ~5U) == 0x28U) { /* LDP/LDNP/LDPSW */
        opc = insn >> 30;
        mode = (insn >> 23) & 3U;
        if (!(insn & (1U << 22)) || opc == 3U ||
            (!d.vector && opc == 1U && mode == 0U)) return -1;
        scale = d.vector ? 2U + opc : (opc == 2U ? 3U : 2U);
        d.size = 1U << scale;
        d.count = 2;
        d.rt2 = (insn >> 10) & 31U;
        d.dest_bits = d.vector ? d.size * 8U : (opc == 0U ? 32U : 64U);
        d.sign_extend = !d.vector && opc == 1U;
        if (d.rt == d.rt2 || load_base(x, sp, d.rn, &base) ||
            load_index(base, (insn >> 15) & 127U, 7, scale, mode, &d)) return -1;
    } else if (group == 0x08U) { /* Exclusive loads and LDAR/LDLAR */
        if ((insn & 0x3fff7c00U) == 0x085f7c00U) {
            d.excl = 1;
            d.count = 1;
            d.acquire = (insn >> 15) & 1U;
        } else if ((insn & 0xbfff0000U) == 0x887f0000U) {
            d.excl = 2;
            d.count = 2;
            d.rt2 = (insn >> 10) & 31U;
            if (d.rt == d.rt2) return -1;
            d.acquire = (insn >> 15) & 1U;
        } else if ((insn & 0x3fff7c00U) == 0x08df7c00U) {
            d.count = 1;
            d.acquire = 1; /* a full acquire also satisfies LDLAR */
            if (!(insn & (1U << 15))) d.feature = URO_LOAD_LOR;
        } else return -1;
        d.size = 1U << (insn >> 30);
        d.dest_bits = d.size == 8U ? 64U : 32U;
        if (load_base(x, sp, d.rn, &d.address)) return -1;
    } else if ((group & ~4U) == 0x19U) {
        d.feature = URO_LOAD_RCPC3;
        if (d.vector) { /* FEAT_LRCPC3 LDAPUR B/H/S/D/Q */
            if ((insn & 0x3f200c00U) != 0x1d000800U ||
                load_single_type(insn, &d, &scale) || load_base(x, sp, d.rn, &base) ||
                add_immediate(base, (insn >> 12) & 511U, 9, 0, &d.address)) return -1;
        } else if ((insn & 0xbffffc00U) == 0x99c00800U) {
            /* FEAT_LRCPC3 LDAPR W/X, [Rn], #4/#8 */
            d.size = 1U << (insn >> 30);
            d.count = 1;
            d.dest_bits = d.size * 8U;
            if (load_base(x, sp, d.rn, &base) ||
                load_index(base, d.size, 9, 0, 1, &d)) return -1;
        } else if ((insn & 0xbfe0ec00U) == 0x99400800U) {
            /* FEAT_LRCPC3 LDIAPP; Rt2 is bits 20:16, bit 12 suppresses WB. */
            d.size = 1U << (insn >> 30);
            d.count = 2;
            d.rt2 = (insn >> 16) & 31U;
            d.dest_bits = d.size * 8U;
            if (d.rt == d.rt2 || load_base(x, sp, d.rn, &base) ||
                load_index(base, (insn & 0x1000U) ? 0U : d.size * 2U,
                           9, 0, (insn & 0x1000U) ? 0U : 1U, &d)) return -1;
        } else { /* FEAT_LRCPC2 LDAPUR[B/H/SB/SH/SW] */
            d.feature = URO_LOAD_RCPC2;
            if ((insn & 0x3f200c00U) != 0x19000000U || single_type(insn, &d) ||
                load_base(x, sp, d.rn, &base) ||
                add_immediate(base, (insn >> 12) & 511U, 9, 0, &d.address)) return -1;
        }
        d.acquire = 1;
    } else if ((group & ~1U) == 0x0cU) {
        if ((insn & 0xbffffc00U) == 0x0d418400U) {
            /* FEAT_LRCPC3 LDAP1 {Vt.D}[0/1]. Other Rm!=0 no-index
             * structure encodings stay unallocated. */
            d.size = 16;
            d.count = d.nregs = d.selem = 1;
            d.esize = d.total = 8;
            d.elements = 2;
            d.lane = ((insn >> 27) & 8U) + 1U;
            d.dst[0] = d.rt;
            d.dest_bits = 128;
            d.acquire = 1;
            d.feature = URO_LOAD_RCPC3;
            if (load_base(x, sp, d.rn, &d.address)) return -1;
        } else if ((insn >> 31) || load_structure(insn, x, sp, &d)) return -1;
    } else return -1;
    if (!d.total) d.total = (uint64_t)d.size * d.count;
    if (!d.total || d.total > 64U || d.total - 1U > URO_U64_MAX - d.address) return -1;
    /* Exclusive alignment is independent of CPU features. Ordered alignment
     * depends on FEAT_LSE2 and SCTLR.nAA; the OS backend validates it. */
    if (d.excl && (d.address & (d.total - 1U))) return -1;
    *out = d;
    return 0;
}

int uro_decode(uint32_t insn, const struct uro_regs *regs, struct uro_load *out)
{
    return regs ? uro_decode_load(insn, regs->x, regs->sp, regs->pc, out) : -1;
}

/* --------------------------------------------------------------- stores */

/* SIMD&FP element width for the store forms.  opc[0] is the load bit, so a
 * store has opc 00 (size 1/2/4/8 bytes) or 10 (128-bit, size_log2 == 0).
 * scale is the log2 of the access size used by the imm12/S fields. */
static int simd_store_size(uint32_t insn, unsigned *size, unsigned *scale)
{
    unsigned size_log2 = insn >> 30;
    unsigned opc = (insn >> 22) & 3U;

    if (opc & 1U)
        return -1;
    if (opc & 2U) {
        if (size_log2 != 0)
            return -1;
        *size = 16;
        *scale = 4;
    } else {
        *size = 1U << size_log2;
        *scale = size_log2;
    }
    return 0;
}

/* ST1/ST2/ST3/ST4 multiple structures.  The layout is the load table with
 * bit 22 cleared: one contiguous datasize-sized segment per V register. */
static int store_multi(uint32_t insn, const struct uro_regs *regs,
                       struct uro_store *store)
{
    unsigned q = (insn >> 30) & 1U;
    unsigned post = (insn >> 23) & 1U;
    unsigned rm = (insn >> 16) & 31U;
    unsigned opcode = (insn >> 12) & 15U;
    unsigned size_log2 = (insn >> 10) & 3U;
    unsigned rn = (insn >> 5) & 31U;
    unsigned datasize, esize, rpt, selem, total;
    unsigned r, s;
    uint64_t base, offset, wb;

    if ((insn & (1U << 22)) || (insn & (1U << 21)))
        return -1; /* Load or architecturally unallocated. */
    if (!post && rm != 0)
        return -1;
    switch (opcode) {
    case 0x2: rpt = 4; selem = 1; break; /* ST1, four registers */
    case 0x6: rpt = 3; selem = 1; break; /* ST1, three registers */
    case 0xa: rpt = 2; selem = 1; break; /* ST1, two registers */
    case 0x7: rpt = 1; selem = 1; break; /* ST1, one register */
    case 0x8: rpt = 1; selem = 2; break; /* ST2 */
    case 0x4: rpt = 1; selem = 3; break; /* ST3 */
    case 0x0: rpt = 1; selem = 4; break; /* ST4 */
    default: return -1;
    }
    datasize = 8U << q;
    esize = 1U << size_log2;
    if (size_log2 == 3U && q == 0U && selem > 1U)
        return -1;
    if (datasize / esize == 0)
        return -1;
    total = rpt * selem * datasize;
    if (!total || total > 64U)
        return -1;
    if (base_value(regs, rn, &base))
        return -1;
    if (post) {
        if (rm == 31U) {
            offset = total;
        } else {
            if (rm == rn && rn != 31U)
                return -1;
            offset = regs->x[rm];
        }
        if (add_magnitude(base, offset, 0, &wb))
            return -1;
        store->address = base;
        store->wb = wb;
        store->writeback = 1;
    } else {
        store->address = base;
        store->wb = 0;
        store->writeback = 0;
    }
    store->vector = 1;
    store->size = datasize;
    store->count = rpt * selem;
    store->rn = rn;
    store->total = total;
    for (r = 0; r < rpt; ++r)
        for (s = 0; s < selem; ++s)
            store->rt[r * selem + s] = ((insn & 31U) + r + s) & 31U;
    return 0;
}

int uro_decode_store(uint32_t insn, const struct uro_regs *regs,
                     struct uro_store *out)
{
    struct uro_store store = { 0 };
    uint64_t base;
    unsigned mode, opc, size_log2;

    if (!regs || !out)
        return -1;

    if ((insn & 0x3f000000U) == 0x39000000U) {
        /* GPR store, unsigned scaled imm12.  opc != 00 is a load/prefetch. */
        if (((insn >> 22) & 3U) != 0)
            return -1;
        size_log2 = insn >> 30;
        store.size = 1U << size_log2;
        store.count = 1;
        store.rt[0] = insn & 31U;
        store.rn = (insn >> 5) & 31U;
        if (base_value(regs, store.rn, &base) ||
            add_magnitude(base, (uint64_t)((insn >> 10) & 4095U) << size_log2, 0,
                          &store.address))
            return -1;
    } else if ((insn & 0x3f000000U) == 0x38000000U) {
        /* GPR store, unscaled/pre/post index or register offset. */
        if (((insn >> 22) & 3U) != 0)
            return -1;
        size_log2 = insn >> 30;
        store.size = 1U << size_log2;
        store.count = 1;
        store.rt[0] = insn & 31U;
        store.rn = (insn >> 5) & 31U;
        if (base_value(regs, store.rn, &base))
            return -1;
        if (insn & (1U << 21)) {
            if ((insn & 0x00000c00U) != 0x00000800U ||
                register_offset(insn, regs, base,
                                (insn & (1U << 12)) ? size_log2 : 0U,
                                &store.address))
                return -1;
        } else {
            mode = (insn >> 10) & 3U;
            if (mode == 2)
                return -1; /* STTR unprivileged family */
            store.writeback = mode != 0;
            if (store.writeback && store.rn != 31 && store.rn == store.rt[0])
                return -1;
            if (add_immediate(base, (insn >> 12) & 511U, 9, 0, &store.wb))
                return -1;
            store.address = mode == 1 ? base : store.wb;
            if (!store.writeback)
                store.wb = 0;
        }
    } else if ((insn & 0x3e000000U) == 0x28000000U) {
        /* GPR pair store.  opc 01 is LDPSW and 11 is reserved. */
        opc = insn >> 30;
        mode = (insn >> 23) & 3U;
        if ((insn & (1U << 22)) || opc == 1 || opc == 3)
            return -1;
        store.size = opc == 2 ? 8U : 4U;
        store.count = 2;
        store.rt[0] = insn & 31U;
        store.rt[1] = (insn >> 10) & 31U;
        store.rn = (insn >> 5) & 31U;
        store.writeback = mode == 1 || mode == 3;
        if ((store.writeback && store.rn != 31 &&
             (store.rn == store.rt[0] || store.rn == store.rt[1])) ||
            base_value(regs, store.rn, &base))
            return -1;
        if (add_immediate(base, (insn >> 15) & 127U, 7,
                          store.size == 8 ? 3 : 2, &store.wb))
            return -1;
        store.address = mode == 1 ? base : store.wb;
        if (!store.writeback)
            store.wb = 0;
    } else if ((insn & 0x3f000000U) == 0x3d000000U) {
        /* SIMD&FP store, unsigned imm12. */
        unsigned scale;

        store.vector = 1;
        store.count = 1;
        store.rt[0] = insn & 31U;
        store.rn = (insn >> 5) & 31U;
        if (simd_store_size(insn, &store.size, &scale) ||
            base_value(regs, store.rn, &base) ||
            add_magnitude(base, (uint64_t)((insn >> 10) & 4095U) << scale, 0,
                          &store.address))
            return -1;
    } else if ((insn & 0x3f000000U) == 0x3c000000U) {
        /* SIMD&FP store, unscaled/pre/post index or register offset. */
        unsigned scale;

        store.vector = 1;
        store.count = 1;
        store.rt[0] = insn & 31U;
        store.rn = (insn >> 5) & 31U;
        if (simd_store_size(insn, &store.size, &scale) ||
            base_value(regs, store.rn, &base))
            return -1;
        if (insn & (1U << 21)) {
            if ((insn & 0x00000c00U) != 0x00000800U ||
                register_offset(insn, regs, base,
                                (insn & (1U << 12)) ? scale : 0U,
                                &store.address))
                return -1;
        } else {
            mode = (insn >> 10) & 3U;
            if (mode == 2)
                return -1;
            store.writeback = mode != 0;
            if (add_immediate(base, (insn >> 12) & 511U, 9, 0, &store.wb))
                return -1;
            store.address = mode == 1 ? base : store.wb;
            if (!store.writeback)
                store.wb = 0;
        }
    } else if ((insn & 0x3e000000U) == 0x2c000000U) {
        /* SIMD&FP pair store. */
        opc = insn >> 30;
        mode = (insn >> 23) & 3U;
        if ((insn & (1U << 22)) || opc == 3)
            return -1;
        store.vector = 1;
        store.count = 2;
        store.size = opc == 2 ? 16U : (opc == 1 ? 8U : 4U);
        store.rt[0] = insn & 31U;
        store.rt[1] = (insn >> 10) & 31U;
        store.rn = (insn >> 5) & 31U;
        store.writeback = mode == 1 || mode == 3;
        if (base_value(regs, store.rn, &base))
            return -1;
        if (add_immediate(base, (insn >> 15) & 127U, 7,
                          store.size == 16 ? 4U : (store.size == 8 ? 3U : 2U),
                          &store.wb))
            return -1;
        store.address = mode == 1 ? base : store.wb;
        if (!store.writeback)
            store.wb = 0;
    } else if ((insn & 0xbf000000U) == 0x0c000000U) {
        if (store_multi(insn, regs, &store))
            return -1;
    } else {
        return -1;
    }

    if (!store.total)
        store.total = (uint64_t)store.size * store.count;
    if (!store.total || store.total > 64U ||
        store.total - 1U > URO_U64_MAX - store.address)
        return -1;
    *out = store;
    return 0;
}

/* DC ZVA is geometry-dependent and must not use the ordinary store decoder's
 * fixed 64-byte buffer contract. BS is log2(words), not log2(bytes), and Xt
 * may name any byte inside the naturally aligned block. The caller decides
 * whether it can emulate the returned size before making any memory access. */
int uro_decode_zva(uint32_t insn, const struct uro_regs *regs, uint64_t dczid,
                    struct uro_store *out)
{
    struct uro_store store = {0};
    unsigned rt = insn & 31U, bs = (unsigned)dczid & 15U;
    uint64_t address;

    if (!regs || !out || (insn & 0xffffffe0U) != 0xd50b7420U ||
        (dczid & ~(uint64_t)15) || bs > 9U)
        return -1;
    address = rt == 31U ? 0 : regs->x[rt];
    store.zva = 1;
    store.size = 4U << bs;
    store.count = 1;
    store.rt[0] = rt;
    store.total = store.size;
    store.address = address & ~((uint64_t)store.size - 1U);
    *out = store;
    return 0;
}

/* --------------------------------------------------------------- atomics */

/* A64 LSE atomics all use a single 64/128-bit naturally aligned access.  The
 * PAGE_AP handler cannot replay the instruction after the exception (the
 * local monitor and the exact RMW window are gone), so it decodes the
 * operation here and applies it to the image and live page itself. */
int uro_decode_atomic(uint32_t insn, const struct uro_regs *regs,
                      struct uro_atomic *out)
{
    struct uro_atomic a = { 0 };
    uint64_t base;

    if (!regs || !out) return -1;
    a.size = 1U << (insn >> 30);
    a.count = 1;
    a.rs = (insn >> 16) & 31U;
    a.rt = insn & 31U;
    a.rs2 = (a.rs + 1U) & 31U;
    a.rt2 = (a.rt + 1U) & 31U;

    if ((insn & 0x3fa07c00U) == 0x08a07c00U ||
        (insn & 0xbfa07c00U) == 0x08207c00U) {
        /* Bit 23 separates CAS from CASP. Pin it along with Rs/Rt2 fixed
         * fields so a rejected exclusive load cannot fall through as a CAS.
         * CAS uses acquire bit 22 and release bit 15 (not LSE's 23/22). */
        a.op = URO_ATOMIC_CAS;
        a.return_old = 1;
        a.acquire = (insn >> 22) & 1U;
        a.release = (insn >> 15) & 1U;
        if (!(insn & (1U << 23))) {
            /* CASP/CASPA/CASPL/CASPAL encode 0=W (4 bytes per half),
             * 1=X (8 bytes per half); the pair registers are consecutive. */
            unsigned enc = insn >> 30;

            a.size = enc ? 8U : 4U;
            a.count = 2;
            a.total = (uint64_t)a.size * 2U;
            if (a.rs == 31U || a.rt == 31U || (a.rs & 1U) || (a.rt & 1U))
                return -1;
        } else {
            a.total = a.size;
        }
    } else if ((insn & 0x3f20fc00U) == 0x38208000U) {
        /* SWP/SWPA/SWPL/SWPAL */
        a.op = URO_ATOMIC_SWP;
        a.return_old = 1;
        a.acquire = a.rt != 31U && ((insn >> 23) & 1U);
        a.release = (insn >> 22) & 1U;
        a.total = a.size;
    } else if ((insn & 0x3f208c00U) == 0x38200000U) {
        /* LDADD/LDCLR/LDEOR/LDSET/LDSMAX/LDSMIN/LDUMAX/LDUMIN and the
         * no-return ST* aliases (Rt == 31). Bit 15 must be zero. */
        a.op = (insn >> 12) & 7U;
        a.return_old = a.rt != 31U;
        a.acquire = a.rt != 31U && ((insn >> 23) & 1U);
        a.release = (insn >> 22) & 1U;
        a.total = a.size;
    } else {
        return -1;
    }

    if (a.total > 64U || base_value(regs, (insn >> 5) & 31U, &base))
        return -1;
    if (base & (a.total - 1U))
        return -1;
    if (a.total - 1U > URO_U64_MAX - base)
        return -1;
    a.address = base;
    *out = a;
    return 0;
}
