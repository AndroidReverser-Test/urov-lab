/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef URO_LAB_DECODE_H
#define URO_LAB_DECODE_H

#ifdef __KERNEL__
#include <linux/types.h>
#else
#include <stdint.h>
#endif

struct uro_regs {
    uint64_t x[31];
    uint64_t sp;
    uint64_t pc;
    uint64_t pstate;
};

enum uro_load_feature {
    URO_LOAD_BASE,
    URO_LOAD_RCPC,
    URO_LOAD_RCPC2,
    URO_LOAD_RCPC3,
    URO_LOAD_LOR,
};

struct uro_load {
    uint64_t address;
    uint64_t wb;
    uint64_t total;
    /* Internal plan, not UAPI. Byte fields keep the hot descriptor small. */
    uint8_t size, count, rt, rt2, dest_bits, sign_extend, writeback, rn;
    /* 1 for a SIMD&FP register load.  rt/rt2 then name V registers 0..31 and
     * there is no sign extension or W-register truncation; a scalar load
     * (size < 16) zeroes the remaining bytes of the destination V register.
     * Only the generic GPR emulator in emulate.c rejects this class; the
     * urov-z target-page backend commits it through the task's FPSIMD state. */
    uint8_t vector;
    /* LD1/LD2/LD3/LD4 (multiple structures).  nregs is the repeat count
     * (1..4, only LD1 uses more than one), selem the number of interleaved
     * structures (1..4), esize the element width in bytes, elements the
     * number of elements per register and dst[] the concrete destination
     * V registers in (repeat, structure) order. Single-structure lane and
     * replicate loads reuse these fields; ordinary loads leave them zero. */
    uint8_t multi, nregs, selem, esize, elements;
    uint8_t dst[4];
    /* Single-structure loads: lane is byte offset + 1 (zero means no lane
     * insertion); replicate broadcasts esize bytes to size bytes per V reg.
     * These read count * esize bytes, NOT count * size. Lane loads preserve
     * every other byte of the 128-bit register, including its high half. */
    uint8_t lane, replicate;
    /* Load-exclusive forms read like any other load but additionally create a
     * reservation on `address`.  1 is LDXR/LDAXR (one element of `size`
     * bytes), 2 is LDXP/LDAXP (`count` is two and the reservation covers
     * size * 2 bytes).  The urov-z PAGE_AP backend needs this to reproduce the
     * reservation a trapped read would otherwise have left behind. */
    uint8_t excl, acquire;
    /* Optional ISA requirement for ahead-of-PC/window emulation. A genuine
     * data abort already proves the faulting instruction is implemented. */
    uint8_t feature;
};

/* Decode only: no memory access or architectural register changes.
 * Return 0 on success, -1 on unsupported/invalid encoding or address overflow.
 * Failure leaves *out unchanged. size is bytes per element; count is the
 * number of loaded destination registers (1..4 for the multiple-structure
 * forms, 1 or 2 otherwise).  rn==31 means SP; rt/rt2==31 means discard for
 * GPR loads, while a SIMD&FP load always names a real V register.
 * address/wb preserve top-byte tags; post-index writeback is modulo 2^64.
 * Caller must validate mappings, tags, complete access range, CPU-dependent
 * ordered-load alignment and fault identity (see load_address.h).
 * load_exec.h provides the shared GPR/SIMD commit. The OS backend additionally
 * implements acquire ordering, exclusive monitors and FPSIMD publication.
 */
int uro_decode(uint32_t insn, const struct uro_regs *regs, struct uro_load *out);

/* Same decoder, borrowing the native register array. No frame copy, aliasing
 * cast, allocation, instruction cache, or state mutation. EL0 A64 semantics;
 * the caller owns CPU-feature, mapping, endian and FPSIMD/SVE checks. */
int uro_decode_load(uint32_t insn, const uint64_t x[31], uint64_t sp,
                    uint64_t pc, struct uro_load *out);

/* Store counterpart used by the PAGE_AP write handoff.  Every accepted
 * instruction writes one contiguous range, split into `count` equal-sized
 * segments, each taken from one register (rt[i]) or one V register when
 * `vector` is set.  `zva` marks DC ZVA, which writes a runtime-sized block and reads
 * only the address register.  Decode only: no mapping check and no access. */
struct uro_store {
    uint64_t address;
    unsigned size;
    unsigned count;
    unsigned rt[4];
    unsigned vector;
    unsigned zva;
    unsigned writeback;
    unsigned rn;
    uint64_t wb;
    uint64_t total;
};

/* Return 0 on a supported store, -1 on a load or an unsupported encoding. */
int uro_decode_store(uint32_t insn, const struct uro_regs *regs,
                     struct uro_store *out);

/* Separate decoder: requires the running CPU's DCZID_EL0, honors DZP and
 * alignment, and may return up to 2048 bytes. No assumed cache block size. */
int uro_decode_zva(uint32_t insn, const struct uro_regs *regs, uint64_t dczid,
                    struct uro_store *out);

/* LSE atomic read-modify-write (LDADD/LDCLR/LDEOR/LDSET/LDSMAX/LDSMIN/
 * LDUMAX/LDUMIN, SWP, CAS/CASP), including the no-return ST* forms.  The
 * PAGE_AP write handler executes the same operation on the image/live page.
 * `size` is the number of bytes per register (1, 2, 4 or 8); `count` is 2
 * for CASP only.  `rs`/`rs2` are the source (or CAS expected) registers and
 * `rt`/`rt2` the old-value (or CAS desired) registers.  `return_old` is clear
 * for the ST* forms, which write without a result register. */
enum uro_atomic_op {
    URO_ATOMIC_ADD,
    URO_ATOMIC_CLR,
    URO_ATOMIC_EOR,
    URO_ATOMIC_SET,
    URO_ATOMIC_SMAX,
    URO_ATOMIC_SMIN,
    URO_ATOMIC_UMAX,
    URO_ATOMIC_UMIN,
    URO_ATOMIC_SWP,
    URO_ATOMIC_CAS,
};

struct uro_atomic {
    uint64_t address;
    unsigned size;
    unsigned count;
    unsigned op;
    unsigned rs;
    unsigned rs2;
    unsigned rt;
    unsigned rt2;
    unsigned return_old;
    unsigned acquire;
    unsigned release;
    uint64_t total;
};

/* Return 0 on a supported atomic RMW, -1 otherwise. */
int uro_decode_atomic(uint32_t insn, const struct uro_regs *regs,
                      struct uro_atomic *out);

#endif
