/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef UROV_Z_MM_INDEX_H
#define UROV_Z_MM_INDEX_H

#include <stdint.h>

/* Session-local identity set: keys are appended by one serialized writer and
 * retained until all readers have left the session. A retired child's mm stays
 * in this set. Zero is reserved for an empty slot; no tombstones are needed.
 *
 * The caller zeroes a capacity-element uintptr_t array before publication.
 * capacity must be a power of two and should be at least twice the maximum
 * number of keys. Neither table nor capacity may change under active readers.
 * Returning false for a concurrently inserted key is allowed until publication
 * is observed; an acquired, nonzero slot never changes during the session. */
static inline uint32_t uz_mm_index_hash(uintptr_t key)
{
    uint64_t value = (uint64_t)key;
    /* Mix high address bits too: mm pointers need not distribute low bits. */
    value ^= value >> 30;
    value *= UINT64_C(0xbf58476d1ce4e5b9);
    value ^= value >> 27;
    value *= UINT64_C(0x94d049bb133111eb);
    value ^= value >> 31;
    return (uint32_t)value;
}

static inline int uz_mm_index_find(const uintptr_t *table, uint32_t capacity,
                                    uintptr_t key)
{
    uint32_t slot, probes;
    if (!key || !table || !capacity) return 0;
    slot = uz_mm_index_hash(key) & (capacity - 1U);
    for (probes = 0; probes < capacity; ++probes) {
        uintptr_t found = __atomic_load_n(&table[slot], __ATOMIC_ACQUIRE);
        if (found == key) return 1;
        if (!found) return 0;
        slot = (slot + 1U) & (capacity - 1U);
    }
    return 0;
}

/* 1: inserted or already present; 0: null/zero input or table full.
 * A single writer publishes the identity after its associated slot metadata.
 * Concurrent readers use the matching acquire load above. */
static inline int uz_mm_index_insert(uintptr_t *table, uint32_t capacity,
                                      uintptr_t key)
{
    uint32_t slot, probes;
    if (!key || !table || !capacity) return 0;
    slot = uz_mm_index_hash(key) & (capacity - 1U);
    for (probes = 0; probes < capacity; ++probes) {
        uintptr_t found = __atomic_load_n(&table[slot], __ATOMIC_RELAXED);
        if (found == key) return 1;
        if (!found) {
            __atomic_store_n(&table[slot], key, __ATOMIC_RELEASE);
            return 1;
        }
        slot = (slot + 1U) & (capacity - 1U);
    }
    return 0;
}

#endif
