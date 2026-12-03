/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef UROV_Z_SHADOW_INDEX_H
#define UROV_Z_SHADOW_INDEX_H

#include <stdint.h>

/* A child has its own address ordering after mremap. Keys include the mm so
 * identical virtual addresses in different children cannot alias. Like the
 * owner index, published tables are immutable and reclaimed by reader epoch. */
struct uz_shadow_key { uintptr_t mm; uint64_t base; uint32_t slot; };
struct uz_shadow_index { uint32_t count; struct uz_shadow_key keys[]; };

static inline int uz_shadow_key_before(uintptr_t mm, uint64_t base,
                                        const struct uz_shadow_key *key)
{
    return mm < key->mm || (mm == key->mm && base < key->base);
}

static inline void uz_shadow_keys_sort(struct uz_shadow_key *keys, uint32_t count)
{
    uint32_t gap, i;
    /* Fork usually appends pages in address order. Avoid even the Shell-sort
     * passes for an already ordered run; mremap may still need the sort. */
    for (i = 1; i < count; ++i)
        if (uz_shadow_key_before(keys[i].mm, keys[i].base, &keys[i - 1])) break;
    if (i == count || count < 2) return;
    for (gap = count / 2; gap; gap /= 2) {
        for (i = gap; i < count; ++i) {
            uintptr_t mm = keys[i].mm;
            uint64_t base = keys[i].base;
            uint32_t slot = keys[i].slot, j = i;
            while (j >= gap && uz_shadow_key_before(mm, base, &keys[j - gap])) {
                keys[j].mm = keys[j - gap].mm;
                keys[j].base = keys[j - gap].base;
                keys[j].slot = keys[j - gap].slot;
                j -= gap;
            }
            keys[j].mm = mm;
            keys[j].base = base;
            keys[j].slot = slot;
        }
    }
}

static inline void uz_shadow_index_sort(struct uz_shadow_index *index)
{
    uz_shadow_keys_sort(index->keys, index->count);
}

/* Return the beginning/end of one mm's contiguous run, without forming
 * mm+1 (the upper bound must also work for UINTPTR_MAX). */
static inline uint32_t uz_shadow_index_mm_bound(const struct uz_shadow_index *index,
                                               uintptr_t mm, int after)
{
    uint32_t lo = 0, hi = index ? index->count : 0;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        uintptr_t key = index->keys[mid].mm;
        if (key < mm || (after && key == mm)) lo = mid + 1;
        else hi = mid;
    }
    return lo;
}

/* Only one mm changes under a control transaction. Copy the unchanged prefix,
 * let the caller append that mm's current live keys, then sort just this run
 * and copy the unchanged suffix. next and old are separate allocations; the
 * caller still publishes atomically and waits for readers before reuse. */
static inline uint32_t uz_shadow_index_begin_update(struct uz_shadow_index *next,
        const struct uz_shadow_index *old, uintptr_t mm)
{
    uint32_t first = uz_shadow_index_mm_bound(old, mm, 0), i;
    for (i = 0; i < first; ++i) next->keys[i] = old->keys[i];
    next->count = first;
    return first;
}

static inline void uz_shadow_index_finish_update(struct uz_shadow_index *next,
        const struct uz_shadow_index *old, uintptr_t mm, uint32_t first)
{
    uint32_t i = uz_shadow_index_mm_bound(old, mm, 1);
    uint32_t count = old ? old->count : 0;
    uz_shadow_keys_sort(next->keys + first, next->count - first);
    for (; i < count; ++i) next->keys[next->count++] = old->keys[i];
}

static inline uint32_t uz_shadow_index_find(const struct uz_shadow_index *index,
                                            uintptr_t mm, uint64_t base)
{
    uint32_t lo = 0, hi = index ? index->count : 0;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        const struct uz_shadow_key *key = &index->keys[mid];
        if (uz_shadow_key_before(mm, base, key)) hi = mid;
        else if (mm == key->mm && base == key->base) return key->slot;
        else lo = mid + 1;
    }
    return ~(uint32_t)0;
}

static inline struct uz_shadow_index *uz_shadow_index_publish(
        struct uz_shadow_index **published, struct uz_shadow_index *next)
{
    return __atomic_exchange_n(published, next, __ATOMIC_ACQ_REL);
}
#endif
