/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <assert.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include "../module/page_index.h"
#include "../module/shadow_index.h"
#include "../module/readers.h"

enum { COUNT = 33, CHILDREN = 4, ROUNDS = 10000 };
static uint64_t readers;
static struct uz_page_index *published;
static struct uz_shadow_index *child_published;
static unsigned stop, reads;

static void fill(struct uz_page_index *idx, unsigned generation)
{
    idx->count = COUNT;
    for (unsigned i = 0; i < COUNT; ++i) {
        idx->keys[i].base = ((uint64_t)generation << 32) + (COUNT - i) * 4096U;
        idx->keys[i].slot = i;
    }
    uz_index_sort(idx);
}
static void check(const struct uz_page_index *idx)
{
    uint64_t high = idx->keys[0].base & UINT64_C(0xffffffff00000000);
    assert(idx->count == COUNT);
    for (unsigned i = 0; i < COUNT; ++i) {
        assert(idx->keys[i].base == high + (i + 1U) * 4096U);
        assert(uz_index_find(idx, idx->keys[i].base) == COUNT - i - 1U);
    }
    assert(uz_index_find(idx, high) == UINT32_MAX);
    assert(uz_index_find(idx, high + (COUNT + 1U) * 4096U) == UINT32_MAX);
}
static void fill_children(struct uz_shadow_index *idx, unsigned generation)
{
    idx->count = COUNT * CHILDREN;
    for (unsigned i = 0; i < COUNT; ++i) {
        for (unsigned child = 0; child < CHILDREN; ++child) {
            struct uz_shadow_key *key = &idx->keys[i * CHILDREN + child];
            key->mm = (CHILDREN - child) * 4096U;
            key->base = ((uint64_t)generation << 32) + (COUNT - i) * 16384U;
            key->slot = child * COUNT + i;
        }
    }
    uz_shadow_index_sort(idx);
}
static void check_children(const struct uz_shadow_index *idx)
{
    assert(idx->count == COUNT * CHILDREN);
    for (unsigned child = 0; child < CHILDREN; ++child) {
        uintptr_t mm = (CHILDREN - child) * 4096U;
        uint32_t first = uz_shadow_index_mm_bound(idx, mm, 0);
        uint64_t high = idx->keys[first].base & UINT64_C(0xffffffff00000000);
        assert(uz_shadow_index_mm_bound(idx, mm, 1) - first == COUNT);
        for (unsigned i = 0; i < COUNT; ++i)
            assert(uz_shadow_index_find(idx, mm, high + (COUNT - i) * 16384U) ==
                   child * COUNT + i);
        assert(uz_shadow_index_find(idx, mm, high) == UINT32_MAX);
        assert(uz_shadow_index_find(idx, mm, high + (COUNT + 1U) * 16384U) == UINT32_MAX);
    }
    assert(uz_shadow_index_find(idx, 0, 16384U) == UINT32_MAX);
    assert(uz_shadow_index_find(idx, UINTPTR_MAX, 16384U) == UINT32_MAX);
}
static void update_child(struct uz_shadow_index *next, const struct uz_shadow_index *old,
                         unsigned child, unsigned generation)
{
    uintptr_t mm = (CHILDREN - child) * 4096U;
    uint32_t first = uz_shadow_index_begin_update(next, old, mm);
    for (unsigned i = 0; i < COUNT; ++i) {
        struct uz_shadow_key *key = &next->keys[next->count++];
        key->mm = mm;
        key->base = ((uint64_t)generation << 32) + (COUNT - i) * 16384U;
        key->slot = child * COUNT + i;
    }
    uz_shadow_index_finish_update(next, old, mm, first);
}

/* Compare incremental updates against a separately rebuilt and qsorted model.
 * Cover absent mms, deletion of a whole run, head/middle/tail insertion,
 * shrinking/growing runs, identical VAs in different mms and maximum keys. */
static int key_compare(const void *av, const void *bv)
{
    const struct uz_shadow_key *a = av, *b = bv;
    if (a->mm != b->mm) return a->mm < b->mm ? -1 : 1;
    return a->base < b->base ? -1 : a->base > b->base;
}
static void incremental_cases(void)
{
    static const uintptr_t mms[] = {0, 1, 4096, 8192, UINTPTR_MAX - 1U, UINTPTR_MAX};
    enum { MMS = sizeof(mms) / sizeof(mms[0]), CAP = MMS * COUNT };
    size_t bytes = sizeof(struct uz_shadow_index) + CAP * sizeof(struct uz_shadow_key);
    struct uz_shadow_index *old = malloc(bytes), *next = malloc(bytes);
    struct uz_shadow_key expected[CAP];
    uint32_t count = 0, state = 0x9e3779b9U;
    assert(old && next);
    old->count = 0;
    assert(!uz_shadow_index_begin_update(next, NULL, 0));
    uz_shadow_index_finish_update(next, NULL, 0, 0);
    assert(!next->count);
    for (unsigned round = 0; round < ROUNDS; ++round) {
        state = state * 1664525U + 1013904223U;
        unsigned child = round < MMS ? round : (state >> 8) % MMS;
        unsigned n = round < MMS ? COUNT : (state >> 16) % (COUNT + 1U);
        uintptr_t mm = mms[child];
        uint32_t first = uz_shadow_index_begin_update(next, old, mm);
        uint32_t kept = 0;
        for (unsigned i = 0; i < count; ++i)
            if (expected[i].mm != mm) expected[kept++] = expected[i];
        count = kept;
        for (unsigned i = 0; i < n; ++i) {
            struct uz_shadow_key key = {mm, (n - i) * 4096U, child * COUNT + i};
            next->keys[next->count++] = key;
            expected[count++] = key;
        }
        uz_shadow_index_finish_update(next, old, mm, first);
        qsort(expected, count, sizeof(expected[0]), key_compare);
        assert(next->count == count);
        for (unsigned i = 0; i < count; ++i) {
            assert(next->keys[i].mm == expected[i].mm);
            assert(next->keys[i].base == expected[i].base);
            assert(next->keys[i].slot == expected[i].slot);
            assert(uz_shadow_index_find(next, expected[i].mm, expected[i].base) == expected[i].slot);
        }
        struct uz_shadow_index *tmp = old;
        old = next;
        next = tmp;
    }
    free(next);
    free(old);
}
static void *reader(void *unused)
{
    (void)unused;
    do {
        uint64_t ref = uz_reader_enter(&readers);
        if (!ref) continue;
        const struct uz_page_index *idx = __atomic_load_n(&published, __ATOMIC_ACQUIRE);
        const struct uz_shadow_index *child_idx = __atomic_load_n(&child_published, __ATOMIC_ACQUIRE);
        check(idx);
        check_children(child_idx);
        sched_yield(); /* hold a retired table while the writer publishes */
        check(idx);
        check_children(child_idx);
        __atomic_add_fetch(&reads, 1U, __ATOMIC_RELAXED);
        uz_reader_exit(&readers, ref);
    } while (!__atomic_load_n(&stop, __ATOMIC_ACQUIRE));
    return NULL;
}
int main(void)
{
    pthread_t threads[4];
    size_t bytes = sizeof(*published) + COUNT * sizeof(struct uz_page_key);
    struct uz_page_index *spare = malloc(bytes);
    published = malloc(bytes);
    size_t child_bytes = sizeof(*child_published) + COUNT * CHILDREN * sizeof(struct uz_shadow_key);
    struct uz_shadow_index *child_spare = malloc(child_bytes);
    child_published = malloc(child_bytes);
    assert(spare && published && child_spare && child_published);
    incremental_cases();
    child_spare->count = 0;
    uz_shadow_index_sort(child_spare);
    assert(uz_shadow_index_find(NULL, 4096, 4096) == UINT32_MAX);
    assert(uz_shadow_index_find(child_spare, 4096, 4096) == UINT32_MAX);
    fill(published, 0);
    fill_children(child_published, 0);
    uz_readers_open(&readers);
    for (unsigned i = 0; i < 4; ++i) assert(!pthread_create(&threads[i], NULL, reader, NULL));
    for (unsigned i = 1; i <= ROUNDS; ++i) {
        fill(spare, i);
        update_child(child_spare, child_published, i % CHILDREN, i);
        struct uz_page_index *old = uz_index_publish(&published, spare);
        struct uz_shadow_index *child_old = uz_shadow_index_publish(&child_published, child_spare);
        uint64_t mask = uz_readers_flip(&readers);
        while (__atomic_load_n(&readers, __ATOMIC_ACQUIRE) & mask) sched_yield();
        spare = old;
        child_spare = child_old;
    }
    __atomic_store_n(&stop, 1U, __ATOMIC_RELEASE);
    for (unsigned i = 0; i < 4; ++i) assert(!pthread_join(threads[i], NULL));
    assert(reads);
    check(published);
    check_children(child_published);
    free(child_spare);
    free(child_published);
    free(spare);
    free(published);
    printf("PASS immutable owner/child indices: %u incremental publications, %u concurrent reads, four mm keys, 10000 differential updates, stable slots and grace periods\n",
           ROUNDS, reads);
    return 0;
}
