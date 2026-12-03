/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <assert.h>
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include "../module/mm_index.h"

enum { CAPACITY = 8192, KEYS = CAPACITY / 2, THREADS = 4 };
static uintptr_t table[CAPACITY];
static uintptr_t payload[KEYS];
static unsigned published, stop, ready, reads, overlaps;

static uintptr_t key_at(unsigned i)
{
    /* All keys are page aligned; on 64-bit hosts most entropy is above bit 32. */
    return sizeof(uintptr_t) > 4 ?
        (uintptr_t)(UINT64_C(0xffff000000000000) + ((uint64_t)i + 1U) * UINT64_C(0x100001000)) :
        (uintptr_t)((i + 1U) * 4096U);
}

static void collision_cases(void)
{
    enum { CAP = 64 };
    uintptr_t slots[CAP] = {0}, keys[CAP + 1];
    unsigned n = 0;
    /* Force a chain to wrap from the last bucket through the whole table. */
    for (uintptr_t candidate = 4096; n < CAP + 1U; candidate += 4096)
        if ((uz_mm_index_hash(candidate) & (CAP - 1U)) == CAP - 1U)
            keys[n++] = candidate;
    assert(!uz_mm_index_find(NULL, 0, 1));
    assert(!uz_mm_index_insert(NULL, 0, 1));
    assert(!uz_mm_index_find(slots, 0, 1));
    assert(!uz_mm_index_insert(slots, 0, 1));
    assert(!uz_mm_index_find(slots, CAP, 0));
    assert(!uz_mm_index_insert(slots, CAP, 0));
    for (unsigned i = 0; i < CAP; ++i) {
        assert(!uz_mm_index_find(slots, CAP, keys[i]));
        assert(uz_mm_index_insert(slots, CAP, keys[i]));
        assert(uz_mm_index_insert(slots, CAP, keys[i]));
        for (unsigned j = 0; j <= i; ++j)
            assert(uz_mm_index_find(slots, CAP, keys[j]));
    }
    assert(!uz_mm_index_find(slots, CAP, keys[CAP]));
    assert(!uz_mm_index_insert(slots, CAP, keys[CAP]));
    for (unsigned i = 0; i < CAP; ++i)
        assert(uz_mm_index_insert(slots, CAP, keys[i]));
    uintptr_t one[1] = {0};
    assert(uz_mm_index_insert(one, 1, UINTPTR_MAX));
    assert(uz_mm_index_find(one, 1, UINTPTR_MAX));
    assert(!uz_mm_index_find(one, 1, 1));
    assert(!uz_mm_index_insert(one, 1, 1));
}

static void *reader(void *arg)
{
    uintptr_t id = (uintptr_t)arg;
    unsigned last = 0;
    __atomic_add_fetch(&ready, 1U, __ATOMIC_RELEASE);
    do {
        unsigned count = __atomic_load_n(&published, __ATOMIC_ACQUIRE);
        assert(count >= last);
        /* Verify every key whose insertion the writer published. */
        for (unsigned i = 0; i < count; ++i) {
            assert(uz_mm_index_find(table, CAPACITY, key_at(i)));
            assert(payload[i] == (key_at(i) ^ UINTPTR_MAX));
        }
        /* Also race future insertions directly, without using published as a
         * payload barrier. A successful lookup must acquire the slot's release
         * store, making that key's preceding metadata initialization visible. */
        for (unsigned i = count + (unsigned)id; i < KEYS; i += THREADS) {
            if (uz_mm_index_find(table, CAPACITY, key_at(i))) {
                assert(payload[i] == (key_at(i) ^ UINTPTR_MAX));
                __atomic_add_fetch(&overlaps, 1U, __ATOMIC_RELAXED);
            }
        }
        assert(!uz_mm_index_find(table, CAPACITY, key_at(KEYS)));
        sched_yield();
        /* Published membership remains true across a scheduling boundary. */
        for (unsigned i = 0; i < count; ++i)
            assert(uz_mm_index_find(table, CAPACITY, key_at(i)));
        last = count;
        __atomic_add_fetch(&reads, 1U, __ATOMIC_RELAXED);
    } while (!__atomic_load_n(&stop, __ATOMIC_ACQUIRE));
    return NULL;
}

int main(void)
{
    pthread_t workers[THREADS];
    collision_cases();
    for (uintptr_t i = 0; i < THREADS; ++i)
        assert(!pthread_create(&workers[i], NULL, reader, (void *)i));
    while (__atomic_load_n(&ready, __ATOMIC_ACQUIRE) != THREADS) sched_yield();
    for (unsigned i = 0; i < KEYS; ++i) {
        payload[i] = key_at(i) ^ UINTPTR_MAX;
        assert(uz_mm_index_insert(table, CAPACITY, key_at(i)));
        /* Leave a window where the hash publication itself is the reader's
         * only synchronization with the just-written payload. */
        sched_yield();
        __atomic_store_n(&published, i + 1U, __ATOMIC_RELEASE);
    }
    __atomic_store_n(&stop, 1U, __ATOMIC_RELEASE);
    for (unsigned i = 0; i < THREADS; ++i) assert(!pthread_join(workers[i], NULL));
    assert(reads);
    for (unsigned i = 0; i < KEYS; ++i)
        assert(uz_mm_index_find(table, CAPACITY, key_at(i)));
    printf("PASS mm identity index: %u keys, %u readers, %u read passes, %u directly acquired keys; collision wraparound, full table and release/acquire publication\n",
           KEYS, THREADS, reads, overlaps);
    return 0;
}
