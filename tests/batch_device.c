/* SPDX-License-Identifier: GPL-2.0-or-later */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <urov/urov.h>
#include "../test_config.h"

extern uint64_t throughput_read(const void *);
static struct urov_client client;
static size_t ps;
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "FAIL line=%d: %s errno=%d\n", \
    __LINE__, #x, errno); exit(1); } } while (0)
struct fixture {
    unsigned char *page, *image;
    unsigned count;
    struct urov_status status;
};
static uint64_t word(unsigned byte) { return UINT64_C(0x0101010101010101) * byte; }
static unsigned char *page_at(const struct fixture *f, unsigned index)
{ return f->page + (f->count - 1U - index) * ps; }
static unsigned native_byte(const struct fixture *f, unsigned index)
{ return 0x21 + (f->count - 1U - index) % 16U; }
static uint64_t now(void)
{
    struct timespec t;
    CHECK(!clock_gettime(CLOCK_MONOTONIC, &t));
    return (uint64_t)t.tv_sec * UINT64_C(1000000000) + (unsigned long)t.tv_nsec;
}
static int compare(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}
static void create(struct fixture *f, unsigned count)
{
    struct urov_page *pages = calloc(count, sizeof(*pages));
    int fd = (int)syscall(__NR_memfd_create, "urov-batch-test", 1U);
    CHECK(pages && fd >= 0 && !ftruncate(fd, count * ps));
    f->count = count;
    f->image = mmap(NULL, count * ps, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(f->image != MAP_FAILED);
    for (unsigned i = 0; i < count; ++i) memset(f->image + i * ps, 0x21 + i % 16U, ps);
    CHECK(pwrite(fd, f->image, count * ps, 0) == (ssize_t)(count * ps));
    f->page = mmap(NULL, count * ps, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0);
    CHECK(f->page != MAP_FAILED);
    close(fd);
    for (unsigned i = 0; i < count; ++i) {
        memset(f->image + i * ps, 0x61 + i % 16U, ps);
        pages[i] = (struct urov_page){page_at(f, i), f->image + i * ps, 0, 0};
    }
    CHECK(!urov_register_pages(&client, pages, count, &f->status));
    free(pages);
}
static void destroy(struct fixture *f)
{
    CHECK(!urov_get_status(&client, &f->status) && !f->status.failures);
    CHECK(!urov_deactivate(&client));
    CHECK(!munmap(f->page, f->count * ps)); /* already-unmapped holes are okay */
    CHECK(!munmap(f->image, f->count * ps));
}
static void views(const void *at, unsigned byte)
{
    uint64_t vm = 0, proc = 0;
    struct iovec local = {&vm, 8}, remote = {(void *)at, 8};
    int fd = open("/proc/self/mem", O_RDONLY | O_CLOEXEC);
    CHECK(fd >= 0 && throughput_read(at) == word(byte));
    CHECK(process_vm_readv(getpid(), &local, 1, &remote, 1, 0) == 8 && vm == word(byte));
    CHECK(pread(fd, &proc, 8, (off_t)(uintptr_t)at) == 8 && proc == word(byte));
    close(fd);
}
static void apply(struct fixture *f, const struct urov_update *updates, unsigned n)
{
    uint64_t generation = f->status.generation;
    int rc = urov_set_pages(&client, updates, n, generation, &f->status);
    if (rc) fprintf(stderr, "batch returned %d count=%u\n", rc, n);
    CHECK(!rc && f->status.generation == generation + 1U);
}
static void reject(struct fixture *f, const struct urov_update *u, size_t count,
                    uint64_t generation, int expected)
{
    struct urov_status output, saved, status;
    memset(&output, 0xa5, sizeof(output));
    memcpy(&saved, &output, sizeof(saved));
    int rc = urov_set_pages(&client, u, count, generation, &output);
    if (rc != expected) fprintf(stderr, "reject expected=%d actual=%d count=%zu\n", expected, rc, count);
    CHECK(rc == expected && !memcmp(&output, &saved, sizeof(output)));
    CHECK(!urov_get_status(&client, &status) && status.generation == f->status.generation);
}
static void basic(void)
{
    struct fixture f;
    struct urov_update updates[9];
    create(&f, 8);
    for (unsigned i = 0; i < 8; ++i) {
        memset(f.image + i * ps, 0x80 + i, ps);
        updates[7U - i] = (struct urov_update){i, 128U + i * 8U, f.image + i * ps, 8U * (i + 1U)};
    }
    apply(&f, updates, 8);
    for (unsigned i = 0; i < 8; ++i) {
        views(page_at(&f, i) + 128U + i * 8U, 0x80 + i);
        views(page_at(&f, i) + 512, native_byte(&f, i));
    }
    updates[0] = (struct urov_update){0, 128, f.image, 8};
    updates[1] = updates[0];
    reject(&f, updates, 2, f.status.generation, -EINVAL);
    updates[1].index = 8;
    reject(&f, updates, 2, f.status.generation, -EINVAL);
    updates[1].index = 1;
    updates[1].offset = (uint32_t)ps - 4U;
    reject(&f, updates, 2, f.status.generation, -EINVAL);
    updates[1].offset = 128;
    reject(&f, updates, 2, f.status.generation - 1U, -EAGAIN);
    reject(&f, updates, 0, f.status.generation, -EINVAL);
    reject(&f, updates, 257, f.status.generation, -EINVAL);
    reject(&f, NULL, 1, f.status.generation, -EINVAL);
    CHECK(urov_set_pages(&client, updates, 2, f.status.generation, NULL) == -EINVAL);
    for (unsigned i = 0; i < 9; ++i) updates[i] = (struct urov_update){i, 128, f.image, 8};
    reject(&f, updates, 9, f.status.generation, -EINVAL);
    void *hole = mmap(NULL, ps, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(hole != MAP_FAILED && !munmap(hole, ps));
    memset(f.image, 0x99, ps);
    updates[0] = (struct urov_update){0, 128, f.image, 8};
    updates[1] = (struct urov_update){1, 136, hole, 8};
    reject(&f, updates, 2, f.status.generation, -EFAULT);
    views(page_at(&f, 0) + 128, 0x80);
    views(page_at(&f, 1) + 136, 0x81);
    /* A failed staged batch must not poison the spare used next time. */
    memset(f.image, 0xa5, ps);
    updates[1].image = f.image;
    apply(&f, updates, 2);
    views(page_at(&f, 0) + 128, 0xa5);
    views(page_at(&f, 1) + 136, 0xa5);
    /* Cross-source inputs obey existing real-memory copy semantics. */
    updates[0] = (struct urov_update){0, 128, page_at(&f, 1) + 128, 8};
    updates[1] = (struct urov_update){1, 128, page_at(&f, 0) + 128, 8};
    apply(&f, updates, 2);
    views(page_at(&f, 0) + 128, native_byte(&f, 1));
    views(page_at(&f, 1) + 128, native_byte(&f, 0));
    /* Raw descriptors must not accept reserved bits or an incompatible stride. */
    struct uz_update_desc wire = {.fake_addr = (uintptr_t)f.image, .index = 0,
                                  .offset = 128, .length = 8, .reserved = 1};
    struct urov_z_request q;
    urov_request_init(&q, UROV_Z_SET_PAGES);
    q.session = 1;
    q.expected_generation = f.status.generation;
    q.page_count = 1;
    q.page_stride = sizeof(wire);
    q.pages_addr = (uintptr_t)&wire;
    CHECK(urov_call(&client, &q) == -EINVAL);
    wire.reserved = 0;
    q.page_stride = sizeof(wire) + 8;
    CHECK(urov_call(&client, &q) == -EINVAL);
    q.page_stride = sizeof(wire);
    q.session_flags = UROV_Z_CAP_SET_PAGES;
    CHECK(urov_call(&client, &q) == -EINVAL);
    struct urov_status status;
    CHECK(!urov_get_status(&client, &status) && status.generation == f.status.generation);
    destroy(&f);
    puts("PASS batch: reverse order, partial windows, generation, validation rollback, source failure, real cross-sources, wire validation");
}
static void maximum(void)
{
    struct fixture f;
    struct urov_update updates[UROV_Z_MAX_UPDATES];
    create(&f, UROV_Z_MAX_UPDATES);
    for (unsigned i = 0; i < f.count; ++i) {
        memset(f.image + i * ps, 0x80 + i % 64U, ps);
        updates[f.count - 1U - i] = (struct urov_update){i, 0, f.image + i * ps, 0};
    }
    apply(&f, updates, f.count);
    for (unsigned i = 0; i < f.count; ++i) views(page_at(&f, i) + 128, 0x80 + i % 64U);
    destroy(&f);
    puts("PASS batch: 256 reversed full-page updates, length=0, three views");
}
static void retired(void)
{
    struct fixture f;
    struct urov_update updates[2];
    create(&f, 3);
    memset(f.image, 0x99, ps);
    updates[0] = (struct urov_update){0, 128, f.image, 8};
    updates[1] = (struct urov_update){1, 128, f.image, 8};
    CHECK(!mprotect(page_at(&f, 1), ps, PROT_READ | PROT_WRITE | PROT_EXEC));
    CHECK(!mprotect(page_at(&f, 1), ps, PROT_READ | PROT_EXEC));
    reject(&f, updates, 2, f.status.generation, -ESTALE);
    views(page_at(&f, 0) + 128, 0x61);
    views(page_at(&f, 1) + 128, native_byte(&f, 1));
    updates[1].index = 2;
    CHECK(!munmap(page_at(&f, 2), ps));
    reject(&f, updates, 2, f.status.generation, -ESTALE);
    views(page_at(&f, 0) + 128, 0x61);
    destroy(&f);
    puts("PASS batch: retired/unmapped member rejects all publications");
}
static void fork_snapshot(void)
{
    struct fixture f;
    int ready[2], go[2], status;
    char token;
    create(&f, 2);
    CHECK(!pipe(ready) && !pipe(go));
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        alarm(30);
        close(ready[0]); close(go[1]);
        views(page_at(&f, 0) + 128, 0x61);
        views(page_at(&f, 1) + 128, 0x62);
        CHECK(write(ready[1], "r", 1) == 1 && read(go[0], &token, 1) == 1);
        views(page_at(&f, 0) + 128, 0x61);
        views(page_at(&f, 1) + 128, 0x62);
        _exit(0);
    }
    close(ready[1]); close(go[0]);
    CHECK(read(ready[0], &token, 1) == 1);
    memset(f.image, 0x99, 2U * ps);
    struct urov_update updates[2] = {{0, 0, f.image, 0}, {1, 0, f.image + ps, 0}};
    apply(&f, updates, 2);
    views(page_at(&f, 0) + 128, 0x99);
    views(page_at(&f, 1) + 128, 0x99);
    CHECK(write(go[1], "g", 1) == 1);
    close(ready[0]); close(go[1]);
    CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && !WEXITSTATUS(status));
    destroy(&f);
    puts("PASS batch: parent changes preserve fork snapshots");
}
struct path_result {
    uint64_t reads, errors, first_value, last_value;
    unsigned first_index, first_offset, first_byte, bad_byte;
    ssize_t first_got;
    int first_errno;
};
struct concurrent_reader {
    const struct fixture *f;
    pthread_barrier_t *start;
    int stop;
    unsigned progress;
    uint64_t reads;
    struct path_result path[3]; /* direct, readv, proc */
};
static void record_bad(struct path_result *p, unsigned index, unsigned offset,
                        ssize_t got, int error, const unsigned char *bytes, size_t length)
{
    if (!p->errors) {
        p->first_index = index;
        p->first_offset = offset;
        p->first_got = got;
        p->first_errno = error;
        p->first_byte = length ? bytes[0] : 0;
        p->bad_byte = offset < length ? bytes[offset] : 0;
        if (length >= 8) {
            memcpy(&p->first_value, bytes, 8);
            memcpy(&p->last_value, bytes + length - 8, 8);
        }
    }
    ++p->errors;
}
static void *read_batches(void *arg)
{
    struct concurrent_reader *r = arg;
    unsigned char bytes[256];
    int fd = open("/proc/self/mem", O_RDONLY | O_CLOEXEC);
    CHECK(fd >= 0);
    {
        int rc = pthread_barrier_wait(r->start);
        CHECK(!rc || rc == PTHREAD_BARRIER_SERIAL_THREAD);
    }
    while (!__atomic_load_n(&r->stop, __ATOMIC_ACQUIRE)) {
        for (unsigned i = 0; i < r->f->count; ++i) {
            void *at = page_at(r->f, i) + 128;
            uint64_t value = throughput_read(at);
            ++r->path[0].reads;
            if (value != word(0x61) && value != word(0x72))
                record_bad(&r->path[0], i, 0, 8, 0, (const unsigned char *)&value, 8);
            struct iovec local = {bytes, sizeof(bytes)}, remote = {at, sizeof(bytes)};
            for (unsigned path = 0; path < 2; ++path) {
                memset(bytes, 0xcd, sizeof(bytes));
                ssize_t got = path ? pread(fd, bytes, sizeof(bytes), (off_t)(uintptr_t)at) :
                    process_vm_readv(getpid(), &local, 1, &remote, 1, 0);
                int error = got < 0 ? errno : 0;
                struct path_result *p = &r->path[path + 1];
                ++p->reads;
                if (got != sizeof(bytes)) {
                    record_bad(p, i, 0, got, error, bytes, sizeof(bytes));
                    continue;
                }
                unsigned bad = 0;
                if (bytes[0] == 0x61 || bytes[0] == 0x72) {
                    bad = sizeof(bytes);
                    for (unsigned j = 1; j < sizeof(bytes); ++j)
                        if (bytes[j] != bytes[0]) { bad = j; break; }
                }
                if (bad != sizeof(bytes)) record_bad(p, i, bad, got, 0, bytes, sizeof(bytes));
            }
            ++r->reads;
        }
        /* Publish only after a complete four-page, three-path iteration.
         * The writer uses this heartbeat to keep every reader participating
         * throughout the update run, including on an oversubscribed CPU. */
        __atomic_add_fetch(&r->progress, 1, __ATOMIC_RELEASE);
    }
    close(fd);
    return NULL;
}
static void readers_advance(struct concurrent_reader *readers, const unsigned *before)
{
    uint64_t deadline = now() + UINT64_C(5000000000);
    for (;;) {
        unsigned ready = 0;
        for (unsigned i = 0; i < 4; ++i)
            ready += __atomic_load_n(&readers[i].progress, __ATOMIC_ACQUIRE) > before[i];
        if (ready == 4) return;
        if (now() >= deadline) {
            for (unsigned i = 0; i < 4; ++i)
                fprintf(stderr, "READER_WAIT reader=%u before=%u progress=%u\n", i, before[i],
                        __atomic_load_n(&readers[i].progress, __ATOMIC_ACQUIRE));
            CHECK(ready == 4);
        }
        usleep(100);
    }
}
static void concurrent(void)
{
    struct fixture f;
    struct urov_update updates[4];
    struct concurrent_reader readers[4];
    pthread_t threads[4];
    pthread_barrier_t start;
    unsigned progress[4] = {0};
    create(&f, 4);
    memset(f.image, 0x61, 4U * ps);
    for (unsigned i = 0; i < 4; ++i) updates[i] = (struct urov_update){i, 0, f.image + i * ps, 0};
    apply(&f, updates, 4);
    CHECK(!pthread_barrier_init(&start, NULL, 5));
    for (unsigned i = 0; i < 4; ++i) {
        readers[i] = (struct concurrent_reader){.f = &f, .start = &start};
        CHECK(!pthread_create(&threads[i], NULL, read_batches, &readers[i]));
    }
    {
        int rc = pthread_barrier_wait(&start);
        CHECK(!rc || rc == PTHREAD_BARRIER_SERIAL_THREAD);
    }
    readers_advance(readers, progress);
    for (unsigned i = 0; i < 200; ++i) {
        if (!(i % 20U))
            for (unsigned r = 0; r < 4; ++r)
                progress[r] = __atomic_load_n(&readers[r].progress, __ATOMIC_ACQUIRE);
        memset(f.image, i & 1U ? 0x61 : 0x72, 4U * ps);
        unsigned retries = 0;
        int rc;
        uint64_t generation = f.status.generation;
        do {
            rc = urov_set_pages(&client, updates, 4, generation, &f.status);
            if (rc == -EBUSY) usleep(100);
        } while (rc == -EBUSY && ++retries < 1000);
        CHECK(!rc && f.status.generation == generation + 1);
        if (i % 20U == 19U) readers_advance(readers, progress);
    }
    uint64_t count = 0;
    uint64_t errors = 0;
    const char *names[] = {"direct", "readv", "proc"};
    for (unsigned i = 0; i < 4; ++i) __atomic_store_n(&readers[i].stop, 1, __ATOMIC_RELEASE);
    for (unsigned i = 0; i < 4; ++i) {
        CHECK(!pthread_join(threads[i], NULL));
        for (unsigned path = 0; path < 3; ++path) {
            const struct path_result *p = &readers[i].path[path];
            printf("CONCURRENT reader=%u path=%s reads=%" PRIu64 " errors=%" PRIu64,
                   i, names[path], p->reads, p->errors);
            if (p->errors)
                printf(" first_index=%u page_offset=%u got=%zd errno=%d first_byte=%02x bad_byte=%02x"
                       " first_word=%016" PRIx64 " last_word=%016" PRIx64,
                       p->first_index, 128U + p->first_offset, p->first_got, p->first_errno,
                       p->first_byte, p->bad_byte, p->first_value, p->last_value);
            putchar('\n');
            errors += p->errors;
        }
        count += readers[i].reads;
    }
    CHECK(!errors);
    for (unsigned i = 0; i < 4; ++i) CHECK(readers[i].reads);
    CHECK(!pthread_barrier_destroy(&start));
    destroy(&f);
    printf("PASS batch: 200 updates, four readers, per-page three-channel checks=%" PRIu64 "\n", count);
}
static void benchmark(void)
{
    const unsigned counts[] = {1, 16, 64};
    enum { SAMPLES = 128 };
    for (unsigned c = 0; c < sizeof(counts) / sizeof(counts[0]); ++c) {
        struct fixture f;
        struct urov_update updates[64];
        uint64_t samples[2][SAMPLES];
        create(&f, counts[c]);
        memset(f.image, 0xa5, f.count * ps);
        for (unsigned i = 0; i < f.count; ++i) updates[i] = (struct urov_update){i, 0, f.image + i * ps, 0};
        /* Warm both paths for >=100ms, then alternate their order each round. */
        uint64_t warm_end = now() + UINT64_C(100000000);
        unsigned round = 0;
        do {
            for (unsigned which = 0; which < 2; ++which) {
                unsigned batch = (which + round) & 1U;
                uint64_t start = now();
                if (batch) apply(&f, updates, f.count);
                else for (unsigned i = 0; i < f.count; ++i)
                    CHECK(!urov_set_page(&client, i, f.status.generation, 0,
                                        f.image + i * ps, 0, &f.status));
                uint64_t elapsed = now() - start;
                if (round < SAMPLES) samples[batch][round] = elapsed;
            }
            if (now() < warm_end) round = 0;
            else ++round;
        } while (round < SAMPLES);
        for (unsigned i = 0; i < f.count; ++i) views(page_at(&f, i) + 128, 0xa5);
        for (unsigned batch = 0; batch < 2; ++batch) {
            qsort(samples[batch], SAMPLES, sizeof(uint64_t), compare);
            printf("BENCH path=%s pages=%u bytes_per_page=%zu samples=%u p50_ns=%" PRIu64
                   " p95_ns=%" PRIu64 " p99_ns=%" PRIu64 "\n", batch ? "set_batch" : "set_serial",
                   f.count, ps, SAMPLES, samples[batch][63], samples[batch][121], samples[batch][126]);
        }
        destroy(&f);
    }
}
int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    alarm(180);
    CHECK(argc == 1 || (argc == 2 &&
          (!strcmp(argv[1], "--bench") || !strcmp(argv[1], "--concurrent"))));
    ps = (size_t)sysconf(_SC_PAGESIZE);
    CHECK(ps == 4096 || ps == 16384);
    CHECK(!urov_client_init(&client, UROV_TEST_KEY));
    struct urov_info info;
    CHECK(!urov_query(&client, &info) && info.state == UROV_Z_INACTIVE);
    if (!(info.capabilities & UROV_Z_CAP_SET_PAGES)) {
        fputs("SKIP module lacks UROV_Z_CAP_SET_PAGES\n", stderr);
        return 77;
    }
    printf("CONFIG page=%zu ABI=%u batch_limit=%u mode=%s\n", ps, info.abi_version,
           UROV_Z_MAX_UPDATES, argc == 2 ? argv[1] + 2 : "check");
    if (argc == 2 && !strcmp(argv[1], "--bench")) benchmark();
    else if (argc == 2) concurrent();
    else { basic(); maximum(); retired(); fork_snapshot(); concurrent(); }
    urov_client_destroy(&client);
    puts("PASS batch SET");
    return 0;
}
