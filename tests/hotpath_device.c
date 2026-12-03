/* SPDX-License-Identifier: GPL-2.0-or-later */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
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

extern uint64_t hotpath_short(const void *);
extern uint64_t hotpath_long(const void *);
static struct urov_client client;
static size_t ps;
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "FAIL line=%d: %s errno=%d\n", \
    __LINE__, #x, errno); exit(1); } } while (0)
struct fixture {
    unsigned char *reserve, *page, *image;
    unsigned count;
    struct urov_status status;
};
static uint64_t word(unsigned byte) { return UINT64_C(0x0101010101010101) * byte; }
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
    struct urov_page *desc = calloc(count, sizeof(*desc));
    int fd = (int)syscall(__NR_memfd_create, "urov-hotpath-test", 1U);
    CHECK(desc && fd >= 0 && !ftruncate(fd, (off_t)(count * ps)));
    f->count = count;
    f->image = mmap(NULL, count * ps, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(f->image != MAP_FAILED);
    memset(f->image, 0x21, count * ps);
    for (unsigned i = 0; i < count; ++i) {
        /* clrex; ldrb w0,[x0]; ret -- each page is executable real code. */
        const uint32_t code[] = {0xd5033f5fU, 0x39400000U, 0xd65f03c0U};
        memcpy(f->image + i * ps, code, sizeof(code));
    }
    CHECK(pwrite(fd, f->image, count * ps, 0) == (ssize_t)(count * ps));
    f->reserve = mmap(NULL, (count + 2U) * ps, PROT_NONE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(f->reserve != MAP_FAILED);
    f->page = f->reserve;
    CHECK(mmap(f->page, count * ps, PROT_READ | PROT_EXEC,
               MAP_PRIVATE | MAP_FIXED, fd, 0) == f->page);
    close(fd);
    for (unsigned i = 0; i < count; ++i) {
        unsigned slot = count - 1U - i;
        memset(f->image + slot * ps, 0x60 + slot % 16U, ps);
        desc[i] = (struct urov_page){f->page + slot * ps, f->image + slot * ps, 0, 0};
    }
    CHECK(!urov_register_pages(&client, desc, count, &f->status));
    free(desc);
}
static void destroy(struct fixture *f)
{
    CHECK(!urov_get_status(&client, &f->status) && !f->status.failures);
    CHECK(!urov_deactivate(&client));
    CHECK(!munmap(f->reserve, (f->count + 2U) * ps));
    CHECK(!munmap(f->image, f->count * ps));
}
static void three_views(const void *p, unsigned byte)
{
    uint64_t vm = 0, proc = 0;
    struct iovec local = {&vm, 8}, remote = {(void *)p, 8};
    int fd = open("/proc/self/mem", O_RDONLY | O_CLOEXEC);
    CHECK(fd >= 0 && hotpath_short(p) == word(byte));
    CHECK(process_vm_readv(getpid(), &local, 1, &remote, 1, 0) == 8 && vm == word(byte));
    CHECK(pread(fd, &proc, 8, (off_t)(uintptr_t)p) == 8 && proc == word(byte));
    close(fd);
}
static int retired_check(struct fixture *f, int proc_write)
{
    unsigned (*reader)(const void *) = (void *)f->page;
    uint32_t changed = 0x79400000U; /* ldrh w0,[x0] */
    CHECK(reader(f->page + ps + 128) == 0x61U);
    if (proc_write) {
        int fd = open("/proc/self/mem", O_RDWR | O_CLOEXEC);
        CHECK(fd >= 0 && pwrite(fd, &changed, sizeof(changed),
                               (off_t)(uintptr_t)(f->page + 4)) == sizeof(changed));
        close(fd);
    } else {
        CHECK(!mprotect(f->page, ps, PROT_READ | PROT_WRITE | PROT_EXEC));
        *(volatile uint32_t *)(void *)(f->page + 4) = changed;
        CHECK(!mprotect(f->page, ps, PROT_READ | PROT_EXEC));
    }
    __builtin___clear_cache((char *)f->page, (char *)f->page + 12);
    unsigned actual = reader(f->page + ps + 128);
    printf("RETIRED writer=%s expected=0x6161 actual=0x%x\n",
           proc_write ? "proc" : "mprotect", actual);
    return actual == 0x6161U;
}
static int retired_code(void)
{
    int passed = 1;
    for (unsigned child = 0; child < 2; ++child) {
        for (int proc_write = 0; proc_write < 2; ++proc_write) {
            struct fixture f;
            create(&f, 2);
            if (child) {
                pid_t pid = fork();
                CHECK(pid >= 0);
                if (!pid) { alarm(30); _exit(retired_check(&f, proc_write) ? 0 : 1); }
                int status;
                CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status));
                passed &= WEXITSTATUS(status) == 0;
                /* The child retires its own code only. */
                CHECK(((unsigned (*)(const void *))(void *)f.page)(f.page + ps + 128) == 0x61U);
            } else {
                passed &= retired_check(&f, proc_write);
            }
            destroy(&f);
        }
    }
    puts(passed ? "PASS retired instruction fetch: owner/child, mprotect/proc" :
                  "FAIL retired instruction fetch used the old snapshot");
    return passed;
}
static void descriptor_slots(void)
{
    struct fixture f;
    const unsigned count = 64;
    create(&f, count);
    for (unsigned i = 0; i < count; ++i) {
        unsigned slot = count - 1U - i;
        memset(f.image, 0x80 + i, ps);
        CHECK(!urov_set_page(&client, i, f.status.generation, 0, f.image,
                            (uint32_t)ps, &f.status));
        three_views(f.page + slot * ps + 128, 0x80 + i);
    }
    void *moved = f.reserve + count * ps;
    CHECK(mremap(f.page + (count - 1U) * ps, ps, ps,
                 MREMAP_MAYMOVE | MREMAP_FIXED, moved) == moved);
    memset(f.image, 0x73, ps);
    CHECK(!urov_set_page(&client, 0, f.status.generation, 0, f.image, (uint32_t)ps, &f.status));
    three_views((char *)moved + 128, 0x73);
    CHECK(urov_set_page(&client, count, f.status.generation, 0, f.image,
                       (uint32_t)ps, &f.status) == -EINVAL);
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        alarm(30);
        three_views((char *)moved + 128, 0x73);
        for (unsigned i = 1; i < count; ++i)
            three_views(f.page + (count - 1U - i) * ps + 128, 0x80 + i);
        _exit(0);
    }
    int status;
    CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && !WEXITSTATUS(status));
    CHECK(!munmap(moved, ps));
    CHECK(urov_set_page(&client, 0, f.status.generation, 0, f.image,
                       (uint32_t)ps, &f.status) == -EINVAL);
    destroy(&f);
    puts("PASS 64 reversed descriptors: SET, move, fork, three views, retired/missing index");
}
static void child_index_stress(void)
{
    enum { CHILDREN = 4, MOVES = 80 };
    struct fixture f;
    pid_t children[CHILDREN];
    int start[CHILDREN][2];
    create(&f, 16);
    for (unsigned c = 0; c < CHILDREN; ++c) {
        CHECK(!pipe(start[c]));
        children[c] = fork();
        CHECK(children[c] >= 0);
        if (!children[c]) {
            char token;
            alarm(60);
            close(start[c][1]);
            CHECK(read(start[c][0], &token, 1) == 1);
            close(start[c][0]);
            void *moving = f.page + 15U * ps;
            for (unsigned i = 0; i < MOVES; ++i) {
                void *to = f.reserve + (i & 1U ? 15U : 16U) * ps;
                CHECK(mremap(moving, ps, ps, MREMAP_MAYMOVE | MREMAP_FIXED, to) == to);
                moving = to;
                three_views((char *)moving + 128, 0x6f);
                three_views(f.page + 128, 0x60);
            }
            _exit(0);
        }
        close(start[c][0]);
    }
    for (unsigned c = 0; c < CHILDREN; ++c) {
        CHECK(write(start[c][1], "x", 1) == 1);
        close(start[c][1]);
    }
    for (unsigned i = 0; i < MOVES; ++i) {
        int rc = -EBUSY;
        memset(f.image, 0x80 + (i & 1U), ps);
        for (unsigned tries = 0; tries < 2000 && rc == -EBUSY; ++tries) {
            rc = urov_set_page(&client, 0, f.status.generation, 0, f.image,
                               (uint32_t)ps, &f.status);
            if (rc == -EBUSY) usleep(1000);
        }
        CHECK(!rc);
        three_views(f.page + 15U * ps + 128, 0x80 + (i & 1U));
    }
    for (unsigned c = 0; c < CHILDREN; ++c) {
        int status;
        CHECK(waitpid(children[c], &status, 0) == children[c] &&
              WIFEXITED(status) && !WEXITSTATUS(status));
    }
    destroy(&f);
    puts("PASS child index: four identical VA spaces, 320 concurrent moves, 80 parent SETs, three views");
}
static void measure(struct fixture *f, const char *who, int long_proof)
{
    enum { ROUNDS = 9, LOOPS = 8192 };
    uint64_t times[ROUNDS], sum = 0;
    uint64_t (*read_word)(const void *) = long_proof ? hotpath_long : hotpath_short;
    const void *p = f->page + (f->count - 1U) * ps + 128;
    uint64_t expected = word(0x60 + (f->count - 1U) % 16U);
    /* Warm this exact path for 100 ms before sampling. Affinity is set by the
     * caller; frequency is not fixed, so retain every sample's range. */
    uint64_t warm_until = now() + UINT64_C(100000000), last = 0;
    do {
        for (unsigned i = 0; i < 256; ++i) last = read_word(p);
    } while (now() < warm_until);
    CHECK(last == expected);
    for (unsigned r = 0; r < ROUNDS + 2; ++r) {
        uint64_t start = now();
        for (unsigned i = 0; i < LOOPS; ++i) sum += read_word(p);
        uint64_t elapsed = now() - start;
        if (r >= 2) times[r - 2] = elapsed;
    }
    CHECK(sum == expected * (ROUNDS + 2U) * LOOPS);
    qsort(times, ROUNDS, sizeof(*times), compare);
    printf("BENCH who=%s pages=%u proof=%s median_ns=%.3f min_ns=%.3f max_ns=%.3f\n",
           who, f->count, long_proof ? "long" : "short", times[ROUNDS / 2] / (double)LOOPS,
           times[0] / (double)LOOPS, times[ROUNDS - 1] / (double)LOOPS);
}
static void benchmark(void)
{
    const unsigned counts[] = {1, 16, 256};
    for (unsigned i = 0; i < sizeof(counts) / sizeof(counts[0]); ++i) {
        struct fixture f;
        create(&f, counts[i]);
        measure(&f, "owner", 0);
        measure(&f, "owner", 1);
        pid_t pid = fork();
        CHECK(pid >= 0);
        if (!pid) {
            alarm(60);
            measure(&f, "child", 0);
            measure(&f, "child", 1);
            _exit(0);
        }
        int status;
        CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && !WEXITSTATUS(status));
        destroy(&f);
    }
}
int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    alarm(180);
    ps = (size_t)sysconf(_SC_PAGESIZE);
    CHECK(ps == 4096 || ps == 16384);
    CHECK(!urov_client_init(&client, UROV_TEST_KEY));
    struct urov_info info;
    CHECK(!urov_query(&client, &info) && info.state == UROV_Z_INACTIVE);
    if (argc == 2 && !strcmp(argv[1], "--bench")) { benchmark(); return 0; }
    CHECK(argc == 1 || (argc == 2 && !strcmp(argv[1], "--retired")));
    int passed = retired_code();
    if (argc == 1) { descriptor_slots(); child_index_stress(); }
    return passed ? 0 : 1;
}
