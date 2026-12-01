/* SPDX-License-Identifier: GPL-2.0-or-later */
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <ucontext.h>
#include <unistd.h>
#include <urov/urov.h>
#include "../module/load_exec.h"
#include "../test_config.h"
#include "load_matrix.h"

struct machine { struct uro_regs g; uint8_t v[32][16]; };
_Static_assert(offsetof(struct machine, v) == 272, "native runner layout");
extern void uro_load_native(void (*fn)(void), struct machine *state);
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "FAIL line=%d %s errno=%d\n", __LINE__, #x, errno); exit(1); } } while (0)
static volatile sig_atomic_t probe_ill, saw_ill;
static volatile sig_atomic_t probe_fault, saw_fault;
static uintptr_t fault_pc;
static void illegal(int sig, siginfo_t *si, void *ctx)
{
    (void)si;
    if (probe_fault && (sig == SIGSEGV || sig == SIGBUS) &&
        ((ucontext_t *)ctx)->uc_mcontext.pc == fault_pc) {
        saw_fault = 1;
        ((ucontext_t *)ctx)->uc_mcontext.pc += 4;
        return;
    }
    /* Only an unsupported fixture instruction may be skipped. An address or
     * alignment fault (or a fault in the runner) is a real test failure. */
    if (!probe_ill || sig != SIGILL ||
        ((ucontext_t *)ctx)->uc_mcontext.pc != fault_pc) _exit(128 + sig);
    saw_ill = 1;
    ((ucontext_t *)ctx)->uc_mcontext.pc += 4;
}

static struct machine initial(const struct load_case *c, uint8_t *base, uint64_t tag)
{
    struct machine m;
    memset(&m, 0, sizeof(m));
    for (unsigned i = 0; i < 31; ++i) m.g.x[i] = UINT64_C(0x8877665544332200) + i;
    m.g.x[0] = (uintptr_t)base | tag;
    m.g.x[1] = (uint64_t)(int64_t)c->offset;
    m.g.pc = (uintptr_t)c->fn;
    m.g.sp = (uintptr_t)base;
    m.g.pstate = 0xa0000000U;
    for (unsigned r = 0; r < 32; ++r)
        for (unsigned b = 0; b < 16; ++b) m.v[r][b] = (uint8_t)(r * 23 + b * 3 + 0x80);
    return m;
}

static void compare(const struct machine *a, const struct machine *b,
                     const struct load_case *c, unsigned pass, const char *phase)
{
    if (memcmp(a->g.x, b->g.x, 8 * sizeof(uint64_t)) ||
        a->g.sp != b->g.sp || a->g.pstate != b->g.pstate || memcmp(a->v, b->v, sizeof(a->v))) {
        fprintf(stderr, "FAIL %s pass=%u insn=%s opcode=%08x\n", phase, pass,
                c->name, *(const uint32_t *)(uintptr_t)c->fn);
        if (a->g.sp != b->g.sp) fprintf(stderr, "sp got=%llx expected=%llx\n",
                (unsigned long long)a->g.sp, (unsigned long long)b->g.sp);
        for (unsigned i = 0; i < 8; ++i)
            if (a->g.x[i] != b->g.x[i]) fprintf(stderr, "x%u got=%llx expected=%llx\n", i,
                (unsigned long long)a->g.x[i], (unsigned long long)b->g.x[i]);
        for (unsigned r = 0; r < 32; ++r)
            for (unsigned i = 0; i < 16; ++i)
                if (a->v[r][i] != b->v[r][i]) fprintf(stderr, "v%u[%u] got=%02x expected=%02x\n",
                    r, i, a->v[r][i], b->v[r][i]);
        exit(1);
    }
}

static void check_libc(const uint8_t *page, const uint8_t *image, size_t ps)
{
    void *(*volatile copy_fn)(void *, const void *, size_t) = memcpy;
    void *(*volatile move_fn)(void *, const void *, size_t) = memmove;
    int (*volatile cmp_fn)(const void *, const void *, size_t) = memcmp;
    void *(*volatile find_fn)(const void *, int, size_t) = memchr;
    size_t (*volatile len_fn)(const char *) = strlen;
    const uint64_t tags[] = {0, UINT64_C(0xab00000000000000), UINT64_C(0xff00000000000000)};
    uint8_t *scratch = malloc(3 * ps);
    unsigned checks = 0;
    CHECK(scratch);
    for (unsigned tag = 0; tag < 3; ++tag) {
        const uint8_t *src = (const void *)((uintptr_t)page | tags[tag]);
        for (size_t off = 0; off < 32; ++off) {
            size_t len = 2 * ps + 17 - off;
            CHECK(copy_fn(scratch, src + off, len) == scratch);
            CHECK(!cmp_fn(scratch, image + off, len));
            CHECK(move_fn(scratch, src + off, len) == scratch);
            CHECK(!cmp_fn(scratch, image + off, len));
            CHECK(!cmp_fn(src + off, image + off, len));
            CHECK(len_fn((const char *)src + off) == len_fn((const char *)image + off));
            const uint8_t *found = find_fn(src + off, 0x81, len);
            const uint8_t *want = find_fn(image + off, 0x81, len);
            CHECK((found ? ((uintptr_t)found & UINT64_C(0x00ffffffffffffff)) - (uintptr_t)page : UINT64_MAX) ==
                  (want ? (uintptr_t)(want - image) : UINT64_MAX));
            /* Hints have no destination and must remain harmless on AP pages. */
            __asm__ volatile("prfm pldl1keep, [%0, #64]\n\tprfum pldl1keep, [%0, #-1]"
                             :: "r"(src + off + 1) : "memory");
            ++checks;
        }
    }
    free(scratch);
    printf("PASS libc cases=%u memcpy/memmove/memcmp/memchr/strlen/prefetch unaligned+tagged+cross-page\n", checks);
}

static void check_literals(int overlay, size_t ps)
{
    const unsigned count = sizeof(literal_cases) / sizeof(literal_cases[0]);
    struct machine expected[12];
    struct urov_client client;
    struct urov_status status;
    uint8_t *image = mmap(NULL, 3 * ps, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    int fd = (int)syscall(__NR_memfd_create, "urov-load-literal", 1U);
    CHECK(image != MAP_FAILED && fd >= 0 && !ftruncate(fd, (off_t)(3 * ps)) && count == 6);
    for (size_t i = 0; i < 3 * ps; ++i) image[i] = (uint8_t)(i * 13 + i / 31 + 0x80);
    for (unsigned side = 0; side < 2; ++side) {
        uint32_t delta = (uint32_t)(side ? -(int)ps : (int)ps);
        for (unsigned i = 0; i < count; ++i) {
            uint32_t op = *(const uint32_t *)(uintptr_t)literal_cases[i].fn;
            uint32_t code[] = {(op & ~0x00ffffe0U) | (((delta >> 2) & 0x7ffffU) << 5), 0xd65f03c0U};
            memcpy(image + side * 2 * ps + 512 + 32 * i, code, sizeof(code));
        }
    }
    CHECK(pwrite(fd, image, 3 * ps, 0) == (ssize_t)(3 * ps));
    uint8_t *page = mmap(NULL, 3 * ps, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0);
    CHECK(page != MAP_FAILED);
    __builtin___clear_cache((char *)page, (char *)page + 3 * ps);
    for (unsigned side = 0; side < 2; ++side)
        for (unsigned i = 0; i < count; ++i) {
            struct load_case c = literal_cases[i];
            struct uro_load d;
            c.fn = (void (*)(void))(page + side * 2 * ps + 512 + 32 * i);
            struct machine model = initial(&c, page + ps + 256, 0);
            struct machine *want = &expected[side * count + i];
            *want = model;
            uro_load_native(c.fn, want);
            CHECK(!uro_decode(*(const uint32_t *)(uintptr_t)c.fn, &model.g, &d));
            CHECK(d.address == (uintptr_t)page + ps + 512 + 32 * i);
            if (d.vector) uro_load_commit_vector(&d, (const void *)(uintptr_t)d.address, model.v);
            uro_load_commit_gpr(&d, (const void *)(uintptr_t)d.address, model.g.x, &model.g.sp, &model.g.pc);
            compare(&model, want, &c, side, "literal/model");
        }
    if (overlay) {
        uint8_t *real = malloc(ps);
        CHECK(real);
        for (size_t i = 0; i < ps; ++i) real[i] = image[ps + i] ^ 0x5a;
        CHECK(pwrite(fd, real, ps, (off_t)ps) == (ssize_t)ps);
        struct urov_page desc = {page + ps, image + ps, 0, 0};
        CHECK(!urov_client_init(&client, UROV_TEST_KEY));
        CHECK(!urov_register_pages(&client, &desc, 1, &status));
        for (unsigned side = 0; side < 2; ++side)
            for (unsigned i = 0; i < count; ++i) {
                struct load_case c = literal_cases[i];
                c.fn = (void (*)(void))(page + side * 2 * ps + 512 + 32 * i);
                struct machine actual = initial(&c, page + ps + 256, 0);
                uro_load_native(c.fn, &actual);
                compare(&actual, &expected[side * count + i], &c, side, "literal/overlay");
            }
        CHECK(!urov_get_status(&client, &status) && !status.failures && status.hits == 12);
        CHECK(!urov_deactivate(&client));
        free(real);
    }
    CHECK(!munmap(page, 3 * ps) && !munmap(image, 3 * ps));
    close(fd);
    printf("PASS literal native/model=12 live_overlay=%u W/X/LDRSW/S/D/Q forward+backward\n", overlay ? 12 : 0);
}

int main(int argc, char **argv)
{
    const unsigned count = sizeof(load_cases) / sizeof(load_cases[0]), passes = 9;
    const uint64_t tags[] = {0, UINT64_C(0xab00000000000000), UINT64_C(0xff00000000000000)};
    int overlay = argc == 2 && !strcmp(argv[1], "--overlay");
    struct urov_client client;
    struct urov_info info;
    struct urov_status status;
    struct machine *expected = calloc(count * passes, sizeof(*expected));
    uint8_t *supported = calloc(count, 1);
    size_t ps = (size_t)sysconf(_SC_PAGESIZE), offsets[] = {512, ps - 16, 2 * ps - 16};
    unsigned native = 0, skipped = 0, live = 0;
    struct sigaction sa = {.sa_sigaction = illegal, .sa_flags = SA_SIGINFO | SA_ONSTACK};
    stack_t signal_stack = {.ss_size = 128 * 1024};
    int fd;
    uint8_t *image, *page;
    CHECK(argc == 1 || overlay);
    CHECK(expected && supported && (ps == 4096 || ps == 16384));
    setvbuf(stdout, NULL, _IONBF, 0);
    alarm(180);
    signal_stack.ss_sp = mmap(NULL, signal_stack.ss_size, PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(signal_stack.ss_sp != MAP_FAILED && !sigaltstack(&signal_stack, NULL));
    CHECK(!sigaction(SIGILL, &sa, NULL));
    CHECK(!sigaction(SIGSEGV, &sa, NULL));
    CHECK(!sigaction(SIGBUS, &sa, NULL));
    fd = (int)syscall(__NR_memfd_create, "urov-load-matrix", 1U);
    CHECK(fd >= 0 && !ftruncate(fd, (off_t)(3 * ps)));
    image = mmap(NULL, 3 * ps, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(image != MAP_FAILED); /* ABI takes untagged user buffers. */
    for (size_t i = 0; i < 3 * ps; ++i) image[i] = (uint8_t)(i * 131U + i / 17U + 0x81U);
    CHECK(pwrite(fd, image, 3 * ps, 0) == (ssize_t)(3 * ps));
    page = mmap(NULL, 3 * ps, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0);
    CHECK(page != MAP_FAILED);
    for (unsigned pass = 0; pass < passes; ++pass) {
        for (unsigned i = 0; i < count; ++i) {
            const struct load_case *c = &load_cases[i];
            struct machine m = initial(c, page + offsets[pass % 3], tags[pass / 3]);
            struct machine *want = &expected[pass * count + i];
            struct uro_load d;
            uint32_t opcode = *(const uint32_t *)(uintptr_t)c->fn;
            CHECK(!uro_decode(opcode, &m.g, &d));
            uint64_t address = d.address & UINT64_C(0x00ffffffffffffff);
            CHECK(d.total && address >= (uintptr_t)page &&
                  address + d.total <= (uintptr_t)page + 3 * ps);
            *want = m;
            fault_pc = (uintptr_t)c->fn;
            probe_ill = 1;
            saw_ill = 0;
            uro_load_native(c->fn, want);
            probe_ill = 0;
            if (saw_ill) {
                if (!pass) { ++skipped; printf("SKIP CPU %s\n", c->name); }
                continue;
            }
            supported[i] = 1;
            if (d.vector) uro_load_commit_vector(&d, (const uint8_t *)(uintptr_t)d.address, m.v);
            uro_load_commit_gpr(&d, (const uint8_t *)(uintptr_t)d.address, m.g.x, &m.g.sp, &m.g.pc);
            compare(&m, want, c, pass, "model/native");
            CHECK(m.g.pc == (uintptr_t)c->fn + 4 && m.g.sp == want->g.sp);
            ++native;
        }
    }
    printf("PASS native/model cases=%u comparisons=%u cpu_skipped=%u plan_bytes=%zu\n",
           count, native, skipped, sizeof(struct uro_load));
    if (overlay) {
        struct urov_page pages[2] = {{page, image, 0, 0}, {page + ps, image + ps, 0, 0}};
        uint8_t *real = malloc(2 * ps);
        CHECK(real);
        for (size_t i = 0; i < 2 * ps; ++i) real[i] = image[i] ^ 0x5a;
        /* Third page stays native; pass 1 crosses two managed pages, pass 2
         * crosses a managed/native boundary. Both must match the hardware. */
        CHECK(pwrite(fd, real, 2 * ps, 0) == (ssize_t)(2 * ps));
        CHECK(!urov_client_init(&client, UROV_TEST_KEY));
        CHECK(!urov_query(&client, &info) && info.state == UROV_Z_INACTIVE);
        {
            int rc = urov_register_pages(&client, pages, 2, &status);
            if (rc) fprintf(stderr, "REGISTER rc=%d\n", rc);
            CHECK(!rc);
        }
        for (unsigned pass = 0; pass < passes; ++pass) {
            for (unsigned i = 0; i < count; ++i) {
                struct machine m;
                if (!supported[i]) continue;
                m = initial(&load_cases[i], page + offsets[pass % 3], tags[pass / 3]);
                uro_load_native(load_cases[i].fn, &m);
                compare(&m, &expected[pass * count + i], &load_cases[i], pass, "overlay/native");
                ++live;
            }
        }
        check_libc(page, image, ps);
        CHECK(!urov_get_status(&client, &status) && !status.failures);
        CHECK(status.hits > 0);
        {
            unsigned failed = 0;
            CHECK(!mprotect(page + 2 * ps, ps, PROT_NONE));
            for (unsigned i = 0; i < count; ++i) {
                const struct load_case *c = &load_cases[i];
                int pair = !strcmp(c->name, "ldp x2, x3, [x0], #16");
                int vector = !strcmp(c->name, "ld4 {v0.16b, v1.16b, v2.16b, v3.16b}, [x0], #64");
                struct machine m, keep;
                if (!pair && !vector) continue;
                for (unsigned tag = 0; tag < 3; ++tag) {
                    m = initial(c, page + 2 * ps - (pair ? 8 : 16), tags[tag]);
                    keep = m;
                    fault_pc = (uintptr_t)c->fn;
                    saw_fault = 0;
                    probe_fault = 1;
                    uro_load_native(c->fn, &m);
                    probe_fault = 0;
                    CHECK(saw_fault);
                    compare(&m, &keep, c, tag, "failed read preserves destinations/writeback");
                    ++failed;
                }
            }
            CHECK(failed == 6);
            CHECK(!urov_get_status(&client, &status) && status.failures == failed);
            CHECK(!mprotect(page + 2 * ps, ps, PROT_READ | PROT_EXEC));
            printf("PASS unreadable neighbour: %u expected faults, GPR/SIMD/writeback preserved\n", failed);
        }
        CHECK(!urov_deactivate(&client));
        CHECK(!memcmp(page, real, 2 * ps));
        printf("PASS live overlay comparisons=%u hits=%llu expected_failures=%llu cross_page=managed+native tags=00,ab,ff SP=checked\n",
               live, (unsigned long long)status.hits, (unsigned long long)status.failures);
        free(real);
    }
    CHECK(!munmap(page, 3 * ps));
    close(fd);
    CHECK(!munmap(image, 3 * ps));
    free(supported); free(expected);
    check_literals(overlay, ps);
    CHECK(!sigaltstack(&(stack_t){.ss_flags = SS_DISABLE}, NULL));
    CHECK(!munmap(signal_stack.ss_sp, signal_stack.ss_size));
    return 0;
}
