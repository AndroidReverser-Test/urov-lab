/* Native manual-loader fixture: inspect VMAs while the borrowed stack is live. */
#define _GNU_SOURCE
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static _Thread_local int initial = 7;
static _Thread_local unsigned char tls_zero[8193] __attribute__((aligned(65536)));
static volatile unsigned char bss[131072];

static int mapping(const char *kind, uintptr_t address, int memfd, int print)
{
    FILE *maps = fopen("/proc/self/maps", "re");
    char line[512], perms[5], name[256];
    unsigned long first, last;
    int ok = 0;
    if (!maps) return 0;
    while (fgets(line, sizeof(line), maps)) {
        if (sscanf(line, "%lx-%lx %4s %*s %*s %*s %255[^\n]", &first, &last, perms, name) != 4 ||
            address < first || address >= last) continue;
        size_t n = 0;
        if (!strncmp(name, "/memfd:", 7)) {
            while (name[7 + n] >= 'a' && name[7 + n] <= 'z') n++;
            ok = n >= 5 && n <= 15 && !strcmp(name + 7 + n, " (deleted)");
        } else ok = !memfd && strstr(name, "libmemfd-probe.so") != NULL;
        if (print) printf("MAP %s addr=%lx perms=%s name=%s ok=%d\n", kind, address, perms, name, ok);
        break;
    }
    fclose(maps);
    return ok;
}

static int sample(int print)
{
    if (initial != 7 || tls_zero[8192] || ((uintptr_t)tls_zero & 65535)) return 1;
    if (!mapping("tls", (uintptr_t)&initial, 1, print)) return 1;
    initial = 19;
    tls_zero[8192] = 71;
    return 0;
}
static void *worker(void *unused)
{
    (void)unused;
    return (void *)(uintptr_t)sample(0);
}
__attribute__((constructor)) static void initialize(void)
{
    unsigned failed = sample(1);
    const char *mode = getenv("UROV_EXPECT_CODE_MEMFD");
    int memfd_code = !mode || strcmp(mode, "0");
    failed += !mapping("stack", (uintptr_t)&failed, 1, 1);
    failed += !mapping("code", (uintptr_t)initialize, memfd_code, 1);
    failed += !mapping("bss", (uintptr_t)&bss[sizeof(bss) - 1], 1, 1);
    for (size_t i = 0; i < sizeof(bss); i++) failed += bss[i] != 0;
    bss[sizeof(bss) - 1] = 42;
    pthread_t threads[8];
    unsigned created = 0;
    for (; created < 8; created++)
        if (pthread_create(&threads[created], NULL, worker, NULL)) { failed++; break; }
    for (unsigned i = 0; i < created; i++) {
        void *result;
        if (pthread_join(threads[i], &result)) failed++;
        else failed += (unsigned)(uintptr_t)result;
    }
    failed += initial != 19 || tls_zero[8192] != 71 || bss[sizeof(bss) - 1] != 42;
    printf("MEMFD_LOADER failed=%u threads=%u\n", failed, created);
    fflush(stdout);
}
