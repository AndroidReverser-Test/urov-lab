/* SPDX-License-Identifier: GPL-2.0-or-later */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <pthread.h>
#include <sched.h>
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

/* Fixed-work throughput includes every worker's completion, including any
 * oversubscription. Each worker is pinned to one CPU from the caller's mask.
 * SET checks are per call: two separate readers may honestly see different
 * generations, but one returned byte range must never mix generations. */
extern uint64_t throughput_read(const void *);
static struct urov_client client;
static size_t ps;
static int cpus[CPU_SETSIZE];
static unsigned ncpus;
static int bench;
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "FAIL line=%d: %s errno=%d\n", \
    __LINE__, #x, errno); exit(1); } } while (0)
enum { MAX_THREADS = 80, MAX_ROUNDS = 7, MAX_SET_SAMPLES = 512 };

struct fixture {
    unsigned char *page, *image;
    unsigned count;
    struct urov_status status;
};
struct native_target {
    pid_t pid;
    int finish;
    unsigned char *address;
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
static void barrier(pthread_barrier_t *b)
{
    int rc = pthread_barrier_wait(b);
    CHECK(!rc || rc == PTHREAD_BARRIER_SERIAL_THREAD);
}
static void pin(unsigned index)
{
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpus[index % ncpus], &set);
    CHECK(!sched_setaffinity(0, sizeof(set), &set));
}
static void affinity_init(void)
{
    cpu_set_t set;
    CHECK(!sched_getaffinity(0, sizeof(set), &set));
    printf("CONFIG mode=%s page=%zu cpus=", bench ? "bench" : "check", ps);
    for (unsigned i = 0; i < CPU_SETSIZE; ++i)
        if (CPU_ISSET(i, &set)) {
            printf("%s%u", ncpus ? "," : "", i);
            cpus[ncpus++] = (int)i;
        }
    CHECK(ncpus);
    puts(" frequency=unlocked clock=monotonic");
}
static void create(struct fixture *f, unsigned count)
{
    struct urov_page *desc = calloc(count, sizeof(*desc));
    int fd = (int)syscall(__NR_memfd_create, "urov-throughput", 1U);
    CHECK(desc && fd >= 0 && !ftruncate(fd, (off_t)(count * ps)));
    f->count = count;
    f->image = mmap(NULL, count * ps, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(f->image != MAP_FAILED);
    memset(f->image, 0x21, count * ps);
    for (unsigned i = 0; i < count; ++i) {
        const uint32_t code[] = {0xd5033f5fU, 0x39400000U, 0xd65f03c0U};
        memcpy(f->image + i * ps, code, sizeof(code));
    }
    CHECK(pwrite(fd, f->image, count * ps, 0) == (ssize_t)(count * ps));
    f->page = mmap(NULL, count * ps, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0);
    CHECK(f->page != MAP_FAILED);
    close(fd);
    for (unsigned i = 0; i < count; ++i) {
        memset(f->image + i * ps, 0x61 + i, ps);
        desc[i] = (struct urov_page){f->page + i * ps, f->image + i * ps, 0, 0};
    }
    CHECK(!urov_register_pages(&client, desc, count, &f->status));
    free(desc);
}
static void destroy(struct fixture *f)
{
    CHECK(!urov_get_status(&client, &f->status) && !f->status.failures);
    CHECK(!urov_deactivate(&client));
    CHECK(!munmap(f->page, f->count * ps));
    CHECK(!munmap(f->image, f->count * ps));
}
static struct native_target native_create(void)
{
    struct native_target target;
    int ready[2], finish[2];
    char token;
    /* Fork BEFORE registration. This child's mm is not in the owner or
     * inherited-overlay registry, even though its virtual address is known. */
    target.address = mmap(NULL, ps, PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(target.address != MAP_FAILED && !pipe(ready) && !pipe(finish));
    memset(target.address, 0x47, ps);
    target.pid = fork();
    CHECK(target.pid >= 0);
    if (!target.pid) {
        alarm(240);
        close(ready[0]);
        close(finish[1]);
        CHECK(write(ready[1], "r", 1) == 1);
        close(ready[1]);
        CHECK(read(finish[0], &token, 1) == 0);
        close(finish[0]);
        _exit(0);
    }
    close(ready[1]);
    close(finish[0]);
    CHECK(read(ready[0], &token, 1) == 1);
    close(ready[0]);
    target.finish = finish[1];
    return target;
}
static void native_destroy(struct native_target *target)
{
    int status;
    close(target->finish);
    CHECK(waitpid(target->pid, &status, 0) == target->pid &&
          WIFEXITED(status) && !WEXITSTATUS(status));
    CHECK(!munmap(target->address, ps));
}

struct read_worker {
    pthread_barrier_t *sync;
    const void *address;
    uint64_t expected, calls;
    uint64_t times[MAX_ROUNDS];
    unsigned id, loops, rounds;
    pid_t remote_pid; /* zero = direct load; nonzero = unrelated readv */
    unsigned errors, busy;
};
static uint64_t read_value(struct read_worker *w)
{
    uint64_t value = 0;
    if (!w->remote_pid) return throughput_read(w->address);
    struct iovec local = {&value, sizeof(value)};
    struct iovec remote = {(void *)w->address, sizeof(value)};
    if (process_vm_readv(w->remote_pid, &local, 1, &remote, 1, 0) != sizeof(value)) {
        ++w->errors;
        w->busy += errno == EBUSY;
    }
    return value;
}
static void *read_worker_main(void *arg)
{
    struct read_worker *w = arg;
    pin(w->id);
    /* All workers warm the same read path. Keep each check outside the timed
     * fixed-work loop; verify its accumulated value after the sample. */
    uint64_t warm_end = now() + (bench ? UINT64_C(100000000) : UINT64_C(1000000));
    do {
        uint64_t sum = 0;
        for (unsigned i = 0; i < 128; ++i) sum += read_value(w);
        w->calls += 128;
        if (sum != w->expected * 128) ++w->errors;
    } while (now() < warm_end);
    barrier(w->sync); /* warmup is outside every timed round */
    for (unsigned r = 0; r < w->rounds; ++r) {
        uint64_t sum = 0, start;
        barrier(w->sync);
        start = now();
        for (unsigned i = 0; i < w->loops; ++i) sum += read_value(w);
        w->times[r] = now() - start;
        w->calls += w->loops;
        if (sum != w->expected * w->loops) ++w->errors;
        barrier(w->sync);
    }
    return NULL;
}
static void reads(struct fixture *f, const struct native_target *target,
                  unsigned threads, int separate, const char *state)
{
    pthread_t tid[MAX_THREADS];
    struct read_worker workers[MAX_THREADS] = {{0}};
    pthread_barrier_t sync;
    uint64_t elapsed[MAX_ROUNDS], longest[MAX_ROUNDS], total_calls = 0;
    struct urov_status before, after;
    unsigned errors = 0, busy = 0;
    unsigned rounds = bench && threads <= 8 ? MAX_ROUNDS : 1;
    unsigned loops = threads > 8 ? 512 : bench ? 32768 : 2048;
    CHECK(threads && threads <= MAX_THREADS);
    CHECK(!pthread_barrier_init(&sync, NULL, threads + 1U));
    if (f) CHECK(!urov_get_status(&client, &before));
    for (unsigned i = 0; i < threads; ++i) {
        unsigned page = separate ? i : 0;
        CHECK(target || page < f->count);
        workers[i] = (struct read_worker){
            .sync = &sync, .id = i, .loops = loops, .rounds = rounds,
            .address = target ? target->address : f->page + page * ps + 128,
            .expected = word(target ? 0x47 : 0x61 + page),
            .remote_pid = target ? target->pid : 0
        };
        CHECK(!pthread_create(&tid[i], NULL, read_worker_main, &workers[i]));
    }
    barrier(&sync);
    for (unsigned r = 0; r < rounds; ++r) {
        uint64_t start = now();
        /* Time the release and completion barriers as well as the loads:
         * the controller cannot undercount workers that finish before it
         * gets scheduled again on an oversubscribed CPU. */
        barrier(&sync);
        barrier(&sync);
        elapsed[r] = now() - start;
        longest[r] = 0;
        for (unsigned i = 0; i < threads; ++i)
            if (workers[i].times[r] > longest[r]) longest[r] = workers[i].times[r];
        /* Include scheduler delay seen by the controller after release, and
         * never undercount a worker that ran before the controller woke. */
        if (elapsed[r] < longest[r]) elapsed[r] = longest[r];
    }
    for (unsigned i = 0; i < threads; ++i) {
        CHECK(!pthread_join(tid[i], NULL));
        total_calls += workers[i].calls;
        errors += workers[i].errors;
        busy += workers[i].busy;
    }
    CHECK(!pthread_barrier_destroy(&sync));
    if (errors || busy)
        fprintf(stderr, "READ_ERRORS path=%s state=%s threads=%u errors=%u busy=%u checked_calls=%" PRIu64 "\n",
                target ? "unrelated_readv" : "direct", state, threads, errors, busy, total_calls);
    CHECK(!errors && !busy);
    if (f) {
        CHECK(!urov_get_status(&client, &after) && !after.failures);
        if (!target) CHECK(after.hits - before.hits == total_calls);
        else CHECK(after.hits == before.hits);
    }
    qsort(elapsed, rounds, sizeof(*elapsed), compare);
    double calls = (double)threads * loops;
    printf("%s path=%s state=%s threads=%u pages=%s loops=%u rounds=%u "
           "median_ns_per_op=%.3f million_ops_per_s=%.3f min_round_ns=%" PRIu64
           " max_round_ns=%" PRIu64 " checked_calls=%" PRIu64 " errors=%u busy=%u\n",
           bench ? "BENCH" : "CHECK", target ? "unrelated_readv" : "direct",
           state, threads, target ? "native" : separate ? "distinct" : "shared",
           loops, rounds, elapsed[rounds / 2] / calls,
           calls * 1000.0 / elapsed[rounds / 2], elapsed[0], elapsed[rounds - 1],
           total_calls, errors, busy);
}

struct set_run { int stop; };
struct set_reader {
    struct set_run *run;
    pthread_barrier_t *sync;
    const unsigned char *page;
    size_t length;
    unsigned channel;
    uint64_t reads;
    unsigned errors;
};
static int uniform(const unsigned char *p, size_t n)
{
    unsigned char byte = p[0];
    if (byte != 0x61 && byte != 0x72) return 0;
    for (size_t i = 1; i < n; ++i) if (p[i] != byte) return 0;
    return 1;
}
static void *set_reader_main(void *arg)
{
    struct set_reader *r = arg;
    unsigned char bytes[16384];
    const unsigned char *source = r->page + (r->length == 8 ? 128 : 0);
    int fd = r->channel == 1 ? open("/proc/self/mem", O_RDONLY | O_CLOEXEC) : -1;
    struct iovec local = {bytes, r->length}, remote = {(void *)source, r->length};
    CHECK(r->channel != 1 || fd >= 0);
    memset(bytes, 0, sizeof(bytes));
    pin(r->channel);
    barrier(r->sync);
    while (!__atomic_load_n(&r->run->stop, __ATOMIC_ACQUIRE)) {
        int okay;
        if (!r->channel) {
            uint64_t v = throughput_read(r->page + 128);
            okay = v == word(0x61) || v == word(0x72);
        } else if (r->channel == 1) {
            okay = pread(fd, bytes, r->length, (off_t)(uintptr_t)source) == (ssize_t)r->length;
            okay = okay && uniform(bytes, r->length);
        } else {
            okay = process_vm_readv(getpid(), &local, 1, &remote, 1, 0) == (ssize_t)r->length;
            okay = okay && uniform(bytes, r->length);
        }
        ++r->reads;
        if (!okay) ++r->errors;
    }
    if (fd >= 0) close(fd);
    return NULL;
}
static void set_one(struct fixture *f, unsigned length, unsigned *busy)
{
    int rc;
    unsigned retries = 0;
    do {
        rc = urov_set_page(&client, 0, f->status.generation, length == 8 ? 128 : 0,
                           f->image, length, &f->status);
        if (rc == -EBUSY) { ++*busy; ++retries; sched_yield(); }
    } while (rc == -EBUSY && retries < 10000);
    if (rc) fprintf(stderr, "SET rc=%d length=%u generation=%" PRIu64 "\n",
                    rc, length, f->status.generation);
    CHECK(!rc);
}
static void sets(struct fixture *f, unsigned length, unsigned channels)
{
    struct set_run run = {0};
    struct set_reader readers[3] = {{0}};
    pthread_t tid[3];
    pthread_barrier_t sync;
    uint64_t samples[MAX_SET_SAMPLES];
    unsigned count = bench ? MAX_SET_SAMPLES : 128;
    unsigned busy = 0;
    CHECK(!pthread_barrier_init(&sync, NULL, channels + 1));
    memset(f->image, 0x61, ps);
    set_one(f, length, &busy);
    for (unsigned i = 0; i < channels; ++i) {
        readers[i] = (struct set_reader){.run = &run, .sync = &sync,
            .page = f->page, .length = length, .channel = i};
        CHECK(!pthread_create(&tid[i], NULL, set_reader_main, &readers[i]));
    }
    barrier(&sync);
    if (channels) usleep(bench ? 100000 : 10000);
    for (unsigned i = 0; i < count + 32U; ++i) {
        memset(f->image, i & 1U ? 0x61 : 0x72, length);
        uint64_t start = now();
        set_one(f, length, &busy);
        uint64_t elapsed = now() - start;
        if (i >= 32) samples[i - 32] = elapsed;
    }
    __atomic_store_n(&run.stop, 1, __ATOMIC_RELEASE);
    for (unsigned i = 0; i < channels; ++i) {
        CHECK(!pthread_join(tid[i], NULL));
        CHECK(readers[i].reads && !readers[i].errors);
    }
    CHECK(!pthread_barrier_destroy(&sync));
    CHECK(!urov_get_status(&client, &f->status) && !f->status.failures);
    qsort(samples, count, sizeof(*samples), compare);
    printf("%s path=set bytes=%u readers=%u samples=%u p50_ns=%" PRIu64
           " p95_ns=%" PRIu64 " p99_ns=%" PRIu64 " max_ns=%" PRIu64
           " busy_retries=%u direct_checks=%" PRIu64 " proc_checks=%" PRIu64
           " readv_checks=%" PRIu64 " errors=0\n", bench ? "BENCH" : "CHECK",
           length, channels, count, samples[(count * 50U - 1) / 100U],
           samples[(count * 95U - 1) / 100U], samples[(count * 99U - 1) / 100U],
           samples[count - 1], busy, readers[0].reads, readers[1].reads, readers[2].reads);
}
int main(int argc, char **argv)
{
    enum { ALL, DIRECT, SET, NATIVE } selection = ALL;
    setvbuf(stdout, NULL, _IONBF, 0);
    alarm(180);
    for (int i = 1; i < argc; ++i) {
        if (!strcmp(argv[i], "--bench")) bench = 1;
        else if (!strcmp(argv[i], "--check")) bench = 0;
        else if (!strcmp(argv[i], "--direct")) selection = DIRECT;
        else if (!strcmp(argv[i], "--set")) selection = SET;
        else if (!strcmp(argv[i], "--native")) selection = NATIVE;
        else { fprintf(stderr, "usage: %s [--check|--bench] [--direct|--set|--native]\n", argv[0]); return 2; }
    }
    ps = (size_t)sysconf(_SC_PAGESIZE);
    CHECK(ps == 4096 || ps == 16384);
    CHECK(!urov_client_init(&client, UROV_TEST_KEY));
    struct urov_info info;
    CHECK(!urov_query(&client, &info) && info.state == UROV_Z_INACTIVE);
    affinity_init();
    struct native_target target = native_create();
    if (selection == ALL || selection == NATIVE) {
        reads(NULL, &target, 1, 0, "inactive");
        reads(NULL, &target, MAX_THREADS, 0, "inactive");
    }
    struct fixture f;
    create(&f, 8);
    if (selection == ALL || selection == NATIVE) {
        reads(&f, &target, 1, 0, "active");
        reads(&f, &target, MAX_THREADS, 0, "active");
    }
    if (selection == ALL || selection == DIRECT)
        for (unsigned separate = 0; separate < 2; ++separate)
            for (unsigned threads = 1; threads <= 8; threads *= 2)
                reads(&f, NULL, threads, (int)separate, "active");
    if (selection == ALL || selection == SET)
        for (unsigned channels = 0; channels <= 3; channels += 3) {
            sets(&f, 8, channels);
            sets(&f, (unsigned)ps, channels);
        }
    destroy(&f);
    native_destroy(&target);
    urov_client_destroy(&client);
    puts("PASS throughput/SET/native-reader checks (80-thread run does not guarantee simultaneous slot saturation)");
    return 0;
}
