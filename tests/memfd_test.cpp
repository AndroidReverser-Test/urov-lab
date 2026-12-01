// Linux/Android test of the production Dobby memfd helper, including failures.
#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <limits.h>
#include <limits>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#include <dirent.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

static int fault, random_calls, truncates, closes;
static long checked_syscall(long nr, ...) {
    va_list ap;
    va_start(ap, nr);
    long result;
    if (nr == __NR_getrandom) {
        void *p = va_arg(ap, void *);
        size_t n = va_arg(ap, size_t);
        int flags = va_arg(ap, int);
        random_calls++;
        if (fault == 1) { errno = EACCES; result = -1; }
        else if (fault == 2) result = 0;
        else if (fault == 3 && random_calls == 1) { errno = EINTR; result = -1; }
        else result = syscall(nr, p, fault == 3 && n > 2 ? size_t(2) : n, flags);
    } else {
        assert(nr == __NR_memfd_create);
        const char *name = va_arg(ap, const char *);
        unsigned flags = va_arg(ap, unsigned);
        size_t n = strlen(name);
        assert(n >= 5 && n <= 15 && flags == 1);
        for (size_t i = 0; i < n; i++) assert(name[i] >= 'a' && name[i] <= 'z');
        if (fault == 4) { errno = EMFILE; result = -1; }
        else result = syscall(nr, name, flags);
    }
    va_end(ap);
    return result;
}
static int checked_truncate(int fd, off_t size) {
    truncates++;
    if (fault == 5) { errno = ENOSPC; return -1; }
    if (fault == 6 && truncates == 1) { errno = EINTR; return -1; }
    return ftruncate(fd, size);
}
static void *checked_map(void *addr, size_t size, int prot, int flags, int fd, off_t off) {
    assert(fd >= 0 && !(flags & MAP_ANONYMOUS));
    if (fault == 7) { errno = ENOMEM; return MAP_FAILED; }
    return mmap(addr, size, prot, flags, fd, off);
}
static int checked_close(int fd) { closes++; return close(fd); }
#define syscall checked_syscall
#define ftruncate checked_truncate
#define mmap checked_map
#define close checked_close
#include "../Dobby/common/linux/memfd.h"
#undef syscall
#undef ftruncate
#undef mmap
#undef close

static int fds() {
    DIR *dir = opendir("/proc/self/fd"); assert(dir);
    int n = 0;
    while (readdir(dir)) n++;
    closedir(dir); return n;
}
static unsigned check_mapping(void *ptr, char *name) {
    FILE *maps = fopen("/proc/self/maps", "re"); assert(maps);
    char line[512], perms[5], path[256];
    unsigned long start, end;
    unsigned length = 0;
    while (fgets(line, sizeof(line), maps)) {
        if (sscanf(line, "%lx-%lx %4s %*s %*s %*s %255[^\n]", &start, &end, perms, path) != 4 ||
            (uintptr_t)ptr < start || (uintptr_t)ptr >= end) continue;
        assert(!strncmp(path, "/memfd:", 7));
        while (path[7 + length] >= 'a' && path[7 + length] <= 'z') length++;
        assert(length >= 5 && length <= 15 && !strcmp(path + 7 + length, " (deleted)"));
        strcpy(name, path); break;
    }
    fclose(maps); assert(length); return length;
}
int main() {
    size_t page = (size_t)sysconf(_SC_PAGESIZE);
    int baseline = fds();
    unsigned lengths = 0;
    char previous[256] = "", name[256];
    for (int i = 0; i < 512; i++) {
        auto p = (unsigned char *)DobbyMapMemfd(nullptr, page, PROT_NONE, i & 1 ? MAP_SHARED : MAP_PRIVATE);
        assert(p != MAP_FAILED);
        lengths |= 1U << (check_mapping(p, name) - 5);
        assert(strcmp(name, previous)); strcpy(previous, name);
        assert(mprotect(p, page, PROT_READ | PROT_EXEC) == 0);
        for (size_t j = 0; j < page; j++) assert(!p[j]);
        assert(mprotect(p, page, PROT_READ | PROT_WRITE | PROT_EXEC) == 0);
        p[page - 1] = 42;
        assert(mprotect(p, page, PROT_READ | PROT_EXEC) == 0);
        assert(p[page - 1] == 42);
        assert(mprotect(p, page, PROT_READ | PROT_WRITE | PROT_EXEC) == 0);
        p[0] = 99;
        assert(mprotect(p, page, PROT_READ | PROT_EXEC) == 0);
        assert(p[0] == 99 && munmap(p, page) == 0);
    }
    assert(lengths == 0x7ff && fds() == baseline);
    auto private_page = (unsigned char *)DobbyMapMemfd(nullptr, page, 3, MAP_PRIVATE);
    assert(private_page != MAP_FAILED);
    private_page[0] = 17;
    pid_t child = fork(); assert(child >= 0);
    if (!child) { private_page[0] = 29; _exit(private_page[0] == 29 ? 0 : 1); }
    int status;
    assert(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    assert(private_page[0] == 17 && munmap(private_page, page) == 0);
    assert(DobbyMapMemfd(nullptr, 0, 3, MAP_SHARED) == MAP_FAILED && errno == EINVAL);
    for (fault = 1; fault <= 7; fault++) {
        random_calls = truncates = closes = 0;
        void *p = DobbyMapMemfd(nullptr, page, 3, MAP_SHARED);
        if (fault == 3 || fault == 6) {
            assert(p != MAP_FAILED && closes == 1);
            if (fault == 3) assert(random_calls == 9);
            if (fault == 6) assert(truncates == 2);
            assert(munmap(p, page) == 0);
        } else {
            assert(p == MAP_FAILED);
            const int errors[] = {0, EACCES, EIO, 0, EMFILE, ENOSPC, 0, ENOMEM};
            assert(errno == errors[fault] && closes == (fault >= 5));
        }
        assert(fds() == baseline);
    }
    puts("PASS Dobby memfd: 512 real mappings, names, zero-fill, RX/RWX, private fork, short RNG/EINTR, failures, no fd leaks");
}
