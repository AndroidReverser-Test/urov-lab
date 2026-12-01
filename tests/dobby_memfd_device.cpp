// Exercise the platform allocator with ordinary data pages in this process.
#include "PlatformUnifiedInterface/platform.h"

#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdio.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static int fd_count() {
  DIR *dir = opendir("/proc/self/fd");
  assert(dir);
  int count = 0;
  while (readdir(dir))
    ++count;
  assert(closedir(dir) == 0);
  return count;
}

static void wait_success(pid_t child) {
  int status;
  assert(waitpid(child, &status, 0) == child);
  assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

// Install the filter in a child so the next case gets an unmodified process.
static void check_allocation_failure(size_t size, unsigned syscall_nr, unsigned error) {
  const pid_t child = fork();
  assert(child >= 0);
  if (child == 0) {
    const int initial_fds = fd_count();
    struct sock_filter instructions[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, syscall_nr, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | error),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog filter = {sizeof(instructions) / sizeof(instructions[0]), instructions};
    assert(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0);
    assert(prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &filter) == 0);
    assert(!OSMemory::Allocate(size, kReadWrite));
    assert(errno == static_cast<int>(error));
    assert(fd_count() == initial_fds);
    _exit(0);
  }
  wait_success(child);
}

int main() {
  const int page = OSMemory::PageSize();
  assert(page > 0);
  const size_t size = 2 * static_cast<size_t>(page);
  const int initial_fds = fd_count();
  assert(!OSMemory::Allocate(0, kReadWrite) && errno == EINVAL);
  check_allocation_failure(size, __NR_memfd_create, EMFILE);
  check_allocation_failure(size, __NR_ftruncate, ENOSPC);

  auto bytes = static_cast<unsigned char *>(OSMemory::Allocate(size, kReadWrite));
  assert(bytes && fd_count() == initial_fds);
  for (size_t i = 0; i < size; ++i)
    assert(bytes[i] == 0);
  bytes[0] = 17;
  bytes[size - 1] = 29;

  // Collision must leave both the current mapping and its data intact.
  assert(!OSMemory::Allocate(size, kNoAccess, bytes));
  assert(errno == EEXIST && bytes[0] == 17 && bytes[size - 1] == 29);
  const pid_t child = fork();
  assert(child >= 0);
  if (child == 0) {
    volatile unsigned char *child_bytes = bytes;
    assert(child_bytes[0] == 17 && child_bytes[size - 1] == 29);
    child_bytes[0] = 31;
    child_bytes[size - 1] = 43;
    _exit(child_bytes[0] == 31 && child_bytes[size - 1] == 43 ? 0 : 1);
  }
  wait_success(child);
  assert(bytes[0] == 17 && bytes[size - 1] == 29);
  assert(OSMemory::SetPermission(bytes, size, kRead));
  assert(OSMemory::Free(bytes, size));
  assert(fd_count() == initial_fds);
  puts("PASS OSMemory data pages: zero fill, fixed-address collision, private fork, EMFILE/ENOSPC, fd cleanup");
}
