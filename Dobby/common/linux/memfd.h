#pragma once

#include <errno.h>
#include <stdint.h>
#include <limits.h>
#include <limits>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

// memfd_create adds "memfd:" itself. Passing that prefix here would duplicate
// it in /proc/*/maps. No anonymous fallback: callers must handle failure.
static inline void *DobbyMapMemfd(void *address, size_t size, int prot, int flags) {
  if (!size || size > static_cast<uint64_t>(std::numeric_limits<off_t>::max())) {
    errno = EINVAL;
    return MAP_FAILED;
  }
  unsigned char random[16];
  size_t done = 0;
  while (done < sizeof(random)) {
    long n = syscall(__NR_getrandom, random + done, sizeof(random) - done, 0);
    if (n < 0 && errno == EINTR)
      continue;
    if (n <= 0) {
      if (!n)
        errno = EIO;
      return MAP_FAILED;
    }
    done += static_cast<size_t>(n);
  }
  char name[16];
  size_t length = 5 + random[0] % 11;
  for (size_t i = 0; i < length; ++i)
    name[i] = 'a' + random[i + 1] % 26;
  name[length] = '\0';
  int fd = static_cast<int>(syscall(__NR_memfd_create, name, 1U /* MFD_CLOEXEC */));
  if (fd < 0)
    return MAP_FAILED;
  int rc;
  do {
    rc = ftruncate(fd, static_cast<off_t>(size));
  } while (rc < 0 && errno == EINTR);
  void *result = rc ? MAP_FAILED : mmap(address, size, prot, flags, fd, 0);
  int error = errno;
  close(fd); // the VMA owns the backing reference; never retain an application fd
  errno = error;
  return result;
}
