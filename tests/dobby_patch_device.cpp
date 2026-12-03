// Exercise the linked Dobby implementation with real Android page permissions
// and instruction-cache maintenance. No other thread executes these fixtures.
#include "dobby.h"
#include <algorithm>
#include <assert.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

static constexpr unsigned kCount = 16, kStride = 32, kSamples = 128;
static uint64_t now() {
  timespec t;
  assert(!clock_gettime(CLOCK_MONOTONIC, &t));
  return (uint64_t)t.tv_sec * UINT64_C(1000000000) + t.tv_nsec;
}
static void check_rx(const void *p) {
  FILE *maps = fopen("/proc/self/maps", "re");
  assert(maps);
  char line[512], perm[5];
  uintptr_t lo, hi;
  bool found = false;
  while (fgets(line, sizeof(line), maps)) {
    if (sscanf(line, "%" SCNxPTR "-%" SCNxPTR " %4s", &lo, &hi, perm) != 3)
      continue;
    if ((uintptr_t)p >= lo && (uintptr_t)p < hi) {
      assert(perm[0] == 'r' && perm[1] == '-' && perm[2] == 'x');
      found = true;
      break;
    }
  }
  assert(!fclose(maps) && found);
}
static void check_code(uint8_t *code, unsigned value) {
  for (unsigned i = 0; i < kCount; ++i) {
    auto function = reinterpret_cast<unsigned (*)()>(code + i * kStride);
    assert(function() == value + i);
  }
}
static void prepare(uint8_t *code, uint32_t source[kCount][2],
                    DobbyCodePatchItem items[kCount], unsigned value, bool reverse) {
  for (unsigned i = 0; i < kCount; ++i) {
    // MOVZ W0, #imm16; RET
    source[i][0] = UINT32_C(0x52800000) | ((value + i) << 5);
    source[i][1] = UINT32_C(0xd65f03c0);
    unsigned slot = reverse ? kCount - 1 - i : i;
    items[slot] = {code + i * kStride,
                   reinterpret_cast<const uint8_t *>(source[i]), sizeof(source[i])};
  }
}
int main() {
  setvbuf(stdout, nullptr, _IONBF, 0);
  alarm(60);
  const size_t page = (size_t)sysconf(_SC_PAGESIZE);
  assert(page == 4096 || page == 16384);
  auto code = static_cast<uint8_t *>(mmap(nullptr, 2 * page, PROT_READ | PROT_WRITE,
                                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
  assert(code != MAP_FAILED);
  memset(code, 0, 2 * page);
  assert(!mprotect(code, 2 * page, PROT_READ | PROT_EXEC));
  uint32_t source[kCount][2];
  DobbyCodePatchItem items[kCount];
  for (unsigned round = 0; round < 128; ++round) {
    prepare(code, source, items, 100 + round, round & 1);
    assert(!DobbyCodePatchBatch(items, kCount));
    check_code(code, 100 + round);
    check_rx(code);
  }
  auto saved = static_cast<uint8_t *>(malloc(2 * page));
  assert(saved);
  memcpy(saved, code, 2 * page);
  prepare(code, source, items, 500, false);
  items[1].address = code + page;
  assert(DobbyCodePatchBatch(items, kCount) == -1);
  items[1].address = code + 4;
  assert(DobbyCodePatchBatch(items, kCount) == -1);
  items[1].address = code + kStride;
  items[1].buffer = code;
  assert(DobbyCodePatchBatch(items, kCount) == -1);
  assert(!memcmp(code, saved, 2 * page));
  check_rx(code);
  free(saved);
  puts("PASS Dobby batch native: 128 ordered/reversed patches, execution, RX permissions, invalid-input rollback");

  uint64_t samples[2][kSamples];
  uint64_t warm_end = now() + UINT64_C(100000000);
  unsigned round = 0;
  do {
    prepare(code, source, items, 1000 + (round & 1), false);
    for (unsigned which = 0; which < 2; ++which) {
      unsigned batch = (which + round) & 1U;
      uint64_t start = now();
      if (batch) {
        assert(!DobbyCodePatchBatch(items, kCount));
      } else {
        for (const auto &item : items)
          assert(!DobbyCodePatch(item.address, const_cast<uint8_t *>(item.buffer), item.buffer_size));
      }
      samples[batch][round] = now() - start;
      check_code(code, 1000 + (round & 1));
    }
    if (now() >= warm_end) ++round;
  } while (round < kSamples);
  check_rx(code);
  for (unsigned batch = 0; batch < 2; ++batch) {
    std::sort(samples[batch], samples[batch] + kSamples);
    printf("BENCH Dobby path=%s page=%zu patches=%u samples=%u p50_ns=%" PRIu64
           " p95_ns=%" PRIu64 " p99_ns=%" PRIu64 "\n",
           batch ? "batch" : "serial", page, kCount, kSamples,
           samples[batch][63], samples[batch][121], samples[batch][126]);
  }
  assert(!munmap(code, 2 * page));
  puts("PASS Dobby native patch");
}
