// Compile the actual POSIX patch implementation against deterministic permission
// and cache callbacks. The test only writes ordinary buffers in this process.
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>

#define DOBBY_LOGGING_DISABLE
#ifndef __has_feature
#define __has_feature(x) 0
#endif
#include "dobby.h"
#include "PlatformUnifiedInterface/platform.h"

static int page_size = 4096;
static unsigned protect_calls, flush_calls, fail_call;
static uintptr_t protected_page, flushed_start, flushed_end;
static int protections[4];

int OSMemory::PageSize() { return page_size; }
static int test_mprotect(void *address, size_t size, int prot) {
  assert(protect_calls < 4);
  assert((uintptr_t)address % page_size == 0 && size == (size_t)page_size);
  protected_page = (uintptr_t)address;
  protections[protect_calls++] = prot;
  return protect_calls == fail_call ? -1 : 0;
}
extern "C" void ClearCache(void *start, void *end) {
  assert(protect_calls == 2);
  ++flush_calls;
  flushed_start = (uintptr_t)start;
  flushed_end = (uintptr_t)end;
}
#define mprotect test_mprotect
#include "../Dobby/source/Backend/UserMode/ExecMemory/code-patch-tool-posix.cc"
#undef mprotect

alignas(16384) static uint8_t bytes[32768];
static uint8_t saved[sizeof(bytes)];
static const uint8_t source[] = {1, 2, 3, 4, 5, 6, 7, 8};

static void reset(unsigned fail = 0) {
  memset(bytes, 0x5a, sizeof(bytes));
  memcpy(saved, bytes, sizeof(bytes));
  protect_calls = flush_calls = 0;
  protected_page = flushed_start = flushed_end = 0;
  fail_call = fail;
}

static void invalid(const DobbyCodePatchItem *items, size_t count) {
  assert(DobbyCodePatchBatch(items, count) == -1);
  assert(!protect_calls && !flush_calls);
  assert(!memcmp(bytes, saved, sizeof(bytes)));
}

static void check_validation() {
  reset();
  DobbyCodePatchItem item = {bytes, source, sizeof(source)};
  invalid(nullptr, 1);
  invalid(&item, 0);
  invalid(&item, SIZE_MAX);
  invalid((const DobbyCodePatchItem *)(UINTPTR_MAX - 1), 1);
  DobbyCodePatchItem bad = item;
  bad.address = nullptr;
  invalid(&bad, 1);
  bad = item;
  bad.buffer = nullptr;
  invalid(&bad, 1);
  bad = item;
  bad.buffer_size = 0;
  invalid(&bad, 1);
  bad = item;
  bad.address = (void *)(UINTPTR_MAX - 3);
  invalid(&bad, 1);
  bad = item;
  bad.buffer = (const uint8_t *)(UINTPTR_MAX - 3);
  invalid(&bad, 1);
  bad = item;
  bad.address = bytes + page_size - 4;
  invalid(&bad, 1);

  DobbyCodePatchItem pair[] = {item, {bytes + 4, source, sizeof(source)}};
  invalid(pair, 2); // overlapping destinations
  pair[1].address = bytes + page_size;
  invalid(pair, 2); // different pages
  pair[1].address = bytes + 32;
  pair[1].buffer = bytes; // an earlier destination is a later source
  invalid(pair, 2);
  bad = item;
  bad.buffer = bytes + 1; // overlapping memcpy arguments
  invalid(&bad, 1);
  bad.address = &bad; // writing the descriptor would destroy validation
  bad.buffer = source;
  invalid(&bad, 1);
}

static void check_batch(unsigned fail, bool ordered) {
  reset(fail);
  DobbyCodePatchItem items[] = {
      {bytes + page_size - 8, source, 8},
      {bytes + 16, source + 4, 4},
      {bytes + 20, source, 4}, // adjacent destinations are valid
  };
  if (ordered) {
    const auto high = items[0];
    items[0] = items[1];
    items[1] = items[2];
    items[2] = high;
  }
  const int result = DobbyCodePatchBatch(items, 3);
  assert(result == (fail ? -1 : 0));
  assert(protected_page == (uintptr_t)bytes);
  assert(protections[0] == (PROT_READ | PROT_WRITE | PROT_EXEC));
  if (fail == 1) {
    assert(protect_calls == 1 && !flush_calls);
    assert(!memcmp(bytes, saved, sizeof(bytes)));
    return;
  }
  assert(protect_calls == 2 && flush_calls == 1);
  assert(protections[1] == (PROT_READ | PROT_EXEC));
  assert(flushed_start == (uintptr_t)bytes + 16);
  assert(flushed_end == (uintptr_t)bytes + page_size);
  for (const auto &item : items)
    memcpy(saved + ((uint8_t *)item.address - bytes), item.buffer, item.buffer_size);
  assert(!memcmp(bytes, saved, sizeof(bytes)));
}

static void check_in_page_source() {
  reset();
  DobbyCodePatchItem items[] = {{bytes + 16, bytes + 24, 4}, {bytes + 32, source, 4}};
  assert(!DobbyCodePatchBatch(items, 2));
  assert(protect_calls == 2 && flush_calls == 1);
  assert(flushed_start == (uintptr_t)bytes + 16 && flushed_end == (uintptr_t)bytes + 36);
  memcpy(saved + 32, source, 4);
  assert(!memcmp(bytes, saved, sizeof(bytes)));
}

int main() {
  const int sizes[] = {4096, 16384};
  for (int size : sizes) {
    page_size = size;
    check_validation();
    for (unsigned fail = 0; fail <= 2; ++fail) {
      // fail=1: opening RWX fails, so nothing changes; fail=2: restoration
      // fails after the writes, which must still get their cache flush.
      check_batch(fail, false);
      check_batch(fail, true);
    }
    check_in_page_source();
  }
  puts("PASS Dobby batch patch: 4K/16K validation, one permission cycle, merged cache flush and failure semantics");
}
