// Host regression for the real Dobby allocation headers with deterministic VM
// callbacks. No executable mapping or target process is modified by this test.
#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

static unsigned vector_allocations;
struct CountedAllocator {
  static void *static_allocate(size_t size) {
    ++vector_allocations;
    void *result = malloc(size);
    assert(result || !size);
    return result;
  }
  static void static_deallocate(void *ptr, size_t) { free(ptr); }
};
#define TINYSTL_ALLOCATOR CountedAllocator
#define DOBBY_LOGGING_DISABLE
#ifndef __has_feature
#define __has_feature(x) 0
#endif
#include "MemoryAllocator/NearMemoryAllocator.h"

static int test_page_size = 4096;
static unsigned vm_allocations;
static void *next_page;
static stl::vector<MemRegion> test_regions;

int OSMemory::PageSize() { return test_page_size; }
void *OSMemory::Allocate(size_t size, MemoryPermission access) {
  return Allocate(size, access, nullptr);
}
void *OSMemory::Allocate(size_t, MemoryPermission, void *fixed) {
  ++vm_allocations;
  if (next_page && (!fixed || fixed == next_page)) {
    void *result = next_page;
    next_page = nullptr;
    return result;
  }
  return nullptr;
}
bool OSMemory::Free(void *, size_t) { return true; }
bool OSMemory::SetPermission(void *, size_t, MemoryPermission) { return true; }
const stl::vector<MemRegion> &ProcessRuntime::getMemoryLayout() { return test_regions; }

static void check_linear() {
  alignas(64) uint8_t bytes[64];
  simple_linear_allocator_t pool(bytes, sizeof(bytes));
  assert(pool.alloc(1) == bytes);
  assert(!pool.alloc(64) && pool.size == 1);
  assert(!pool.alloc(UINT32_MAX) && pool.size == 1);
  assert(!pool.alloc(1, 3) && pool.size == 1);
  assert(pool.alloc(56) == bytes + 8 && pool.size == 64);
  assert(!pool.alloc(1) && pool.size == 64);
  pool.init(bytes + 1, 3);
  assert(!pool.alloc(1) && pool.size == 0);
  assert(pool.alloc(3, 1) == bytes + 1 && pool.size == 3);
}

static void check_pool_hits() {
  alignas(64) uint8_t bytes[4096];
  simple_linear_allocator_t pool(bytes, sizeof(bytes));
  MemoryAllocator regular;
  regular.data_page_allocators.push_back(&pool);
  unsigned before = vector_allocations;
  for (unsigned i = 0; i < 128; ++i) {
    auto block = regular.allocDataBlock(8);
    assert(block.addr() == (addr_t)bytes + i * 8 && block.size == 8);
  }
  assert(vector_allocations == before && !vm_allocations);
  assert(!regular.allocDataBlock(0).addr());
  assert(!regular.allocDataBlock(4097).addr());

  pool.init(bytes, sizeof(bytes));
  NearMemoryAllocator near;
  near.data_page_allocators.push_back(&pool);
  before = vector_allocations;
  for (unsigned i = 0; i < 128; ++i) {
    auto block = near.allocNearDataBlock(8, (addr_t)bytes + 2048, 2048);
    assert(block.addr() == (addr_t)bytes + i * 8 && block.size == 8);
  }
  assert(vector_allocations == before && !vm_allocations);
}

static void check_near_bounds() {
  alignas(64) uint8_t bytes[128];
  simple_linear_allocator_t pool(bytes, sizeof(bytes));
  NearMemoryAllocator near;
  near.data_page_allocators.push_back(&pool);
  for (unsigned cursor = 0; cursor < 32; ++cursor) {
    for (unsigned offset = 0; offset < 32; ++offset) {
      for (unsigned span = 1; span <= 32; ++span) {
        for (unsigned size = 1; size <= span; ++size) {
          pool.size = cursor;
          const addr_t low = (addr_t)bytes + offset;
          const addr_t start = ALIGN_CEIL((addr_t)bytes + (cursor > offset ? cursor : offset), 8);
          const bool fits = start <= low + span && size <= low + span - start;
          const auto result = near.allocNearBlock(size, {low, span}, false);
          assert(!!result.addr() == fits);
          if (fits) {
            assert(result.addr() == start && result.size == size);
            assert(pool.size == start - (addr_t)bytes + size);
          } else {
            assert(pool.size == cursor);
          }
        }
      }
    }
  }
  const auto low = NearMemoryAllocator::searchRange(8, 16);
  assert(low.addr() == 0 && low.size == 24);
  const auto high = NearMemoryAllocator::searchRange(UINTPTR_MAX - 8, 16);
  assert(high.addr() == UINTPTR_MAX - 24 && high.end() == UINTPTR_MAX);
  assert(!near.allocNearBlock(4, {UINTPTR_MAX - 3, 8}, false).addr());
}

static void check_new_near_page() {
  alignas(16384) static uint8_t bytes[3 * 16384];
  test_page_size = 4096;
  test_regions.clear();
  test_regions.push_back({(addr_t)bytes, 4096, MEM_PERM_R});
  test_regions.push_back({(addr_t)bytes + 12288, 4096, MEM_PERM_R});
  next_page = bytes + 8192;
  NearMemoryAllocator near;
  const unsigned before = vm_allocations;
  // The range starts near the end of one page. Its first fitting aligned
  // payload lies in the next page, which must be allocated directly once.
  const auto result = near.allocNearBlock(16, {(addr_t)bytes + 8184, 32}, false);
  assert(result.addr() == (addr_t)bytes + 8192 && result.size == 16);
  assert(vm_allocations == before + 1 && near.data_page_allocators.size() == 1);
  delete near.data_page_allocators[0];
  test_regions.clear();
}

static void check_code_gap() {
  alignas(16384) static uint8_t bytes[16384];
  test_page_size = 16384;
  test_regions.clear();
  test_regions.push_back({(addr_t)bytes, sizeof(bytes), MEM_PERM_R | MEM_PERM_X});
  NearMemoryAllocator near;
  memset(bytes, 0, sizeof(bytes));
  bytes[4096] = 1;
  auto result = near.allocNearBlock(8192, {(addr_t)bytes, sizeof(bytes)}, true);
  assert(result.addr() == (addr_t)bytes + 4100 && result.size == 8192);
  memset(bytes, 1, sizeof(bytes));
  memset(bytes + 8, 0, 7);
  result = near.allocNearBlock(7, {(addr_t)bytes + 1, 14}, true);
  assert(result.addr() == (addr_t)bytes + 8);
  result = near.allocNearBlock(8, {(addr_t)bytes, sizeof(bytes)}, true);
  assert(!result.addr());
  test_regions.clear();
}

int main() {
  check_linear();
  check_pool_hits();
  check_near_bounds();
  check_new_near_page();
  check_code_gap();
  puts("PASS Dobby allocation: zero-copy pool hits, checked alignment/capacity, bounded near pages and 16K code gaps");
}
