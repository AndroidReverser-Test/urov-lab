#pragma once

#include "dobby/common.h"
#include "MemoryAllocator.h"
#include "PlatformUtil/ProcessRuntime.h"
#include <stdint.h>

#define KB (1024uLL)
#define MB (1024uLL * KB)
#define GB (1024uLL * MB)

inline dobby_alloc_near_code_callback_t custom_alloc_near_code_handler = nullptr;
PUBLIC inline void dobby_register_alloc_near_code_callback(dobby_alloc_near_code_callback_t handler) {
  features::apple::arm64e_pac_strip_and_sign(handler);
  custom_alloc_near_code_handler = handler;
}

struct NearMemoryAllocator {
  stl::vector<simple_linear_allocator_t*> code_page_allocators;
  stl::vector<simple_linear_allocator_t*> data_page_allocators;

  inline static NearMemoryAllocator *Shared();

  static MemRange searchRange(addr_t pos, size_t range) {
    const addr_t start = pos > range ? pos - range : 0;
    const addr_t end = range > UINTPTR_MAX - pos ? UINTPTR_MAX : pos + range;
    return {start, end - start};
  }

  static MemBlock allocFromPage(simple_linear_allocator_t *allocator,
                               uint32_t in_size, const MemRange &search_range) {
    if (allocator->size > allocator->capacity)
      return {};
    const addr_t cursor = (addr_t)allocator->cursor();
    addr_t start = cursor > search_range.addr() ? cursor : search_range.addr();
    const uint32_t alignment = allocator->builtin_alignment;
    if (!alignment || (alignment & (alignment - 1)))
      return {};
    const addr_t padding = (0 - start) & (alignment - 1);
    if (padding > UINTPTR_MAX - start)
      return {};
    start += padding;
    if (start > search_range.end() || in_size > search_range.end() - start)
      return {};
    const addr_t gap = start - cursor;
    const uint32_t remaining = allocator->capacity - allocator->size;
    if (gap > remaining || in_size > remaining - gap)
      return {};
    // Reserve the gap and payload in one checked operation. Testing the raw
    // intersection before alignment can otherwise return an out-of-range block.
    auto result = allocator->alloc((uint32_t)gap + in_size, 1);
    return result ? MemBlock((addr_t)result + gap, in_size) : MemBlock{};
  }

  MemBlock allocNearCodeBlock(uint32_t in_size, addr_t pos, size_t range) {
    if (custom_alloc_near_code_handler) {
      auto addr = custom_alloc_near_code_handler(in_size, pos, range);
      if (addr)
        return {addr, in_size};
    } else {
      auto search_range = searchRange(pos, range);
      return allocNearBlock(in_size, search_range, true);
    }
    return {};
  }

  MemBlock allocNearDataBlock(uint32_t in_size, addr_t pos, size_t range) {
    auto search_range = searchRange(pos, range);
    return allocNearBlock(in_size, search_range, false);
  }

  MemBlock allocNearBlock(uint32_t in_size, MemRange search_range, bool is_exec = true) {
    const int page_size = OSMemory::PageSize();
    if (!in_size || page_size <= 0 || in_size > (uint32_t)page_size || search_range.size < in_size ||
        search_range.size > UINTPTR_MAX - search_range.addr())
      return {};
    // step-1: search from allocators first
    auto &allocators = is_exec ? code_page_allocators : data_page_allocators;
    for (size_t i = allocators.size(); i != 0; --i) {
      auto result = allocFromPage(allocators[i - 1], in_size, search_range);
      if (result.addr())
        return result;
    }

    // step-2: search from unused page between regions
    auto regions = ProcessRuntime::getMemoryLayout();
    for (int i = 0; i < regions.size(); ++i) {
      auto *region = &regions[i];
      auto *next_region = i < regions.size() - 1 ? &regions[i + 1] : nullptr;
      if (!next_region)
        break;

      auto unused_region_start = region->end();
      if (next_region->addr() <= unused_region_start)
        continue;
      auto unused_region_size = next_region->addr() - region->end();
      MemRegion unused_region(unused_region_start, unused_region_size, kNoAccess);
      auto intersect = search_range.intersect(unused_region);
      if (intersect.size < in_size)
        continue;

      addr_t first = ALIGN_CEIL(intersect.addr(), 8);
      if (first < intersect.addr())
        continue;
      addr_t page_addr = ALIGN_FLOOR(first, page_size);
      if (in_size > (size_t)page_size - (first - page_addr)) {
        first = ALIGN_CEIL(first, page_size);
        page_addr = first;
      }
      if (first < intersect.addr() || first > intersect.end() ||
          in_size > intersect.end() - first || page_addr < unused_region_start ||
          page_addr > next_region->addr() || (size_t)page_size > next_region->addr() - page_addr)
        continue;
      auto unused_page = (void *)page_addr;
      {
        auto page = OSMemory::Allocate(page_size, kNoAccess, unused_page);
        if (page != unused_page) {
          if (page)
            OSMemory::Free(page, page_size);
          continue;
        }
        if (!OSMemory::SetPermission(page, page_size, is_exec ? kReadExecute : kReadWrite)) {
          OSMemory::Free(page, page_size);
          return {};
        }
        DEBUG_LOG("step-2 unused page: %p", unused_page);
        auto page_allocator = new simple_linear_allocator_t((uint8_t *)unused_page, page_size);
        auto result = allocFromPage(page_allocator, in_size, search_range);
        if (!result.addr()) {
          OSMemory::Free(page, page_size);
          delete page_allocator;
          return {};
        }
        allocators.push_back(page_allocator);
        return result;
      }
    }

    // step-3 for exec only
    if (!is_exec) {
      return {};
    }

    // step-3: search unused code gap in regions
    for (int i = 0; i < regions.size(); ++i) {
      auto *region = &regions[i];
      if (!(region->perm & MEM_PERM_X))
        continue;

      auto intersect = search_range.intersect(*region);
      if (intersect.size < in_size)
        continue;

      // Scan aligned zero runs without clearing a page-sized needle on the
      // stack. The old fixed 4K needle could also be overread on 16K systems.
      addr_t candidate = ALIGN_CEIL(intersect.addr(), 4);
      while (candidate >= intersect.addr() && candidate <= intersect.end() &&
             in_size <= intersect.end() - candidate) {
        uint32_t zero = 0;
        while (zero < in_size && !((const uint8_t *)candidate)[zero])
          ++zero;
        if (zero == in_size)
          return {candidate, in_size};
        candidate = ALIGN_CEIL(candidate + zero + 1, 4);
      }
    }

    return {};
  }
};

inline static NearMemoryAllocator gNearMemoryAllocator;
NearMemoryAllocator *NearMemoryAllocator::Shared() {
  return &gNearMemoryAllocator;
}
