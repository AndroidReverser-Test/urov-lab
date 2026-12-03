#pragma once

#include "dobby/common.h"
#include "common/linear_allocator.h"
#include "PlatformUnifiedInterface/platform.h"

#define min(a, b) (((a) < (b)) ? (a) : (b))
#define max(a, b) (((a) > (b)) ? (a) : (b))

struct MemRange {
  addr_t start_;
  size_t size;

  MemRange() : start_(0), size(0) {
  }

  MemRange(addr_t start, size_t size) : start_(start), size(size) {
  }

  addr_t start() const {
    return start_;
  }

  addr_t addr() const {
    return start_;
  }

  addr_t end() const {
    return start_ + size;
  }

  void resize(size_t in_size) {
    size = in_size;
  }

  void reset(addr_t in_start, size_t in_size) {
    start_ = in_start;
    size = in_size;
  }

  MemRange intersect(const MemRange &other) const {
    auto start = max(this->addr(), other.addr());
    auto end = min(this->end(), other.end());
    if (start < end)
      return MemRange(start, end - start);
    else
      return MemRange{};
  }
};

struct MemBlock : MemRange {
  MemBlock() : MemRange() {
  }

  MemBlock(addr_t start, size_t size) : MemRange(start, size) {
  }
};

using CodeMemBlock = MemBlock;
using DataMemBlock = MemBlock;

struct MemoryAllocator {
  stl::vector<simple_linear_allocator_t *> code_page_allocators;
  stl::vector<simple_linear_allocator_t *> data_page_allocators;

  inline static MemoryAllocator *Shared();

  MemBlock allocMemBlock(size_t in_size, bool is_exec = true) {
    const int page_size = OSMemory::PageSize();
    if (!in_size || page_size <= 0 || in_size > (size_t)page_size) {
      ERROR_LOG("invalid allocation size: %zu", in_size);
      return {};
    }

    uint8_t *result = nullptr;
    auto &allocators = is_exec ? code_page_allocators : data_page_allocators;
    // Pages are append-only. The newest page normally has space, so avoid
    // probing every exhausted older page for each small trampoline block.
    for (size_t i = allocators.size(); i != 0; --i) {
      result = (uint8_t *)allocators[i - 1]->alloc((uint32_t)in_size);
      if (result)
        break;
    }

    if (!result) {
      {
        auto page = OSMemory::Allocate(page_size, kNoAccess);
        if (!page)
          return {};
        if (!OSMemory::SetPermission(page, page_size, is_exec ? kReadExecute : kReadWrite)) {
          OSMemory::Free(page, page_size);
          return {};
        }
        auto page_allocator = new simple_linear_allocator_t((uint8_t *)page, page_size);
        allocators.push_back(page_allocator);
      }
      result = (uint8_t *)allocators.back()->alloc((uint32_t)in_size);
    }
    return MemBlock((addr_t)result, in_size);
  }

  MemBlock allocExecBlock(size_t size) {
    return allocMemBlock(size, true);
  }

  MemBlock allocDataBlock(size_t size) {
    return allocMemBlock(size, false);
  }
};

inline static MemoryAllocator gMemoryAllocator;
MemoryAllocator *MemoryAllocator::Shared() {
  return &gMemoryAllocator;
}

#undef min
#undef max
