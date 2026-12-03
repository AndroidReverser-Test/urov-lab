
#include "dobby/common.h"
#include "PlatformUnifiedInterface/platform.h"
#include "PlatformUnifiedInterface/ExecMemory/ClearCacheTool.h"

#include <unistd.h>
#include <sys/mman.h>
#include <string.h>

#if !defined(__APPLE__)
#if defined(__ANDROID__) || defined(__linux__)
PUBLIC int DobbyCodePatchBatch(const DobbyCodePatchItem *items, size_t count) {
  const int page_size = OSMemory::PageSize();
  if (!items || !count || page_size <= 0 || (page_size & (page_size - 1)) ||
      count > (size_t)page_size || count > SIZE_MAX / sizeof(*items) ||
      (uintptr_t)items > UINTPTR_MAX - count * sizeof(*items))
    return -1;

  const uintptr_t descriptor_start = (uintptr_t)items;
  const uintptr_t descriptor_end = descriptor_start + count * sizeof(*items);
  uintptr_t patch_page = 0, first = UINTPTR_MAX, end = 0;
  bool ordered = true;
  // Finish all structural checks before touching page permissions. Source
  // validity is a caller precondition, as it is for DobbyCodePatch/memcpy.
  for (size_t i = 0; i < count; ++i) {
    const uintptr_t address = (uintptr_t)items[i].address;
    const uintptr_t source = (uintptr_t)items[i].buffer;
    const size_t size = items[i].buffer_size;
    if (!address || !source || !size || address > UINTPTR_MAX - size || source > UINTPTR_MAX - size)
      return -1;
    const uintptr_t page = ALIGN_FLOOR(address, page_size);
    if ((!i && page > UINTPTR_MAX - (size_t)page_size) ||
        (i && page != patch_page) || size > (size_t)page_size - (address - page))
      return -1;
    if (!i)
      patch_page = page;
    if (address < descriptor_end && descriptor_start < address + size)
      return -1;
    if (i && address < (uintptr_t)items[i - 1].address + items[i - 1].buffer_size)
      ordered = false;
    if (address < first)
      first = address;
    if (address + size > end)
      end = address + size;
  }
  for (size_t i = 0; i < count; ++i) {
    const uintptr_t address = (uintptr_t)items[i].address;
    const uintptr_t limit = address + items[i].buffer_size;
    if (!ordered) {
      for (size_t j = 0; j < i; ++j) {
        const uintptr_t other = (uintptr_t)items[j].address;
        if (address < other + items[j].buffer_size && other < limit)
          return -1;
      }
    }
    // Sorted patches with source buffers outside the destination span need
    // only linear validation. Unordered inputs and in-page sources retain the
    // full overlap checks without allocating temporary metadata.
    const uintptr_t source = (uintptr_t)items[i].buffer;
    const uintptr_t source_end = source + items[i].buffer_size;
    if (source < end && first < source_end) {
      for (size_t j = 0; j < count; ++j) {
        const uintptr_t other = (uintptr_t)items[j].address;
        if (source < other + items[j].buffer_size && other < source_end)
          return -1;
      }
    }
  }
  if (mprotect((void *)patch_page, page_size, PROT_READ | PROT_WRITE | PROT_EXEC))
    return -1;
  for (size_t i = 0; i < count; ++i)
    memcpy(items[i].address, items[i].buffer, items[i].buffer_size);
  const int ret = mprotect((void *)patch_page, page_size, PROT_READ | PROT_EXEC);
  ClearCache((void *)first, (void *)end);
  return ret == 0 ? 0 : -1;
}
#endif

PUBLIC int DobbyCodePatch(void *address, uint8_t *buffer, uint32_t buffer_size) {
#if defined(__ANDROID__) || defined(__linux__)
  if (!address || !buffer || !buffer_size || (uintptr_t)address > UINTPTR_MAX - buffer_size)
    return -1;
  const int page_size = OSMemory::PageSize();
  if (page_size <= 0)
    return -1;
  uintptr_t patch_page = ALIGN_FLOOR(address, page_size);
  uintptr_t patch_end_page = ALIGN_FLOOR(((uintptr_t)address + buffer_size - 1), page_size);
  size_t patch_size = patch_end_page - patch_page + page_size;

  // change page permission as rwx
  if (mprotect((void *)patch_page, patch_size, PROT_READ | PROT_WRITE | PROT_EXEC) != 0)
    return -1;

  // patch buffer
  memcpy(address, buffer, buffer_size);

  // restore page permission
  int ret = mprotect((void *)patch_page, patch_size, PROT_READ | PROT_EXEC);

  addr_t clear_start_ = (addr_t)address;
  ClearCache((void *)clear_start_, (void *)(clear_start_ + buffer_size));
  return ret == 0 ? 0 : -1;
#endif
  return 0;
}

#endif
