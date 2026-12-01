/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <kclf_internal.h>
#include <linux/string.h>
#include <linux/kernel.h>
#include <common.h>
#include <log.h>
#include <uapi/asm-generic/errno.h>
#include "kclf_compat_profile.h"
#ifdef UROV_KCLF_EMBEDDED
#include "embedded.h"
#endif

int kclf_regs_size;
int kclf_btf_ok;
int kclf_vma_start_off = -1;
int kclf_vma_end_off = -1;
int kclf_mmap_lock_off = -1;
int kclf_vma_file_off = -1;
int kclf_vma_pgoff_off = -1;
int kclf_vma_flags_off = -1;
int kclf_file_path_off = -1;
int kclf_vma_direct;
int kclf_wake_supported;
int kclf_tmp_backing;
u64 kclf_trace_mask, kclf_vector_mask;
const char *kclf_wake_abi = "version";
const char *kclf_btf_source = "none";
static struct kclf_compat_profile kclf_profile;
static int kclf_profile_ready;

#ifdef UROV_KCLF_EMBEDDED
int urov_kclf_set_btf(const struct kclf_btf *btf)
{
    struct kclf_compat_profile profile;

    if (kclf_ready) return -EBUSY;
#ifdef KCLF_TEST_NO_BTF
    (void)btf;
    (void)profile;
    return 0; /* preserve the explicit fallback-test configuration */
#else
    if (!btf || kclf_compat_profile_read(&profile, btf)) return -EOPNOTSUPP;
    kclf_profile = profile;
    kclf_profile_ready = 1;
    kclf_btf_source = "shared";
    return 0;
#endif
}
#endif

struct mm_struct *kclf_task_mm(struct task_struct *task)
{
    struct mm_struct *mm;

    if (!task) return 0;
    /* get_task_mm() deliberately hides a PF_KTHREAD's borrowed mm. The worker
     * already holds this reference; no BTF layout is needed to return it. */
    if (task == current && kclf_io_worker == current && kclf_io_mm) return kclf_io_mm;
    if (kclf_mm_off > 0)
        return __atomic_load_n((struct mm_struct **)((char *)task + kclf_mm_off), __ATOMIC_ACQUIRE);
    /* Older KP hosts do not discover task_struct.mm without BTF. Use the
     * kernel accessor instead of scanning an unknown task allocation. */
    mm = kclf_ks.get_task_mm(task);
    if (mm) kclf_ks.mmput_async(mm);
    return mm;
}

int kclf_scnprintf(char *out, int size, const char *fmt, ...)
{
    va_list ap;
    int n;

    if (size <= 0) return 0;
    va_start(ap, fmt);
    n = vsnprintf(out, (size_t)size, fmt, ap);
    va_end(ap);
    return n < 0 ? 0 : (n >= size ? size - 1 : n);
}

void kclf_mmap_read_lock(struct mm_struct *mm)
{
    if (kclf_mmap_lock_off >= 0)
        kclf_ks.down_read((char *)mm + kclf_mmap_lock_off);
    else
        kclf_ks.mmap_read_lock(mm);
}

void kclf_mmap_read_unlock(struct mm_struct *mm)
{
    if (kclf_mmap_lock_off >= 0)
        kclf_ks.up_read((char *)mm + kclf_mmap_lock_off);
    else
        kclf_ks.mmap_read_unlock(mm);
}

int kclf_compat_init(void)
{
    unsigned long start = kclf_lookup("__start_BTF");
    unsigned long end = kclf_lookup("__stop_BTF");
    struct kclf_btf b;
    struct mm_struct *mm;
    int valid, cancel_abi = 0, file_abi = 0;

#ifdef KCLF_TEST_NO_BTF
    start = end = 0; /* exercise accessor/procfs/wrapper fallback on a BTF kernel */
#endif

    /* Supported ABI family, not a promise for every vendor configuration. */
    if (kver < VERSION(5, 0, 0) || kver >= VERSION(7, 0, 0)) return -EOPNOTSUPP;
    /* Upstream 5.8 already has the integer TWA_SIGNAL ABI. Older bool
     * implementations only understand RESUME=1. Do not pass 2 to those. */
    kclf_wake_supported = kver >= VERSION(5, 8, 0);
    /* TIF_* are macros, not BTF data. Vendors can backport the 6.16 UPROBE
     * move (4 -> 5) without changing their release number. Reject both bits
     * at an injection boundary: the extra lazy-resched/FSCHECK rejection is
     * conservative, whereas missing an active uprobe is unsafe. */
    kclf_trace_mask = (1ULL << 8) | (1ULL << 12) | (1ULL << 21) |
                      (1ULL << 4) | (1ULL << 5);
    /* Bit 27 is reserved before SME; checking it unconditionally also covers
     * vendor SME backports. The generated code only preserves base FPSIMD. */
    kclf_vector_mask = (1ULL << 23) | (1ULL << 27);
    if (!kclf_profile_ready && start && end) {
        if (end <= start || end - start > 64 * 1024 * 1024 || kclf_btf_open(&b, (const void *)start, end - start))
            return -EOPNOTSUPP;
        if (kclf_compat_profile_read(&kclf_profile, &b)) return -EOPNOTSUPP;
        kclf_profile_ready = 1;
        kclf_btf_source = "live";
    }
    if (kclf_profile_ready) {
        if (kclf_profile.signal_abi >= 0) {
            kclf_wake_supported = kclf_profile.signal_abi;
            kclf_wake_abi = "btf";
        }
        cancel_abi = kclf_profile.cancel_abi;
        kclf_mm_off = kclf_profile.mm_off;
        kclf_vma_start_off = kclf_profile.vma_start;
        kclf_vma_end_off = kclf_profile.vma_end;
        kclf_mmap_lock_off = kclf_profile.mmap_lock;
        kclf_regs_size = kclf_profile.regs_size;
        file_abi = kclf_profile.file_abi;
        kclf_vma_file_off = kclf_profile.vma_file;
        kclf_vma_pgoff_off = kclf_profile.vma_pgoff;
        kclf_vma_flags_off = kclf_profile.vma_flags;
        kclf_file_path_off = kclf_profile.file_path;
        kclf_btf_ok = 1;
    }
    if (!kclf_ks.task_work_cancel_match && !kclf_ks.task_work_cancel_func) {
        unsigned long cancel = kclf_lookup("task_work_cancel");
        if (cancel_abi == 2)
            kclf_ks.task_work_cancel_object = (typeof(kclf_ks.task_work_cancel_object))cancel;
        else if (cancel_abi == 1 || (!cancel_abi && kver < VERSION(5, 13, 0)))
            kclf_ks.task_work_cancel_func = (typeof(kclf_ks.task_work_cancel_func))cancel;
        /* After upstream 5.13 introduced cancel_match, missing both unambiguous
         * names is not evidence that the remaining symbol has the old ABI. */
        if (!kclf_ks.task_work_cancel_object && !kclf_ks.task_work_cancel_func) {
            logki("kclf: task_work_cancel ABI unavailable/unsupported\n");
            return -EOPNOTSUPP;
        }
    }
    /* Old hosts can export a shorter task_struct_offset table. Do not read
     * newer fields from that host object: no BTF means accessor-only mm. */
    if (kclf_mm_off <= 0 || kclf_mm_off > 0x4000 || (kclf_mm_off & 7)) kclf_mm_off = -1;
    /* Cross-check a BTF-derived offset against the kernel's own accessor. */
    mm = kclf_ks.get_task_mm(current);
    if (!mm) return -ESRCH;
    valid = kclf_mm_off > 0 && kclf_task_mm(current) == mm;
    kclf_ks.mmput_async(mm);
    if (!valid) kclf_mm_off = -1;

    /* With no verified VMA/lock layout, procfs provides a kernel-locked VMA
     * iterator. No mmap_sem offsets or rb-tree/maple-tree internals are guessed. */
    kclf_vma_direct = kclf_btf_ok && kclf_vma_start_off >= 0 && kclf_vma_end_off >= 0 &&
                      kclf_vma_start_off != kclf_vma_end_off &&
                      (kclf_ks.find_vma || kclf_ks.find_vma_prev) &&
                      ((kclf_mmap_lock_off >= 0 && kclf_ks.down_read && kclf_ks.up_read) ||
                       (kclf_mmap_lock_off < 0 && kclf_ks.mmap_read_lock && kclf_ks.mmap_read_unlock));
    /* These exported prototypes are stable in the inspected 5.x..6.16 family.
     * Newer kernels need both BTF prototypes; a vendor ABI mismatch always
     * disables shmem allocation. Requests then fail explicitly rather than
     * allocating anonymous transient memory, including ordinary-file loads. */
    kclf_tmp_backing = kclf_ks.shmem_file_setup && kclf_ks.kernel_write &&
                       (file_abi == 1 || (!file_abi && kver < VERSION(6, 17, 0)));
    logki("kclf: kernel=%x btf=%s mm=%d mmap_lock=%d regs=%d vma=%s\n", kver, kclf_btf_source, kclf_mm_off,
          kclf_mmap_lock_off, kclf_regs_size, kclf_vma_direct ? "locked" : "proc_maps");
    return 0;
}
