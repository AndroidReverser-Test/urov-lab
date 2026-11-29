/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Target-credential anonymous-file staging for readable /data/local/tmp
 * payloads.  No inode layout, filesystem mutation, fd installation or LSM
 * override.  Every image is created as one ordinary shmem file whose name is a
 * random "memfd:<128-bit hex>" string: that is the standard namespace
 * memfd_create() uses for anonymous files, and a random suffix cannot be tied
 * to the payload, its source path or this framework.  Fixed names of system
 * singletons (jit-cache, jit-zygote-cache) are deliberately never imitated. */
#include "kclf_internal.h"
#include <kputils.h>
#include <linux/string.h>
#include <uapi/asm-generic/errno.h>

#define KCLF_STAGE_CHUNK 65536

/* Zero source for materialized .bss pages and header scrubbing.  The bytes are
 * identical to a shmem hole; writing them lets the page cache own real pages,
 * so the borrowed thread takes no data fault when the payload first touches
 * its .bss. */
static const u8 kclf_stage_zero[4096];

int kclf_tmp_path(const char *path)
{
    return path && !strncmp(path, "/data/local/tmp/", 16) && path[16];
}

/* memfd_create() names an anonymous file "memfd:<name>".  A 128-bit random
 * suffix keeps the maps line inside the standard anonymous-file namespace
 * without any fixed token, and every load - including a repeated load of the
 * same payload - gets a different name.  There is no fallback to a payload
 * basename, a source path, "kclf" or a system singleton name. */
static void stage_name(char *name, int length)
{
    u64 a = get_random_u64();
    u64 b = get_random_u64();

    if (!a && !b) {
        /* An all-zero draw is the only unusable RNG result; mix the monotonic
         * clock and a stack address instead of inventing a stable name. */
        a = kclf_now();
        b = (u64)(unsigned long)name ^ (kclf_now() << 17);
        if (!a && !b) b = 1;
    }
    kclf_scnprintf(name, length, "memfd:%016llx%016llx", (unsigned long long)a, (unsigned long long)b);
}

/* Offset write through kernel_write.  A short or mispositioned write is an
 * error, never a silent gap: the mapping later reads these exact bytes. */
int kclf_write_file(struct file *file, u64 offset, const void *data, unsigned long size)
{
    loff_t pos;
    unsigned long done = 0;

    if (!file || (!data && size) || offset > 0x7fffffffffffffffULL ||
        size > 0x7fffffffffffffffULL - offset) return -EINVAL;
    if (!kclf_ks.kernel_write) return -EOPNOTSUPP;
    pos = (loff_t)offset;
    while (done < size) {
        loff_t before = pos;
        unsigned long n = size - done;
        long rc;
        if (n > KCLF_STAGE_CHUNK) n = KCLF_STAGE_CHUNK;
        rc = kclf_ks.kernel_write(file, (const u8 *)data + done, n, &pos);
        if (rc <= 0 || (unsigned long)rc > n || pos != before + rc) return rc < 0 ? (int)rc : -EIO;
        done += (unsigned long)rc;
    }
    return 0;
}

static int stage_zeros(struct file *file, u64 offset, u64 size)
{
    while (size) {
        unsigned long n = size > sizeof(kclf_stage_zero) ? sizeof(kclf_stage_zero) : (unsigned long)size;
        int rc = kclf_write_file(file, offset, kclf_stage_zero, n);
        if (rc) return rc;
        offset += n;
        size -= n;
    }
    return 0;
}

int kclf_zero_file(struct file *file, u64 offset, u64 size)
{
    /* Validate the whole interval before a chunk can partially modify it. */
    if (!file || offset > 0x7fffffffffffffffULL || size > 0x7fffffffffffffffULL - offset)
        return -EINVAL;
    return stage_zeros(file, offset, size);
}

/* The caller owns the returned reference. VMAs acquire their own references;
 * the manual image keeps this one for later trampoline/TLS/release requests. */
int kclf_stage_tmp_file(const char *path, const void *data, unsigned long size, struct file **out)
{
    struct file *file;
    char name[KCLF_PATH_MAX];
    int rc;

    if (!out) return -EINVAL;
    *out = 0;
    if (!kclf_tmp_path(path) || !data || !size || size > KCLF_STAGE_MAX) return -EINVAL;
    if (!kclf_tmp_backing || !kclf_ks.shmem_file_setup || !kclf_ks.kernel_write || !kclf_ks.fput)
        return -EOPNOTSUPP;
    stage_name(name, sizeof(name));
    /* Use the ordinary API, not shmem_kernel_file_setup/S_PRIVATE. The file
     * is created under the target credentials and vm_mmap still checks LSM. */
    file = kclf_ks.shmem_file_setup(name, (loff_t)size, 0);
    if (!file || (unsigned long)file >= (unsigned long)-4095)
        return file ? (int)(long)file : -ENOMEM;
    rc = kclf_write_file(file, 0, data, size);
    if (rc) {
        kclf_ks.fput(file);
        return rc;
    }
    *out = file;
    return 0;
}

/* Validate one plan segment against the snapshot and the file size.  The plan
 * is produced by the loader from the same program headers the ELF reader
 * validated, so this is a bounds check, not a re-derivation. */
static int stage_segment_ok(const struct kclf_stage_plan *plan, unsigned long size,
                            unsigned i, u64 page)
{
    const struct kclf_stage_segment *s = &plan->seg[i];
    const struct kclf_stage_segment *prev = i ? &plan->seg[i - 1] : 0;

    if (!s->map_len || ((s->src_off | s->dst_off | s->map_len) & (page - 1))) return -EINVAL;
    if (s->memsz > s->map_len || s->filesz > s->map_len ||
        (s->filesz > s->memsz && s->filesz - s->memsz >= page)) return -EINVAL;
    if (s->src_off > size || s->filesz > size - s->src_off) return -EINVAL;
    if (s->dst_off > plan->file_size || s->map_len > plan->file_size - s->dst_off) return -EINVAL;
    if (prev && prev->dst_off + prev->map_len > s->dst_off) return -EINVAL;
    return 0;
}

/* Code pages follow the segment ranges and each other. Subtraction keeps
 * malformed offsets from wrapping into an apparently valid file interval. */
static int stage_slot_ok(const struct kclf_stage_plan *plan, u64 offset, u64 after, u64 page)
{
    return !(offset & (page - 1)) && offset >= after && offset <= plan->file_size &&
           page <= plan->file_size - offset;
}

/* Segment-staged image: one anonymous file describing the whole image, with
 * the ELF header already dropped (unless keepelf) and every writable tail
 * materialized as zeros.  Nothing is written after the mapping is created. */
int kclf_stage_tmp_image(const char *path, const void *data, unsigned long size,
                         const struct kclf_stage_plan *plan, struct file **out)
{
    struct file *file;
    char name[KCLF_PATH_MAX];
    u64 page = (u64)kclf_page_size;
    u64 after;
    unsigned i;
    int rc;

    if (!out) return -EINVAL;
    *out = 0;
    if (!plan || !kclf_tmp_path(path) || !data || !size || size > KCLF_STAGE_MAX) return -EINVAL;
    if (!page || (page & (page - 1)) || !plan->nseg || plan->nseg > KE_PHNUM) return -EINVAL;
    if (!plan->file_size || (plan->file_size & (page - 1)) || plan->file_size > KCLF_STAGE_MAX)
        return -E2BIG;
    if (!kclf_tmp_backing || !kclf_ks.shmem_file_setup || !kclf_ks.kernel_write || !kclf_ks.fput)
        return -EOPNOTSUPP;
    for (i = 0; i < plan->nseg; i++)
        if ((rc = stage_segment_ok(plan, size, i, page))) return rc;
    after = plan->seg[plan->nseg - 1].dst_off + plan->seg[plan->nseg - 1].map_len;
    if (!stage_slot_ok(plan, plan->tls_code_off, after, page)) return -EINVAL;
    after = plan->tls_code_off + page;
    for (i = 0; i < KCLF_MAX_REQ; i++) {
        if (!stage_slot_ok(plan, plan->tramp_off[i], after, page)) return -EINVAL;
        after = plan->tramp_off[i] + page;
    }
    if (plan->header_len && (plan->header_off >= plan->file_size ||
                             plan->header_len > plan->file_size - plan->header_off))
        return -EINVAL;
    stage_name(name, sizeof(name));
    file = kclf_ks.shmem_file_setup(name, (loff_t)plan->file_size, 0);
    if (!file || (unsigned long)file >= (unsigned long)-4095)
        return file ? (int)(long)file : -ENOMEM;
    for (i = 0; i < plan->nseg; i++) {
        const struct kclf_stage_segment *s = &plan->seg[i];
        /* The page prefix in front of p_offset is copied too, so the mapped
         * page and the file page describe the same bytes. */
        if (s->filesz && (rc = kclf_write_file(file, s->dst_off, (const u8 *)data + s->src_off, s->filesz)))
            goto fail;
        /* .bss and the partial tail page: the file content is zero either way.
         * For a writable segment the pages are allocated now so the borrowed
         * thread takes no data fault when the payload first writes them. */
        if ((s->prot & 2) && s->map_len > s->filesz &&
            (rc = stage_zeros(file, s->dst_off + s->filesz, s->map_len - s->filesz)))
            goto fail;
    }
    /* The loader consumed the headers; a byte-identical ELF header left in the
     * image is what a known-payload scanner anchors on. */
    if (plan->header_len && (rc = stage_zeros(file, plan->header_off, plan->header_len))) goto fail;
    *out = file;
    return 0;
fail:
    kclf_ks.fput(file);
    return rc;
}
