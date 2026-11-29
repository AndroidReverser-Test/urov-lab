/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Manual backend. Never calls bionic's dlopen/dlsym/dlclose, or edits soinfo.
 * The caller must keep all preloaded dependency providers resident throughout
 * the payload lifetime. This is an explicit, isolated dependency scope, not a
 * reconstruction of bionic namespace/global interposition state. */
#include "kclf_internal.h"
#include "kclf_elf.h"
#include "kclf_tls.h"
#include <log.h>
#include <kputils.h>
#include <linux/string.h>
#include <linux/kernel.h>
#include <syscall.h>
#include <uapi/asm-generic/unistd.h>
#include <uapi/asm-generic/errno.h>

#define KM_IMAGES KCLF_MAX_IMAGES
/* Loaded-provider table. Modern protected apps map far more shared objects than
 * the historical fixed 512 (Douyin/aweme: 543 objects with a DT_SONAME), so the
 * table grows on demand. An incomplete table cannot safely distinguish
 * same-SONAME providers from different namespaces, so allocation failure or
 * KM_PROVIDERS_MAX exhaustion aborts preparation before dependency selection. */
#define KM_PROVIDERS_INIT 64
#define KM_PROVIDERS_MAX 4096
#define KM_SCOPE 128
#define KM_CALLS 128
#define KM_IFUNCS 64
#define KM_FILE_MAX (64UL * 1024 * 1024)
#define KM_STRING_BUDGET (256ULL * 1024 * 1024)
#define KM_NODELETE_ELF 1
#define KM_NODELETE_EMUTLS 2
#define KM_NODELETE_TLS 4
#define KM_FREE 0
#define KM_BUSY 1
#define KM_LIVE 2
#define KM_ABANDONED 3
#define KM_NEW 1
#define KM_GET 2
#define KM_PUT 3
#define KM_DROP 4

/* values are kept local so the module does not depend on uapi stubs */
#define KM_PROT_READ 0x1
#define KM_PROT_WRITE 0x2
#define KM_PROT_EXEC 0x4
#define KM_MAP_SHARED 0x01
#define KM_MAP_PRIVATE 0x02
#define KM_MAP_FIXED 0x10
#define KM_MAP_ANONYMOUS 0x20

struct kclf_manual_image {
    int state;
    u32 refs, nfini;
    u64 id, mm, map, length, bias;
    u64 tls_map, tls_length;
    u64 tls_code, tls_code_len; /* EL0 TLS runtime code page (file-backed) */
    u64 tls_code_off; /* TLS runtime slot inside the synthesized image file */
    u64 tramp_off[KCLF_MAX_REQ]; /* per-request trampoline slots in that file */
    u32 tramp_used; /* bit per claimed trampoline slot */
    struct pid *owner; /* process (TGID), not the borrowed execution thread */
    struct file *backing; /* owned anonymous-file reference; NULL for ordinary path-backed images */
    u64 backing_size; /* size of the synthesized image file, 0 when not synthesized */
    u8 shared_backing; /* all image VMA/code pages are MAP_SHARED mappings of @backing */
    char path[KCLF_PATH_MAX];
    u64 fini[KM_CALLS];
    int nodelete;
    int hdr_kept; /* the creating injection kept the in-memory ELF headers */
    pid_t original_tid;
    u64 linker_base, linker_end;
};

struct km_context;
/* Loaded-image view over the payload snapshot (see map_layout).  It keeps its
 * own copy of the program headers because ke_open() rewrites the object while
 * it is reading through this view. */
struct km_image_view
{
    struct km_context *owner;
    struct ke_phdr ph[KE_PHNUM];
    unsigned phnum;
    u64 bias;
    const u8 *snapshot;
    unsigned long size;
};
/* Provider metadata is read from the file's page cache, not from the target's
 * mapped PT_LOAD pages.  GUP-reading a cold provider page would fault it into
 * the target mm and raise the target's own VmRSS/VmHWM, which an in-process
 * integrity checker can observe as "an unknown module was parsed here".  The
 * view translates target virtual addresses back to file offsets using the
 * mapping's vm_pgoff and the provider's own PT_LOAD geometry. */
struct km_provider_view {
    struct km_context *owner;
    struct ke_object *object; /* object whose ph[] describes the loaded image */
    struct file *file;
    u64 file_size;
    u64 header_addr; /* mapping address whose file position is header_off */
    u64 header_off;
    u64 header_end; /* end of the contiguous ELF header + program-header table */
    u64 file_base; /* file position of ELF offset zero */
    u64 bias;
    u64 string_budget;
};
struct km_provider {
    struct ke_object object;
    struct km_provider_view view;
    struct ke_io io;
    char name[KE_NAME]; /* DT_SONAME */
    char path[KCLF_PATH_MAX]; /* maps pathname: namespace/load-origin evidence */
};
struct km_tls_fixup { u64 where, offset; };
struct km_context {
    struct kclf_req *r;
    struct ke_io io;
    struct ke_object object, candidate;
    struct km_provider_view probe; /* scratch file view for one candidate */
    struct ke_phdr probe_ph[KE_PHNUM]; /* raw provider headers, never on stack */
    struct km_provider *providers; /* vmalloc'ed, grown on demand */
    unsigned nproviders, provider_cap;
    unsigned nfile_providers, nresident_providers; /* discovery source counters */
    unsigned nscope, scope[KM_SCOPE];
    struct file *file; /* payload backing, opened/created with target credentials */
    void *snapshot;
    unsigned long file_size;
    struct kclf_stage_plan plan; /* synthesized image layout (SME) */
    struct km_image_view view; /* loaded-image validation view over the snapshot */
    u8 shared; /* the image is mapped through the synthesized shared file */
    u64 *values;
    u8 *resolved;
    char *symbol_name; /* full name scratch, reused; never on the kernel stack */
    unsigned long symbol_name_cap;
    u64 string_budget;
    u64 fixups[KM_IFUNCS][3];
    struct km_tls_fixup *tls_fixups;
    unsigned ntls, tls_cap;
    struct kclf_vm_range *ranges;
    unsigned nranges;
};

static struct kclf_manual_image images[KM_IMAGES];
static int registry_lock;
static u64 next_image = 1;

/* Non-sleeping metadata transactions. Never hold this lock across GUP, VFS,
 * mmap, callbacks or user code. A contending controller simply retries. */
static int lock_registry(void)
{
    return !__atomic_exchange_n(&registry_lock, 1, __ATOMIC_ACQUIRE);
}
static void unlock_registry(void) { __atomic_store_n(&registry_lock, 0, __ATOMIC_RELEASE); }

static void *allocate(unsigned long size)
{
    void *p = kclf_ks.vmalloc(size);
    if (p) memset(p, 0, size);
    return p;
}
static int user_read(void *ctx, u64 at, void *p, unsigned long n)
{
    (void)ctx;
    return n > 0x7fffffffUL ? -E2BIG : kclf_urds(at, p, (int)n);
}
static int user_write(void *ctx, u64 at, const void *p, unsigned long n)
{
    (void)ctx;
    return n > 0x7fffffffUL ? -E2BIG : kclf_uwr(at, p, (int)n);
}
static int file_read(void *context, u64 at, void *p, unsigned long n)
{
    struct km_context *c = context;
    if (at > c->file_size || n > c->file_size - at) return -ENOEXEC;
    memcpy(p, (u8 *)c->snapshot + at, n);
    return 0;
}
static void report(void *context, const char *why, const char *detail)
{
    struct km_context *c = context;
    /* Preserve the first, more specific error (e.g. an unresolved symbol). */
    if (!c->r->err[0]) kclf_set_err(c->r, "manual: %s%s%s", why, *detail ? ": " : "", detail);
}

/* Provider read paths: the file-backed view is the primary one and never
 * touches target pages.  The no-fault fallback only succeeds for pages that are
 * already resident, so it can recover metadata for a provider whose file is
 * unlinked or inaccessible without ever faulting a new page into the target. */
static int provider_view_open(struct km_context *c, const char *path, u64 address, u64 offset,
                              struct ke_io *io, struct ke_object *o);
static void provider_view_close(struct km_provider_view *v);
static void provider_fixup(struct km_context *c);

static int provider_nofault_read(void *context, u64 at, void *p, unsigned long n)
{
    (void)context;
    if (n > 0x7fffffffUL) return -E2BIG;
    return kclf_urd(at, p, (int)n);
}

static void provider_report(void *context, const char *why, const char *detail)
{
    struct km_provider_view *v = context;
    if (v && v->owner) report(v->owner, why, detail);
}

/* Only regular, path-backed files can be reopened for metadata.  Running the
 * file probe over /dev, /proc and similar mappings would open device nodes with
 * the target's credentials for no loader benefit. */
static int provider_path_candidate(const char *path)
{
    if (!path || path[0] != '/') return 0;
    if (!strncmp(path, "/dev/", 5) || !strncmp(path, "/proc/", 6) ||
        !strncmp(path, "/sys/", 5) || !strncmp(path, "/dmabuf", 7) ||
        !strncmp(path, "/memfd:", 7) || !strncmp(path, "/ashmem", 7))
        return 0;
    return !strstr(path, " (deleted)");
}

static int own_mapping(u64 mm, u64 address)
{
    int i, found = 0;
    if (!lock_registry()) return -EBUSY;
    for (i = 0; i < KM_IMAGES; i++) {
        const struct kclf_manual_image *m = &images[i];
        if (m->state && m->mm == mm &&
            ((address >= m->map && address - m->map < m->length) ||
             (address >= m->tls_code && address - m->tls_code < m->tls_code_len) ||
             (address >= m->tls_map && address - m->tls_map < m->tls_length))) { found = 1; break; }
    }
    unlock_registry();
    return found;
}

/* The provider table is reallocated on growth; every embedded view and io
 * context points into its own provider entry, so rebind them after a move. */
static void provider_fixup(struct km_context *c)
{
    unsigned i;
    for (i = 0; i < c->nproviders; i++) {
        struct km_provider *p = &c->providers[i];
        p->view.owner = c;
        p->view.object = &p->object;
        p->io.ctx = &p->view;
        p->io.string_budget = &p->view.string_budget;
    }
}

/* Grow the loaded-provider table geometrically. A target with 543 loaded
 * SONAMEs uses 1024 slots; old and new buffers coexist briefly during growth.
 * Preallocating the maximum would be wasteful for ordinary apps. On failure
 * preserve the existing table and report failure to the mapping walker. */
static int provider_reserve(struct km_context *c, unsigned need)
{
    struct km_provider *grown;
    unsigned cap;

    if (need > KM_PROVIDERS_MAX) return -ENOSPC;
    if (need <= c->provider_cap) return 0;
    if (c->provider_cap >= KM_PROVIDERS_MAX) return -ENOSPC;
    cap = c->provider_cap ? c->provider_cap : KM_PROVIDERS_INIT;
    while (cap < need) cap *= 2;
    if (cap > KM_PROVIDERS_MAX) cap = KM_PROVIDERS_MAX;
    grown = kclf_ks.vmalloc((unsigned long)cap * sizeof(*grown));
    if (!grown) return -ENOMEM;
    if (c->providers) {
        memcpy(grown, c->providers, (size_t)c->nproviders * sizeof(*grown));
        kclf_ks.vfree(c->providers);
    }
    c->providers = grown;
    c->provider_cap = cap;
    provider_fixup(c);
    return 0;
}

/* A protected app can keep an extra read-only mmap of the same ELF file (for
 * integrity scanning) in addition to the loader's real mapping.  Both parse as
 * the same SONAME/path, but the private copy has no executable segment and
 * resolving a provider function through it would branch into non-executable
 * memory. Check complete executable PT_LOAD ranges with a binary search in
 * the cached maps snapshot. With the direct fallback, permissions are unknown
 * and the previous acceptance is retained; this is not a loader lock. */
static int provider_exec_mapped(struct km_context *c, const struct ke_object *o)
{
    unsigned i;
    for (i = 0; i < o->phnum; i++) {
        const struct ke_phdr *p = &o->ph[i];
        u64 address, end;
        unsigned lo = 0, hi = c->nranges;
        if (p->type != 1 || !(p->flags & 1) || !p->memsz) continue;
        address = o->bias + p->vaddr;
        end = address + p->memsz;
        while (lo < hi) {
            unsigned mid = lo + (hi - lo) / 2;
            if (c->ranges[mid].end <= address) lo = mid + 1;
            else hi = mid;
        }
        while (address < end) {
            const struct kclf_vm_range *v;
            if (lo == c->nranges) return 0;
            v = &c->ranges[lo++];
            if (v->start > address || (v->prot >= 0 && !(v->prot & 4))) return 0;
            address = v->end;
        }
    }
    return 1;
}

static int collect(u64 address, const char *path, u64 offset, void *context)
{
    struct km_context *c = context;
    struct ke_io pio;
    struct ke_object *o = &c->candidate;
    struct km_provider *provider;
    unsigned i;
    char name[KE_NAME];
    int own, rc, from_file = 0;

    own = own_mapping(c->r->mm, address);
    if (own < 0) return own;
    if (own) return 0; /* manual modules are not implicitly dependency providers */
    memset(o, 0, sizeof(*o));
    /* Primary path: parse the provider from its file page cache.  The target's
     * own mapped pages are never read, so a cold .dynsym/.dynstr page is not
     * faulted into the target's address space just because it is a dependency. */
    if (provider_path_candidate(path) && offset != ~0ULL)
        from_file = !provider_view_open(c, path, address, offset, &pio, o);
    if (!from_file) {
        /* A memfd/unlinked provider cannot be reopened by path.  Parse it from
         * resident target pages only: copy_from_user_nofault fails instead of
         * faulting a missing page in, so this fallback cannot grow target RSS. */
        u32 magic;
        if (kclf_urd(address, &magic, 4) || magic != 0x464c457fU) return 0;
        memset(&pio, 0, sizeof(pio));
        pio.ctx = c;
        pio.limit = kclf_user_limit;
        pio.read = provider_nofault_read;
        /* Discovery must not poison r->err with expected misses; a selected
         * provider gets the reporting error callback below. */
    }
    rc = ke_open(&pio, address, o, 0);
    if (!rc && !o->soname) rc = -ENOEXEC;
    if (!rc) rc = ke_string(&pio, o, o->soname, name);
    if (!rc && !provider_exec_mapped(c, o)) rc = -EACCES;
    if (rc) {
        rc = 0;
        goto skip;
    }
    for (i = 0; i < c->nproviders; i++) if (c->providers[i].object.bias == o->bias) {
        rc = 0;
        goto skip;
    }
    if (c->nproviders == c->provider_cap) {
        if ((rc = provider_reserve(c, c->nproviders + 1))) {
            report(c, rc == -ENOMEM ? "provider table allocation failed"
                                    : "provider table limit exceeded", "");
            goto skip;
        }
    }
    provider = &c->providers[c->nproviders];
    memset(provider, 0, sizeof(*provider));
    memcpy(&provider->object, o, sizeof(*o));
    provider->view.owner = c;
    provider->view.object = &provider->object;
    provider->view.string_budget = KM_STRING_BUDGET;
    provider->io = pio;
    provider->io.string_budget = &provider->view.string_budget;
    provider->io.error = report; /* nofault providers use c as io.ctx */
    if (from_file) {
        provider->view = c->probe;
        provider->view.owner = c;
        provider->view.object = &provider->object;
        provider->io = pio;
        provider->io.ctx = &provider->view;
        provider->io.error = provider_report;
        provider->io.string_budget = &provider->view.string_budget;
        /* Ownership moved to the table entry; do not close it below. */
        c->probe.file = 0;
    }
    memcpy(provider->name, name, strlen(name) + 1);
    if (path && *path) {
        strncpy(provider->path, path, sizeof(provider->path) - 1);
        provider->path[sizeof(provider->path) - 1] = 0;
    }
    c->nproviders++;
    if (from_file) c->nfile_providers++;
    else c->nresident_providers++;
    if (!strcmp(name, "ld-android.so")) {
        c->r->ld.linker_base = o->bias + o->low;
        c->r->ld.linker_end = o->bias + o->high;
    }
    return 0;
skip:
    if (from_file) provider_view_close(&c->probe);
    return rc;
}

/* Loaded providers are chosen with the same origin-first idea bionic uses for
 * a namespace's local group. A plain global SONAME table cannot distinguish
 * e.g. the four libc++.so copies that Android 12 keeps for different APEX
 * namespaces; the mapping pathname identifies the load origin. */
static int same_dir(const char *a, const char *b)
{
    const char *as = 0, *bs = 0, *p;
    if (!a || !b || !*a || !*b) return 0;
    for (p = a; *p; p++) if (*p == '/') as = p;
    for (p = b; *p; p++) if (*p == '/') bs = p;
    if (!as || !bs || as - a != bs - b) return 0;
    return !memcmp(a, b, (size_t)(as - a));
}

static int same_apex(const char *a, const char *b)
{
    const char *ae, *be;
    if (!a || !b || strncmp(a, "/apex/", 6) || strncmp(b, "/apex/", 6)) return 0;
    a += 6; b += 6;
    for (ae = a; *ae && *ae != '/'; ae++);
    for (be = b; *be && *be != '/'; be++);
    return ae - a == be - b && !memcmp(a, b, (size_t)(ae - a));
}

static int same_partition(const char *a, const char *b)
{
    const char *ae, *be;
    if (!a || !b || *a != '/' || *b != '/') return 0;
    /* APEX modules are separate namespaces even though they share /apex.
     * /data is a filesystem root, not a shared load origin: /data/local/tmp
     * must not be treated as related to an app's private library directory. */
    if (!strncmp(a, "/apex/", 6) || !strncmp(b, "/apex/", 6)) return 0;
    if (!strncmp(a, "/data/", 6) || !strncmp(b, "/data/", 6)) return 0;
    for (ae = a + 1; *ae && *ae != '/'; ae++);
    for (be = b + 1; *be && *be != '/'; be++);
    return ae - a == be - b && !memcmp(a, b, (size_t)(ae - a));
}

static unsigned common_prefix(const char *a, const char *b)
{
    unsigned n = 0;
    while (a[n] && a[n] == b[n] && n < 4095) n++;
    return n;
}

static int vendor_origin(const char *path)
{
    return !strncmp(path, "/vendor/", 8) || !strncmp(path, "/odm/", 5);
}

/* Higher score means a closer load origin. The bands leave room for the
 * common-prefix tie-breaker inside each class. */
static int provider_score(const char *importer, const struct km_provider *p)
{
    if (!importer || !*importer || !p->path[0]) return 0;
    if (!strcmp(importer, p->path)) return 1000000;
    if (same_dir(importer, p->path)) return 800000;
    if (same_apex(importer, p->path)) return 600000;
    if (same_partition(importer, p->path)) return 400000;
    /* Vendor/ODM namespaces normally link against the VNDK APEX, not the
     * platform's /system copy of the same SONAME. */
    if (vendor_origin(importer) && !strncmp(p->path, "/apex/com.android.vndk.", 23)) return 300000;
    if (!strncmp(p->path, "/system/", 8) || !strncmp(p->path, "/system_ext/", 12) ||
        !strncmp(p->path, "/product/", 9)) return 200000;
    if (!strncmp(p->path, "/apex/com.android.runtime/", 26)) return 150000;
    return (int)common_prefix(importer, p->path);
}

static int in_scope(const struct km_context *c, unsigned index)
{
    unsigned i;
    for (i = 0; i < c->nscope; i++) if (c->scope[i] == index) return 1;
    return 0;
}

static int select_provider(struct km_context *c, const char *importer, const char *name)
{
    int best = -1, best_score = -1, distinct = 0;
    const char *best_path = 0;
    unsigned j;
    for (j = 0; j < c->nproviders; j++) {
        const struct km_provider *p = &c->providers[j];
        int score;
        if (strcmp(p->name, name)) continue;
        if (!p->path[0]) {
            /* No mapping pathname (direct-VMA fallback). A single candidate
             * is still unambiguous; multiple ones cannot be distinguished. */
            if (best < 0) {
                best = (int)j;
                best_score = 0;
                best_path = p->path;
                distinct = 0;
            } else if (best_score <= 0) {
                distinct = 1;
            }
            continue;
        }
        score = provider_score(importer, p);
        if (score > best_score) {
            best = (int)j;
            best_score = score;
            best_path = p->path;
            distinct = 0;
        } else if (score == best_score) {
            if (strcmp(best_path, p->path)) distinct = 1;
            else if (!in_scope(c, (unsigned)best) && in_scope(c, j)) best = (int)j;
        }
    }
    if (best < 0) {
        report(c, "DT_NEEDED is not already loaded", name);
        return -ENOENT;
    }
    if (distinct) {
        unsigned k;
        logki("kclf: ambiguous provider %s importer=%s best=%d\n", name, importer, best);
        for (k = 0; k < c->nproviders; k++)
            if (!strcmp(c->providers[k].name, name))
                logki("kclf:   candidate %s score=%d\n", c->providers[k].path,
                      provider_score(importer, &c->providers[k]));
        report(c, "ambiguous loaded SONAME (no namespace match)", name);
        return -EEXIST;
    }
    return best;
}

static int add_needed(struct km_context *c, struct ke_io *io, const struct ke_object *o,
                      const char *importer)
{
    unsigned i, j;
    for (i = 0; i < o->nneeded; i++) {
        char name[KE_NAME];
        int found;
        if (ke_string(io, o, o->needed[i], name)) return -ENOEXEC;
        if (!name[0]) return -ENOEXEC;
        found = select_provider(c, importer, name);
        if (found < 0) return found;
        for (j = 0; j < c->nscope; j++) if (c->scope[j] == (unsigned)found) break;
        if (j < c->nscope) continue;
        if (c->nscope == KM_SCOPE) return -E2BIG;
        c->scope[c->nscope++] = (unsigned)found;
    }
    return 0;
}

static int read_symbol_name(struct km_context *c, u32 index, u32 offset)
{
    u64 size;
    unsigned long capacity;
    char *grown;
    int rc = ke_string_size(&c->io, &c->object, offset, &size);
    if (rc) return rc;
    /* A payload snapshot is <=64 MiB. Keep auxiliary name storage within the
     * same existing resource budget, including any malformed BSS string table. */
    if (size > KM_FILE_MAX) {
        kclf_set_err(c->r, "manual: symbol %u name size=%llu exceeds 64 MiB", index,
                     (unsigned long long)size);
        return -E2BIG;
    }
    if (size > c->symbol_name_cap) {
        capacity = c->symbol_name_cap ? c->symbol_name_cap : KE_NAME;
        while (capacity < size) capacity *= 2;
        grown = allocate(capacity);
        if (!grown) {
            kclf_set_err(c->r, "manual: symbol %u name allocation failed size=%llu", index,
                         (unsigned long long)size);
            return -ENOMEM;
        }
        if (c->symbol_name) kclf_ks.vfree(c->symbol_name);
        c->symbol_name = grown;
        c->symbol_name_cap = capacity;
    }
    /* Copy only the measured size, so concurrent growth fails rather than
     * silently substituting a name longer than the validated one. */
    return ke_string_copy(&c->io, &c->object, offset, c->symbol_name, size);
}

/* compiler-rt emutls uses a pthread key, not an ELF TLS module. Its key's
 * destructor lives in the payload and may run on any thread long after init.
 * Keep code, control objects and templates mapped until the owning mm exits;
 * do not depend on bionic's dlclose-only __emutls_unregister_key callback. */
static int require_emutls_residency(struct km_context *c, const struct ke_sym *s)
{
    const struct ke_object *o = &c->object;
    unsigned bind = s->info >> 4;
    if (!s->shndx || s->shndx >= 0xff00 || (s->info & 15) != 2 ||
        (bind != 0 && bind != 1 && bind != 2)) {
        report(c, "emutls requires a payload-defined ordinary function", "__emutls_get_address");
        return -EOPNOTSUPP;
    }
    if (o->bias >= c->io.limit || s->value >= c->io.limit - o->bias ||
        !ke_contains(o, o->bias + s->value, s->size ? s->size : 1, 1)) {
        report(c, "emutls implementation outside executable PT_LOAD", "");
        return -ENOEXEC;
    }
    if (c->r->flags & KCLF_F_UNLOAD) {
        report(c, "emutls requires residency until process exit; conflicts with unload", "");
        return -EOPNOTSUPP;
    }
    c->r->image->nodelete |= KM_NODELETE_EMUTLS;
    return 0;
}

static int prepare_tls_policy(struct km_context *c)
{
    u32 i;
    int rc, controls = 0;
    if (c->object.tls) {
        if (c->r->flags & KCLF_F_UNLOAD) {
            report(c, "ELF TLS requires residency until process exit; conflicts with unload", "");
            return -EOPNOTSUPP;
        }
        c->r->image->nodelete |= KM_NODELETE_TLS;
    }
    /* Inspect definitions too: a locally bound/direct emutls call need not
     * have a dynamic relocation referring to __emutls_get_address. */
    for (i = 1; i < c->object.symcount; i++) {
        struct ke_sym s;
        const char *name;
        if ((rc = ke_symbol(&c->io, &c->object, i, &s))) return rc;
        if ((rc = read_symbol_name(c, i, s.name))) return rc;
        name = c->symbol_name;
        if (!strcmp(name, "__emutls_get_address")) {
            if ((rc = require_emutls_residency(c, &s))) return rc;
        } else if (!strncmp(name, "__emutls_v.", 11) || !strncmp(name, "__emutls_t.", 11)) {
            if (!s.shndx) {
                report(c, "cross-DSO emutls control/template unsupported", name);
                return -EOPNOTSUPP;
            }
            controls = 1;
        }
    }
    if (controls && !(c->r->image->nodelete & KM_NODELETE_EMUTLS)) {
        report(c, "emutls controls require a visible payload-defined runtime", "");
        return -EOPNOTSUPP;
    }
    return 0;
}

static int resolve_import(void *context, u32 index, u64 *value)
{
    struct km_context *c = context;
    struct ke_object *o = &c->object;
    struct ke_sym s;
    char *name, version[KE_NAME];
    u32 hash;
    unsigned i, type;
    int rc;
    if (index >= o->symcount) return -ENOEXEC;
    if (c->resolved[index]) { *value = c->values[index]; return c->resolved[index] == 2 ? 1 : 0; }
    if ((rc = ke_symbol(&c->io, o, index, &s))) return rc;
    if ((rc = read_symbol_name(c, index, s.name))) return rc;
    name = c->symbol_name;
    type = s.info & 15;
    if ((s.info >> 4) == 10 || (type != 0 && type != 1 && type != 2 && type != 10)) {
        report(c, "payload GNU_UNIQUE/TLS/IFUNC symbol unsupported", name);
        return -EOPNOTSUPP;
    }
    /* These registrations need loader-owned metadata for safe lifetime/CFI.
     * Ordinary malloc/pthread/libc calls are allowed and resolved normally. */
    if (!strcmp(name, "__cxa_thread_atexit_impl") || !strcmp(name, "__cxa_thread_atexit") ||
        !strcmp(name, "__cfi_slowpath") || !strcmp(name, "__cfi_slowpath_diag")) {
        report(c, "loader-integrated TLS destructor/cross-DSO CFI unsupported", name);
        return -EOPNOTSUPP;
    }
    if (!strcmp(name, "__emutls_get_address") && (rc = require_emutls_residency(c, &s))) return rc;
    if (s.shndx) {
        if (type == 10) { report(c, "payload-defined IFUNC/IRELATIVE unsupported", name); return -EOPNOTSUPP; }
        if (s.shndx == 0xfff1) *value = s.value;
        else {
            if (s.shndx >= 0xff00 || s.value >= c->io.limit - o->bias) return -ENOEXEC;
            *value = o->bias + s.value;
            if (!ke_contains(o, *value, s.size ? s.size : 1, type == 2 ? 1 : 0)) return -ENOEXEC;
        }
    } else {
        if ((s.info >> 4) != 1 && (s.info >> 4) != 2) return -ENOEXEC;
        if (s.other & 3) {
            report(c, "non-default visibility on undefined symbol", name);
            return -ENOEXEC;
        }
        if (ke_required_version(&c->io, o, index, version, &hash)) return -ENOEXEC;
        for (i = 0; i < c->nscope; i++) {
            struct km_provider *p = &c->providers[c->scope[i]];
            struct ke_sym provider_symbol;
            rc = ke_lookup(&p->io, &p->object, name, version, hash, &provider_symbol, value);
            if (rc < 0) return rc;
            if (rc) {
                if ((provider_symbol.info & 15) == 10) {
                    c->values[index] = *value;
                    c->resolved[index] = 2;
                    return 1; /* run the already-loaded provider's resolver in EL0 */
                }
                break;
            }
        }
        if (i == c->nscope) {
            if ((s.info >> 4) != 2) { report(c, "unresolved import/version", name); return -ENOENT; }
            *value = 0; /* ELF undefined weak symbol */
        }
    }
    c->values[index] = *value;
    c->resolved[index] = 1;
    return 0;
}

static int defer_ifunc(void *context, u64 where, u32 index, s64 addend)
{
    struct km_context *c = context;
    struct ke_object *o = &c->object;
    unsigned n = c->r->ifunc_count;
    /* Call vectors are validated/snapshotted before entering EL0. A deferred
     * write here would otherwise silently omit (or retain a stale) callback. */
    if ((where >= o->init_array && where - o->init_array < o->init_count * 8) ||
        (where >= o->fini_array && where - o->fini_array < o->fini_count * 8)) {
        report(c, "IFUNC initializer/finalizer pointer unsupported", "");
        return -EOPNOTSUPP;
    }
    if (o->tls) {
        const struct ke_phdr *tls = &o->ph[o->tls_index];
        u64 first = o->bias + tls->vaddr;
        if (tls->filesz && where < first + tls->filesz && where + 8 > first) {
            report(c, "deferred IFUNC in TLS template unsupported", "");
            return -EOPNOTSUPP;
        }
    }
    if (n == KM_IFUNCS) { report(c, "too many IFUNC fixups", ""); return -E2BIG; }
    c->fixups[n][0] = c->values[index];
    c->fixups[n][1] = where;
    c->fixups[n][2] = (u64)addend;
    c->r->ifunc_count++;
    return 0;
}

static int defer_tlsdesc(void *context, u64 where, u64 offset)
{
    struct km_context *c = context;
    if (c->ntls == c->tls_cap) {
        unsigned cap = c->tls_cap ? c->tls_cap * 2 : 16;
        struct km_tls_fixup *grown;
        if (c->ntls == KE_RELOCS) return -E2BIG;
        if (cap > KE_RELOCS) cap = KE_RELOCS;
        grown = allocate((unsigned long)cap * sizeof(*grown));
        if (!grown) return -ENOMEM;
        if (c->tls_fixups) {
            memcpy(grown, c->tls_fixups, c->ntls * sizeof(*grown));
            kclf_ks.vfree(c->tls_fixups);
        }
        c->tls_fixups = grown;
        c->tls_cap = cap;
    }
    c->tls_fixups[c->ntls++] = (struct km_tls_fixup){where, offset};
    return 0;
}

static int prepare_tls_runtime(struct km_context *c)
{
    static const char *const names[] = {
        "pthread_key_create", "pthread_getspecific", "pthread_setspecific", "abort"
    };
    struct kclf_req *r = c->r;
    struct kclf_manual_image *m = r->image;
    const struct ke_phdr *tls;
    struct km_provider *libc;
    u64 state[KT_SIZE / 8];
    u64 page = kclf_page_size, length, base, args, template;
    unsigned long code_size = (unsigned long)(kclf_tls_end - kclf_tls_start);
    unsigned i;
    int index, rc;
    if (!c->object.tls) return 0;
    memset(state, 0, sizeof(state));
    tls = &c->object.ph[c->object.tls_index];
    if (!code_size || code_size > page) return -E2BIG;
    index = select_provider(c, r->path, "libc.so");
    if (index < 0) return index;
    libc = &c->providers[index];
    for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        struct ke_sym s;
        u64 value;
        rc = ke_lookup(&libc->io, &libc->object, names[i], "", 0, &s, &value);
        if (rc < 0) return rc;
        if (!rc || (s.info & 15) != 2 || (value & 3)) {
            report(c, "TLS runtime requires an ordinary libc function", names[i]);
            return -EOPNOTSUPP;
        }
        state[KT_KEY_CREATE / 8 + i] = value;
    }
    /* One EL0 code page plus a separate RW block holding the state,
     * descriptor arguments and the relocated template. The code page is backed
     * by the payload's image file (its own reserved slot in a synthesized
     * shared image, a private mapping of the snapshot otherwise), so the
     * resident TLS runtime does not create an anonymous executable VMA either.
     * The metadata block becomes read-only through the normal completion RELRO
     * pass. Its mapping is owned by the image before any fallible
     * copy/protection. */
    length = (KT_SIZE + (u64)c->ntls * 16 + tls->filesz + page - 1) & ~(page - 1);
    base = kclf_ks.vm_mmap(0, 0, length, 3, 0x22, 0);
    if (!base || base >= (u64)-4095) return base ? (int)(long)base : -ENOMEM;
    m->tls_map = base;
    m->tls_length = length;
    if (base >= c->io.limit || length > c->io.limit - base) return -EFAULT;
    if (m->shared_backing) {
        /* A shared read-only page has no private copy: write the runtime into
         * its file slot first, then map it with the final protection. */
        if (!m->backing_size || m->tls_code_off >= m->backing_size ||
            page > m->backing_size - m->tls_code_off)
            return -ENOEXEC;
        rc = kclf_write_file(r->code_file, m->tls_code_off, kclf_tls_start, code_size);
        if (!rc && code_size < page)
            rc = kclf_zero_file(r->code_file, m->tls_code_off + code_size, page - code_size);
        if (!rc) rc = (int)kclf_map_shared_code(r->code_file, m->tls_code_off, page, &m->tls_code);
    } else {
        rc = (int)kclf_map_file_code(r->code_file, r->code_path, kclf_tls_start, code_size, page, &m->tls_code);
    }
    if (m->tls_code) m->tls_code_len = page;
    if (rc) return rc;
    args = base + KT_SIZE;
    template = args + (u64)c->ntls * 16;
    state[KT_MEMSZ / 8] = tls->memsz;
    state[KT_FILESZ / 8] = tls->filesz;
    state[KT_ALIGN / 8] = tls->align > 1 ? tls->align : 1;
    state[KT_FIRSTBYTE / 8] = tls->vaddr & (state[KT_ALIGN / 8] - 1);
    state[KT_TEMPLATE / 8] = template;
    if (kclf_uwr(base, state, sizeof(state))) return -EFAULT;
    for (i = 0; i < c->ntls; i++) {
        u64 argument[2] = {base, c->tls_fixups[i].offset};
        u64 descriptor[2] = {m->tls_code + (u64)(kclf_tls_resolve - kclf_tls_start), args + (u64)i * 16};
        if (kclf_uwr(descriptor[1], argument, sizeof(argument)) ||
            kclf_uwr(c->tls_fixups[i].where, descriptor, sizeof(descriptor))) return -EFAULT;
    }
    /* Relocations in .tdata (e.g. a pointer to a global) must be reflected in
     * every thread's initial value. The raw file snapshot contains stale
     * addresses. Deferred IFUNC writes into this template are rejected. */
    for (u64 off = 0; off < tls->filesz;) {
        u8 chunk[256];
        int n = tls->filesz - off > sizeof(chunk) ? (int)sizeof(chunk) : (int)(tls->filesz - off);
        if (kclf_urds(c->object.bias + tls->vaddr + off, chunk, n) ||
            kclf_uwr(template + off, chunk, n)) return -EFAULT;
        off += (u64)n;
    }
    if (r->relro_count == KCLF_MAX_RELRO) return -E2BIG;
    r->relro[r->relro_count][0] = base;
    r->relro[r->relro_count++][1] = length;
    r->tls_init = m->tls_code + (u64)(kclf_tls_init - kclf_tls_start);
    r->tls_arg = base;
    return 0;
}

static int read_hwcap(struct km_context *c)
{
    struct file *f;
    loff_t pos = 0;
    unsigned i;
    int ended = 0, got_hwcap = 0, rc = 0;
    /* AT_HWCAP is a CPU/kernel property, identical for every AArch64 process.
     * Prefer the kernel accessors: Android marks app processes non-dumpable,
     * which makes even /proc/thread-self/auxv root-owned and unreadable with
     * the target's own credentials. */
    if (kclf_ks.cpu_get_elf_hwcap) {
        c->r->hwcap = kclf_ks.cpu_get_elf_hwcap();
        c->r->hwcap2 = kclf_ks.cpu_get_elf_hwcap2 ? kclf_ks.cpu_get_elf_hwcap2() : 0;
        return 0;
    }
    if (!kclf_ks.vfs_read) { report(c, "target auxv reader unavailable", ""); return -EOPNOTSUPP; }
    f = kclf_ks.filp_open("/proc/thread-self/auxv", 0, 0);
    if (!f) { report(c, "cannot open target auxv", ""); return -ENOENT; }
    if ((unsigned long)f >= (unsigned long)-4095) {
        rc = (int)(long)f;
        report(c, "cannot open target auxv (credentials/non-dumpable)", "");
        return rc;
    }
    for (i = 0; i < 128; i++) {
        u64 pair[2];
        /* The real target buffer also works with legacy procfs ->read. */
        long n = kclf_ks.vfs_read(f, (char *)c->r->param_addr, 16, &pos);
        if (n != 16 || kclf_urds(c->r->param_addr, pair, 16)) { rc = -EIO; break; }
        if (!pair[0]) { ended = 1; break; }
        if (pair[0] == 16) { c->r->hwcap = pair[1]; got_hwcap = 1; }
        if (pair[0] == 26) c->r->hwcap2 = pair[1];
    }
    kclf_ks.fput(f);
    if (!ended || !got_hwcap) rc = -ENOEXEC;
    if (rc) report(c, "cannot read target AT_HWCAP/AT_HWCAP2", "");
    return rc;
}

static int read_snapshot(struct km_context *c)
{
    struct file *f = kclf_ks.filp_open(c->r->path, 0, 0);
    loff_t size, pos = 0;
    int rc = 0;
    if (!f || (unsigned long)f >= (unsigned long)-4095) {
        rc = f ? (int)(long)f : -ENOENT;
        kclf_set_err(c->r, "manual: open library failed rc=%d", rc);
        return rc;
    }
    size = kclf_ks.vfs_llseek(f, 0, 2);
    if (size < (loff_t)sizeof(struct ke_ehdr) || size > (loff_t)KM_FILE_MAX) { rc = -ENOEXEC; goto out; }
    c->file_size = (unsigned long)size;
    c->snapshot = allocate(c->file_size);
    if (!c->snapshot) { rc = -ENOMEM; goto out; }
    while (pos < size) {
        unsigned long n = size - pos;
        long got;
        if (n > 65536) n = 65536;
        got = kclf_ks.kernel_read(f, (u8 *)c->snapshot + pos, n, &pos);
        if (got <= 0 || (unsigned long)got > n) { rc = got < 0 ? (int)got : -ENOEXEC; break; }
    }
    if (!rc) c->file = f;
out:
    if (rc) kclf_ks.fput(f);
    if (rc && !c->r->err[0]) kclf_set_err(c->r, "manual: file snapshot failed rc=%d (limit 64 MiB)", rc);
    return rc;
}

/* Bytes of the file that can back a segment mapping, page rounded.  A mapping
 * may include the file's partial last page (the tail reads as zero in a
 * private mapping) but never a page beyond it, which would SIGBUS on access. */
static u64 file_backed_length(const struct km_context *c, const struct ke_phdr *p, u64 page)
{
    u64 foff, end, limit;
    if (!p->filesz) return 0; /* pure .bss segment: anonymous pages only */
    foff = p->offset & ~(page - 1);
    end = (p->offset + p->filesz + page - 1) & ~(page - 1);
    limit = (c->file_size + page - 1) & ~(page - 1);
    if (end > limit) end = limit;
    return end > foff ? end - foff : 0;
}

static long map_fixed(u64 want, struct file *file, u64 len, int prot, u64 offset, int shared)
{
    unsigned long flags = (shared ? KM_MAP_SHARED : KM_MAP_PRIVATE) | KM_MAP_FIXED |
                          (file ? 0 : KM_MAP_ANONYMOUS);
    u64 got;
    got = kclf_ks.vm_mmap(file, want, len, (unsigned long)prot, flags, offset);
    if (!got || got >= (u64)-4095) return got ? (long)got : -ENOMEM;
    return got == want ? 0 : -EINVAL;
}

/* Final protection of a PT_LOAD segment. ke_file_layout already rejected
 * non-readable and writable-executable segments. */
static unsigned segment_prot(const struct ke_phdr *p)
{
    return ((p->flags & 4) ? KM_PROT_READ : 0) | ((p->flags & 2) ? KM_PROT_WRITE : 0) |
           ((p->flags & 1) ? KM_PROT_EXEC : 0);
}

/* --- synthesized image file (system mapping envelope) --- */

/* 0..7 pages of random padding.  Applied before the first segment, between
 * segments and before the code slots, so file offsets, image size and the VMA
 * layout are not a stable signature. */
static u64 stage_pad_pages(void)
{
    return get_random_u64() % 8;
}

/* Bytes of the in-memory ELF header block the loader does not need any more:
 * the ELF header plus, when it fits in the first page, the program-header
 * table.  Identical to what the in-place scrub used to overwrite. */
static u64 header_block_len(const struct ke_ehdr *eh, u64 page)
{
    const u64 header_limit = sizeof(struct ke_ehdr) + KE_PHNUM * sizeof(struct ke_phdr);
    u64 total = sizeof(*eh);

    if (eh->phoff >= sizeof(*eh) && eh->phnum && eh->phnum <= KE_PHNUM &&
        eh->phentsize == sizeof(struct ke_phdr)) {
        u64 end = eh->phoff + (u64)eh->phnum * sizeof(struct ke_phdr);
        if (end <= page && end <= header_limit) total = end;
    }
    return total;
}

/* Plan the synthesized image file: one page-aligned range per PT_LOAD in
 * program-header order, then the TLS runtime slot and one slot per concurrent
 * trampoline.  The ELF header location is recorded so staging can drop it
 * before anything maps the file. */
static int build_stage_plan(struct km_context *c, struct kclf_stage_plan *p, u64 page)
{
    struct ke_object *o = &c->object;
    struct ke_ehdr eh;
    u64 cursor = stage_pad_pages() * page;
    int header = 0;
    unsigned i;

    memset(p, 0, sizeof(*p));
    for (i = 0; i < o->phnum; i++) {
        const struct ke_phdr *ph = &o->ph[i];
        struct kclf_stage_segment *s;
        u64 page_off, src_page, copy_len, map_len;

        if (ph->type != 1 || !ph->memsz) continue;
        if (p->nseg == KE_PHNUM) return -E2BIG;
        page_off = ph->offset & (page - 1);
        src_page = ph->offset & ~(page - 1);
        copy_len = page_off + ph->filesz;
        map_len = (page_off + ph->memsz + page - 1) & ~(page - 1);
        if (src_page > c->file_size || copy_len > c->file_size - src_page) return -ENOEXEC;
        cursor += stage_pad_pages() * page;
        cursor = (cursor + page - 1) & ~(page - 1);
        s = &p->seg[p->nseg++];
        s->src_off = src_page;
        s->dst_off = cursor;
        s->filesz = copy_len;
        s->memsz = ph->memsz;
        s->map_len = map_len;
        s->prot = segment_prot(ph);
        /* Exactly one offset-zero readable load segment carries the header
         * (ke_file_layout enforces it); its file page zero is the ELF header. */
        if (!ph->offset && ph->filesz >= sizeof(struct ke_ehdr) && !header) {
            p->header_off = s->dst_off + page_off;
            header = 1;
        }
        cursor += map_len;
        if (cursor > KCLF_STAGE_MAX) return -EFBIG;
    }
    if (!p->nseg) return -ENOEXEC;
    if (!(c->r->flags & KCLF_F_KEEPELF) && header) {
        if (c->file_size < sizeof(eh)) return -ENOEXEC;
        memcpy(&eh, c->snapshot, sizeof(eh));
        p->header_len = header_block_len(&eh, page);
        /* The header block is inside the first page of the offset-zero
         * segment; never let the scrub run into another segment's copy. */
        for (i = 0; i < p->nseg; i++) {
            const struct kclf_stage_segment *s = &p->seg[i];
            if (p->header_off < s->dst_off || p->header_off - s->dst_off >= s->map_len) continue;
            if (p->header_len > s->map_len - (p->header_off - s->dst_off))
                p->header_len = s->map_len - (p->header_off - s->dst_off);
            break;
        }
    }
    cursor += stage_pad_pages() * page;
    cursor = (cursor + page - 1) & ~(page - 1);
    p->tls_code_off = cursor;
    cursor += page;
    for (i = 0; i < KCLF_MAX_REQ; i++) {
        p->tramp_off[i] = cursor;
        cursor += page;
    }
    if (cursor > KCLF_STAGE_MAX) return -EFBIG;
    p->file_size = cursor;
    return 0;
}

/* Read a loaded image through the payload snapshot.  The synthesized file has
 * its ELF header dropped before mapping, so the in-memory copy can no longer
 * serve as the validation source; the snapshot is byte-for-byte what the file
 * was filled from, and translating virtual addresses back to snapshot offsets
 * proves the mapping and the parsed object describe the same bytes. */
static void image_view_error(void *context, const char *why, const char *detail)
{
    struct km_image_view *v = context;
    if (v && v->owner) report(v->owner, why, detail);
}

static int image_view_read(void *context, u64 at, void *p, unsigned long n)
{
    struct km_image_view *v = context;

    if (!v->snapshot || at < v->bias) return -ENOEXEC;
    at -= v->bias;
    while (n) {
        unsigned i, found = 0;
        for (i = 0; i < v->phnum; i++) {
            const struct ke_phdr *ph = &v->ph[i];
            u64 offset, chunk;
            if (ph->type != 1 || !ph->memsz) continue;
            if (at < ph->vaddr || at - ph->vaddr >= ph->memsz) continue;
            offset = at - ph->vaddr;
            chunk = ph->memsz - offset;
            if (chunk > n) chunk = n;
            if (offset < ph->filesz) {
                u64 file = ph->offset + offset;
                if (ph->filesz - offset < chunk) chunk = ph->filesz - offset;
                if (file > v->size || chunk > v->size - file) return -ENOEXEC;
                memcpy(p, v->snapshot + file, (size_t)chunk);
            } else {
                /* p_memsz > p_filesz is the loader's zero-filled .bss. */
                memset(p, 0, (size_t)chunk);
            }
            p = (u8 *)p + chunk;
            at += chunk;
            n -= (unsigned long)chunk;
            found = 1;
            break;
        }
        if (!found) return -ENOEXEC;
    }
    return 0;
}

/* Reserve the address range and derive the image bias.  The reservation also
 * guarantees the mappings are contiguous and cannot be interleaved by another
 * thread of the target; everything not covered by a PT_LOAD stays PROT_NONE. */
static int map_reserve(struct km_context *c, u64 *base_out, u64 *length_out, u64 *bias_out)
{
    struct ke_object *o = &c->object;
    struct kclf_manual_image *m = c->r->image;
    u64 page = (u64)kclf_page_size;
    u64 base, length, bias, pad;

    /* A random pad in front of the image keeps the ELF header away from the
     * start of the first file-backed VMA: the mapping before it is plain
     * anonymous RW, which every process already has. */
    pad = (u64)(1 + (int)(get_random_u64() % 8)) * page;
    length = o->high - o->low + o->alignment + pad;
    base = kclf_ks.vm_mmap(0, 0, length, 0, 0x22, 0);
    if (!base || base >= (u64)-4095) return base ? (int)(long)base : -ENOMEM;
    /* Record ownership before any fallible write, so rollback cannot leak it. */
    m->map = base;
    m->length = length;
    if (base >= kclf_user_limit || length > kclf_user_limit - base) return -EFAULT;
    if (base + pad < o->low) return -EFAULT;
    bias = (base + pad - o->low + o->alignment - 1) & ~(o->alignment - 1);
    if (bias >= kclf_user_limit || o->high - o->low > kclf_user_limit - bias ||
        bias + (o->high - o->low) > base + length) return -EFAULT;
    m->bias = bias;
    *base_out = base;
    *length_out = length;
    *bias_out = bias;
    return 0;
}

/* Install one PT_LOAD with its final protection.  In shared mode the segment
 * is a single MAP_SHARED mapping of its synthesized file range, which already
 * covers p_memsz (the .bss tail reads as zero and its pages are materialized);
 * nothing is written after the mapping exists.  Otherwise the historical
 * private layout is reproduced exactly. */
static int map_segment(struct km_context *c, u64 bias, unsigned index, unsigned si)
{
    const struct ke_phdr *p = &c->object.ph[index];
    u64 page = (u64)kclf_page_size;
    u64 first = bias + (p->vaddr & ~(page - 1));
    u64 end = bias + ((p->vaddr + p->memsz + page - 1) & ~(page - 1));
    unsigned prot = segment_prot(p);
    u64 flen;
    int writable = !!(prot & KM_PROT_WRITE);
    int rc;

    if (c->shared) {
        const struct kclf_stage_segment *s;
        if (si >= c->plan.nseg) return -ENOEXEC;
        s = &c->plan.seg[si];
        if (s->map_len != end - first || s->prot != prot) {
            report(c, "image file layout does not match the payload segments", "");
            return -ENOEXEC;
        }
        rc = map_fixed(first, c->file, s->map_len, (int)prot, s->dst_off, 1);
        if (rc) {
            kclf_set_err(c->r, "manual: PT_LOAD[%u] shared mmap prot=%u rc=%d%s", index, prot, rc,
                         (rc == -EACCES || rc == -EPERM)
                             ? "; check SELinux execute permission for anonymous files" : "");
            return rc;
        }
        return 0;
    }
    flen = file_backed_length(c, p, page);
    if (flen > end - first) flen = end - first;
    /* Map with the segment's final protection.  In particular an executable
     * segment is never mapped writable and mprotected later: SELinux requires
     * execmod for that transition (see kclf_map_file_code), and app domains do
     * not have it. */
    if (flen) {
        rc = map_fixed(first, c->file, flen, (int)prot, p->offset & ~(page - 1), 0);
        if (rc) {
            kclf_set_err(c->r, "manual: PT_LOAD[%u] mmap prot=%u rc=%d%s", index, prot, rc,
                         (rc == -EACCES || rc == -EPERM)
                             ? "; check target file access/SELinux execute permission" : "");
            return rc;
        }
    }
    if (end - first > flen) {
        u64 tail = end - first - flen;
        if (writable) {
            rc = map_fixed(first + flen, 0, tail, (int)prot, 0, 0);
        } else if (c->file_size >= tail) {
            /* A read+execute segment with p_memsz > p_filesz must not get an
             * anonymous executable tail: that would be exactly the maps
             * signature this backend removes.  Back it with a fully populated
             * file range instead (never past EOF, which would SIGBUS) and zero
             * it below; the file bytes are overwritten before the payload runs. */
            rc = map_fixed(first + flen, c->file, tail, (int)prot,
                           (c->file_size - tail) & ~(page - 1), 0);
        } else {
            report(c, "executable PT_LOAD with a .bss tail larger than the file", "");
            rc = -EOPNOTSUPP;
        }
        if (rc) return rc;
    }
    /* The page that holds the end of the file data also carries the following
     * file bytes, which are not part of this segment's initial value, and
     * anonymous pages only cover whole pages.  Zero the whole [filesz, memsz)
     * range explicitly; a read-only segment is written through FOLL_FORCE
     * because the mapping is not writable. */
    for (u64 done = 0; done < p->memsz - p->filesz;) {
        u8 zeros[256];
        u64 n = p->memsz - p->filesz - done;
        if (n > sizeof(zeros)) n = sizeof(zeros);
        memset(zeros, 0, (size_t)n);
        rc = writable ? kclf_uwr(bias + p->vaddr + p->filesz + done, zeros, (int)n)
                      : kclf_uwr_force(bias + p->vaddr + p->filesz + done, zeros, (int)n);
        if (rc) return rc;
        done += n;
    }
    return 0;
}

/* Map every PT_LOAD of the prepared file and re-validate the loaded image. */
static int map_layout(struct km_context *c, int shared)
{
    struct ke_object *o = &c->object;
    struct km_image_view *view = &c->view;
    u64 base = 0, length = 0, bias = 0, header = 0;
    struct ke_io imageio;
    unsigned i, si = 0;
    int rc;

    c->shared = shared ? 1 : 0;
    if ((rc = map_reserve(c, &base, &length, &bias))) return rc;
    for (i = 0; i < o->phnum; i++) {
        const struct ke_phdr *p = &o->ph[i];
        if (p->type != 1 || !p->memsz) continue;
        if (!p->offset) header = bias + p->vaddr;
        if ((rc = map_segment(c, bias, i, si))) return rc;
        si++;
    }
    if (shared) {
        if (si != c->plan.nseg) return -ENOEXEC;
        memset(view, 0, sizeof(*view));
        view->owner = c;
        view->phnum = o->phnum;
        memcpy(view->ph, o->ph, sizeof(view->ph[0]) * o->phnum);
        view->bias = bias;
        view->snapshot = c->snapshot;
        view->size = c->file_size;
        memset(&imageio, 0, sizeof(imageio));
        imageio.ctx = view;
        imageio.limit = kclf_user_limit;
        imageio.read = image_view_read;
        imageio.error = image_view_error;
        /* The header is already gone from the mapped file, so the loaded image
         * is validated against the snapshot it was staged from. */
        return ke_open(&imageio, header, o, 1);
    }
    /* The ELF header is part of a read-only segment in most payloads, so the
     * default scrub goes through the same COW path. */
    return ke_open(&c->io, header, o, 1);
}

/* Build and map the synthesized shared image.  On success the image owns the
 * anonymous file and c->file is that file.  On failure no VMA and no image
 * mapping are left behind and the source file is still owned by c->file. */
static int map_shared_image(struct km_context *c)
{
    struct kclf_manual_image *m = c->r->image;
    struct file *source = c->file;
    struct file *file = 0;
    int rc;

    if ((rc = build_stage_plan(c, &c->plan, (u64)kclf_page_size))) return rc;
    if ((rc = kclf_stage_tmp_image(c->r->path, c->snapshot, c->file_size, &c->plan, &file)))
        return rc;
    /* Publish ownership before any fallible mapping: the drop path frees it. */
    m->backing = file;
    m->backing_size = c->plan.file_size;
    m->shared_backing = 1;
    m->tls_code_off = c->plan.tls_code_off;
    memcpy(m->tramp_off, c->plan.tramp_off, sizeof(m->tramp_off));
    /* Every segment must be mapped from the synthesized file, never from the
     * source file: the plan's offsets describe the synthesized layout, and
     * mapping the source would also need its SELinux execute permission. */
    c->file = file;
    rc = map_layout(c, 1);
    if (!rc) {
        kclf_ks.fput(source);
        return 0;
    }
    c->file = source;
    /* The file is not our mapping source any more; the caller decides whether
     * to fall back.  A failed unmap keeps the reservation owned by the image so
     * the final teardown retries it instead of leaking it. */
    if (m->map && kclf_ks.vm_munmap(m->map, m->length)) return rc;
    m->map = m->length = 0;
    m->shared_backing = 0;
    m->backing_size = 0;
    m->tls_code_off = 0;
    memset(m->tramp_off, 0, sizeof(m->tramp_off));
    return rc;
}

static int map_image(struct km_context *c)
{
    struct ke_object *o = &c->object;
    struct kclf_manual_image *m = c->r->image;
    struct ke_io fileio = c->io;
    struct file *file = 0;
    u64 page = (u64)kclf_page_size;
    int rc;

    fileio.read = file_read;
    if ((rc = ke_headers(&fileio, 0, o)) || (rc = ke_file_layout(&fileio, o, c->file_size, page))) return rc;
    if (!c->file) return -EBADF;
    if (kclf_tmp_path(c->r->path) && kclf_tmp_backing) {
        rc = map_shared_image(c);
        if (!rc) return 0;
        if (!KCLF_SME_FALLBACK) {
            kclf_set_err(c->r, "manual: shared image layout unavailable rc=%d (strict)", rc);
            return rc;
        }
        /* Compatibility mode: drop the synthesized file and reproduce the
         * legacy private layout.  The old private r-xp signature returns; the
         * status line reports backing=memfd shared=no so this is visible. */
        if (m->map) return rc; /* a failed unmap owns the address range */
        if (m->backing) kclf_ks.fput(m->backing);
        m->backing = 0;
        /* The shared attempt failed and the compatibility layout is about to
         * succeed or fail on its own; do not report the abandoned reason as if
         * it were this request's result. */
        logki("kclf: shared layout rc=%d; falling back to the private memfd layout\n", rc);
        c->r->err[0] = 0;
        /* ke_open() resets and incrementally fills the object. A failed
         * shared validation may have destroyed its original file geometry;
         * rebuild it from the unchanged snapshot before reserving anything. */
        if ((rc = ke_headers(&fileio, 0, o)) || (rc = ke_file_layout(&fileio, o, c->file_size, page)))
            return rc;
        rc = kclf_stage_tmp_file(c->r->path, c->snapshot, c->file_size, &file);
        if (rc) {
            kclf_set_err(c->r, "manual: anonymous staging failed rc=%d", rc);
            return rc;
        }
        m->backing = file;
        kclf_ks.fput(c->file);
        c->file = file;
    }
    return map_layout(c, 0);
}

static int append_call(struct km_context *c, u64 address, u64 *vector, u32 *count)
{
    if (!address || address == ~0ULL) return 0;
    if (*count == KM_CALLS || (address & 3) || !ke_contains(&c->object, address, 4, 1)) {
        report(c, "invalid/non-local initializer or too many initializers", "");
        return -ENOEXEC;
    }
    vector[(*count)++] = address;
    return 0;
}

static int prepare_calls(struct km_context *c)
{
    struct kclf_req *r = c->r;
    struct kclf_manual_image *m = r->image;
    struct ke_object *o = &c->object;
    u64 init[KM_CALLS];
    u64 i, fn;
    int rc;
    if ((rc = append_call(c, o->init, init, &r->init_count))) return rc;
    for (i = 0; i < o->init_count; i++) {
        if (kclf_urds(o->init_array + i * 8, &fn, 8) || (rc = append_call(c, fn, init, &r->init_count))) return -ENOEXEC;
    }
    for (i = o->fini_count; i; i--) {
        if (kclf_urds(o->fini_array + (i - 1) * 8, &fn, 8) || (rc = append_call(c, fn, m->fini, &m->nfini))) return -ENOEXEC;
    }
    if ((rc = append_call(c, o->fini, m->fini, &m->nfini))) return rc;
    if (r->flags & KCLF_F_UNLOAD) r->fini_count = m->nfini;
    if (KCLF_P_SIZE + (r->init_count + r->fini_count) * 8 > (u32)kclf_page_size) return -E2BIG;
    if (r->init_count && kclf_uwr(r->param_addr + KCLF_P_SIZE, init, r->init_count * 8)) return -EFAULT;
    if (r->fini_count && kclf_uwr(r->param_addr + KCLF_P_SIZE + r->init_count * 8, m->fini, r->fini_count * 8)) return -EFAULT;
    return 0;
}

static int protect_image(struct km_context *c)
{
    struct ke_object *o = &c->object;
    struct kclf_manual_image *m = c->r->image;
    u64 page = kclf_page_size;
    unsigned i;
    long rc;
    /*
     * Every PT_LOAD page already carries its final protection from map_image:
     * R, RW or RX.  There is deliberately no "map everything writable, then
     * tighten it" pass, because making an executable segment writable and then
     * read+execute requires execmod under SELinux, which app domains lack.
     * Holes, the leading pad and the trailing alignment slack are still the
     * PROT_NONE pages of the original reservation, so nothing is exposed.
     */
    /*
     * GNU_RELRO is recorded here but applied later, from the completion path in
     * EL1.  IFUNC resolvers run in EL0 and write their results into .got /
     * .data.rel.ro, so those pages must still be writable during the EL0 phase.
     * Applying the protection from the kernel also keeps the generated program
     * free of any mprotect syscall or library call.
     */
    for (i = 0; i < o->phnum; i++) {
        const struct ke_phdr *p = &o->ph[i];
        u64 start, stop, first, end;
        if (p->type != 0x6474e552U || !p->memsz) continue;
        if (p->vaddr > ~(u64)0 - o->bias ||
            !ke_relro_contains(o, o->bias + p->vaddr, p->memsz, page)) return -ENOEXEC;
        start = o->bias + p->vaddr;
        stop = start + p->memsz;
        if (c->r->relro_count == KCLF_MAX_RELRO) return -E2BIG;
        first = start & ~(page - 1);
        end = (stop + page - 1) & ~(page - 1);
        c->r->relro[c->r->relro_count][0] = first;
        c->r->relro[c->r->relro_count][1] = end - first;
        c->r->relro_count++;
    }
    /*
     * The randomized pad in front of the image stays a plain anonymous RW
     * range.  It is deliberately NOT given the first segment's protection:
     * that would turn it into an anonymous executable VMA, the exact maps
     * signature this backend must not produce.  Anonymous RW is what every
     * app already has (heap, JIT data, allocator), and the ELF header page
     * itself is scrubbed by default.
     */
    {
        u64 img = (o->bias + o->low) & ~(page - 1);
        if (img > m->map) {
            rc = raw_syscall3(__NR_mprotect, m->map, img - m->map, KM_PROT_READ | KM_PROT_WRITE);
            if (rc) return (int)rc;
        }
    }
    return 0;
}

/*
 * The manual loader has already consumed the ELF and program headers, and this
 * backend snapshots TLS metadata, rejects payload IFUNC/exceptions and never
 * registers the image with the linker. A byte-identical ELF
 * header left in target memory is exactly what a known-payload detector anchors
 * on, so drop it.  "keepelf" keeps the legacy layout for payloads that inspect
 * their own __ehdr_start.
 *
 * A synthesized shared image drops the headers in the file before mapping, so
 * this in-place path only runs for the private layout, where the header
 * normally lives in a read-only segment and the scrub writes through the COW
 * mapping (FOLL_FORCE) rather than making the page writable first.
 */
static int scrub_headers(struct km_context *c)
{
    struct ke_object *o = &c->object;
    struct ke_ehdr eh;
    u8 zeros[256];
    u64 total;

    if (kclf_urds(o->header, &eh, sizeof(eh))) return -EFAULT;
    total = header_block_len(&eh, (u64)kclf_page_size);
    memset(zeros, 0, sizeof(zeros));
    for (u64 offset = 0; offset < total;) {
        int n = total - offset > sizeof(zeros) ? (int)sizeof(zeros) : (int)(total - offset);
        int rc = kclf_uwr_force(o->header + offset, zeros, n);
        if (rc) return rc;
        offset += (u64)n;
    }
    return 0;
}

static int reserve_image(struct kclf_req *r)
{
    struct kclf_manual_image *m = 0, *free_slot = 0;
    struct pid *owner;
    int i, rc = 0;
    /* PIDTYPE_TGID=1 is the supported kernel ABI.  The preparation worker
     * cannot infer the target's thread group from current(), so the control
     * plane hands the pinned TGID over in the request; the target-thread
     * fallback is kept for kernels without the worker. */
    if (r->owner_pid) {
        owner = r->owner_pid;
        r->owner_pid = 0;
    } else {
        owner = kclf_ks.get_task_pid(current, 1);
    }
    if (!owner) return -ESRCH;
    if (!lock_registry()) { kclf_ks.put_pid(owner); return -EBUSY; }
    for (i = 0; i < KM_IMAGES; i++) {
        struct kclf_manual_image *q = &images[i];
        if (!q->state) { if (!free_slot) free_slot = q; continue; }
        if (q->mm != r->mm || q->owner != owner) continue;
        if (q->state == KM_BUSY) { rc = -EBUSY; goto out; }
        if ((r->flags & KCLF_F_RELEASE) ? q->id == r->image_id : !strcmp(q->path, r->path)) m = q;
    }
    if (m) {
        if (m->state != KM_LIVE) { rc = -EOWNERDEAD; goto out; }
        if (r->flags & KCLF_F_RELEASE) {
            if (m->nodelete) {
                kclf_set_err(r, "manual: image %llu is NODELETE (%s); resident until the process exits",
                             (unsigned long long)m->id,
                             (m->nodelete & KM_NODELETE_TLS) ? "ELF TLS" :
                             ((m->nodelete & KM_NODELETE_EMUTLS) ? "emutls" : "DT_FLAGS_1"));
                rc = -EOPNOTSUPP;
                goto out;
            }
            r->image_action = m->refs > 1 ? KM_PUT : KM_DROP;
        } else {
            if (!(r->flags & KCLF_F_UNLOAD) && m->refs == 0xffffffffU) { rc = -EOVERFLOW; goto out; }
            r->image_action = KM_GET;
        }
    } else {
        if (r->flags & KCLF_F_RELEASE) { rc = -ENOENT; goto out; }
        if (!free_slot) { rc = -ENOSPC; goto out; }
        m = free_slot;
        memset(m, 0, sizeof(*m));
        m->id = next_image++;
        m->mm = r->mm;
        m->original_tid = r->pid;
        m->owner = owner;
        m->hdr_kept = !!(r->flags & KCLF_F_KEEPELF);
        owner = 0;
        strncpy(m->path, r->path, sizeof(m->path) - 1);
        r->image_action = KM_NEW;
    }
    m->state = KM_BUSY;
    r->image = m;
    r->image_id = m->id;
    r->image_hdr_kept = (u32)m->hdr_kept;
out:
    unlock_registry();
    if (owner) kclf_ks.put_pid(owner);
    if (rc && !r->err[0])
        kclf_set_err(r, "manual: image transaction rejected rc=%d (busy/unknown/abandoned/nodelete)", rc);
    return rc;
}

static void close_providers(struct km_context *c)
{
    unsigned i;
    for (i = 0; i < c->nproviders; i++) {
        struct km_provider *p = &c->providers[i];
        if (p->view.file) {
            kclf_ks.fput(p->view.file);
            p->view.file = 0;
        }
    }
    if (c->probe.file) {
        kclf_ks.fput(c->probe.file);
        c->probe.file = 0;
    }
}

long kclf_manual_prepare(struct kclf_req *r)
{
    struct km_context *c = 0;
    const char *step = "initialization";
    int rc;
    unsigned i;
    if (!kclf_ks.vmalloc || !kclf_ks.vfree || !kclf_ks.vfs_llseek || !kclf_ks.get_task_pid) {
        kclf_set_err(r, "manual: kernel vmalloc/vfree/vfs_llseek/get_task_pid unavailable");
        return -EOPNOTSUPP;
    }
    if ((rc = reserve_image(r))) return rc;
    r->ld.sym = "manual";
    r->ld.close_sym = "manual";
    /* The per-request trampoline page is backed by the payload image file, so
     * the request needs the image path even when it only borrows an existing
     * image (inject without unload, or release). */
    strncpy(r->code_path, r->image->path, sizeof(r->code_path) - 1);
    r->code_path[sizeof(r->code_path) - 1] = 0;
    r->code_file = r->image->backing;
    if (r->image_action != KM_NEW) {
        r->ld.linker_base = r->image->linker_base;
        r->ld.linker_end = r->image->linker_end;
        if (r->image_action == KM_DROP) {
            r->fini_count = r->image->nfini;
            if (r->fini_count && kclf_uwr(r->param_addr + KCLF_P_SIZE, r->image->fini, r->fini_count * 8)) return -EFAULT;
        }
        return 0;
    }
    c = allocate(sizeof(*c));
    if (!c) {
        kclf_set_err(r, "manual: allocation of preparation context failed");
        return -ENOMEM;
    }
    c->r = r;
    c->string_budget = KM_STRING_BUDGET;
    c->io = (struct ke_io){c, kclf_user_limit, user_read, user_write, report,
                         defer_ifunc, &c->string_budget, defer_tlsdesc};
    if ((rc = read_snapshot(c))) { step = "file snapshot"; goto out; }
    if ((rc = map_image(c))) { step = "ELF mapping"; goto out; }
    /* Tmp paths map the staged image, ordinary paths reopen the source file.
     * The image owns the staged reference; the request only borrows it. */
    r->code_file = r->image->backing;
    /* A synthesized shared image dropped the ELF headers before the mapping
     * existed; the private layout still needs the in-place COW scrub. */
    if (!(r->flags & KCLF_F_KEEPELF) && !r->image->shared_backing) {
        if ((rc = scrub_headers(c))) { step = "ELF header scrub"; goto out; }
    }
    r->image->nodelete = (c->object.flags1 & 8) ? KM_NODELETE_ELF : 0;
    if (r->image->nodelete && (r->flags & KCLF_F_UNLOAD)) {
        report(c, "DT_FLAGS_1 NODELETE conflicts with unload", ""); rc = -EOPNOTSUPP; step = "NODELETE policy"; goto out;
    }
    if ((rc = prepare_tls_policy(c))) { step = "TLS lifetime policy"; goto out; }
    c->ranges = allocate(KCLF_MAX_VMA * sizeof(*c->ranges));
    if (!c->ranges) { rc = -ENOMEM; step = "mapping permission allocation"; goto out; }
    rc = kclf_snapshot_vmas(r->param_addr, c->ranges, KCLF_MAX_VMA);
    if (rc < 0) { step = "mapping permission snapshot"; goto out; }
    c->nranges = (unsigned)rc;
    if ((rc = kclf_walk_vmas(r->param_addr, collect, c))) { step = "target mapping scan"; goto out; }
    r->image->linker_base = r->ld.linker_base;
    r->image->linker_end = r->ld.linker_end;
    if ((rc = add_needed(c, &c->io, &c->object, r->path))) { step = "payload dependency lookup"; goto out; }
    /* Breadth-first DT_NEEDED closure, with stable order and cycle detection.
     * Each edge is resolved using the importing library's load origin. */
    for (i = 0; i < c->nscope; i++) {
        struct km_provider *p = &c->providers[c->scope[i]];
        if ((rc = add_needed(c, &p->io, &p->object, p->path))) { step = "transitive dependency lookup"; goto out; }
    }
    c->values = allocate((unsigned long)c->object.symcount * sizeof(u64));
    c->resolved = allocate(c->object.symcount);
    if (!c->values || !c->resolved) { rc = -ENOMEM; step = "relocation table allocation"; goto out; }
    if ((rc = ke_relocate(&c->io, &c->object, resolve_import, c))) { step = "symbol resolution/relocation"; goto out; }
    if ((rc = prepare_tls_runtime(c))) { step = "TLS runtime preparation"; goto out; }
    if (r->ifunc_count && (rc = read_hwcap(c))) { step = "IFUNC HWCAP read"; goto out; }
    if ((rc = prepare_calls(c))) { step = "initializer/finalizer validation"; goto out; }
    if ((rc = protect_image(c))) { step = "segment protection/RELRO"; goto out; }
    {
        /* The ABI page carries the initializer/finalizer vectors and the IFUNC
         * triples.  RELRO ranges stay in kernel memory and are applied from the
         * completion path, so they need no EL0 metadata at all. */
        u64 offset = KCLF_P_SIZE + (r->init_count + r->fini_count) * 8;
        if (offset + r->ifunc_count * 24 > (u64)kclf_page_size) {
            rc = -E2BIG; report(c, "initializer/IFUNC metadata exceeds parameter page", ""); step = "call metadata"; goto out;
        }
        if (r->ifunc_count && kclf_uwr(r->param_addr + offset, c->fixups, r->ifunc_count * 24)) {
            rc = -EFAULT; step = "IFUNC fixup export"; goto out;
        }
    }
    logki("kclf: manual providers=%u file=%u resident=%u\n", c->nproviders, c->nfile_providers,
          c->nresident_providers);
out:
    if (rc && !r->err[0]) kclf_set_err(r, "manual: %s failed rc=%d", step, rc);
    /* Tmpfs stays owned by the image; ordinary files are kept by their VMAs. */
    if (c->file && c->file != r->image->backing) kclf_ks.fput(c->file);
    close_providers(c);
    if (c->providers) kclf_ks.vfree(c->providers);
    if (c->ranges) kclf_ks.vfree(c->ranges);
    if (c->tls_fixups) kclf_ks.vfree(c->tls_fixups);
    if (c->symbol_name) kclf_ks.vfree(c->symbol_name);
    if (c->resolved) kclf_ks.vfree(c->resolved);
    if (c->values) kclf_ks.vfree(c->values);
    if (c->snapshot) kclf_ks.vfree(c->snapshot);
    kclf_ks.vfree(c);
    return rc;
}

/* Claim one trampoline slot in the busy image's synthesized file.  Images
 * without a synthesized file keep the private COW code page, so this is a
 * no-op for them (and for the linker backend).  The claim is dropped only
 * after the trampoline VMA is gone, because the slot is a shared file page:
 * the next request writes new code into exactly those bytes. */
int kclf_manual_code_slot(struct kclf_req *r)
{
    struct kclf_manual_image *m = r->image;
    unsigned first, i;
    int rc = -ENOSPC;

    if (!m || (r->flags & KCLF_F_LINKER) || !m->shared_backing) return 0;
    if (!lock_registry()) return -EAGAIN;
    /* A random start keeps slot selection from being a fixed first-fit order. */
    first = (unsigned)(get_random_u64() % KCLF_MAX_REQ);
    for (i = 0; i < KCLF_MAX_REQ; i++) {
        unsigned slot = (first + i) % KCLF_MAX_REQ;
        u32 bit = 1u << slot;
        if (m->tramp_used & bit) continue;
        m->tramp_used |= bit;
        r->code_slot = slot + 1;
        r->code_file_off = m->tramp_off[slot];
        r->code_shared = 1;
        rc = 0;
        break;
    }
    unlock_registry();
    return rc;
}

int kclf_manual_release_code(struct kclf_req *r)
{
    struct kclf_manual_image *m = r->image;

    if (!r->code_slot) return 0;
    if (!m || r->code_slot > KCLF_MAX_REQ) return -EINVAL;
    if (r->code_addr) return -EBUSY;
    /* A failed trylock must retain the request's claim as well as the image
     * bit. Otherwise cleanup commits an image with an unreleasable slot. */
    if (!lock_registry()) return -EAGAIN;
    m->tramp_used &= ~(1u << (r->code_slot - 1));
    unlock_registry();
    r->code_slot = 0;
    r->code_file_off = 0;
    r->code_shared = 0;
    return 0;
}

/* Fault the image and the payload-local TLS runtime pages in from the preparing
 * context.  The borrowed thread must not take a page fault for memory the
 * framework installed: that would show up in its /proc per-thread counters. */
void kclf_manual_prefault(struct kclf_req *r)
{
    struct kclf_manual_image *m = r->image;

    if (!m || (r->flags & KCLF_F_LINKER)) return;
    kclf_prefault_user(m->map, m->length);
    if (m->tls_code) kclf_prefault_user(m->tls_code, m->tls_code_len);
    if (m->tls_map) kclf_prefault_user(m->tls_map, m->tls_length);
}

void kclf_manual_params(struct kclf_req *r, u8 *p)
{
    *(u32 *)(p + KCLF_P_MANUAL) = 1;
    *(u64 *)(p + KCLF_P_HANDLE) = r->image_id;
    *(u64 *)(p + KCLF_P_INITV) = r->param_addr + KCLF_P_SIZE;
    *(u64 *)(p + KCLF_P_INITN) = r->init_count;
    *(u64 *)(p + KCLF_P_FINIV) = r->param_addr + KCLF_P_SIZE + r->init_count * 8;
    *(u64 *)(p + KCLF_P_FININ) = r->fini_count;
    *(u64 *)(p + KCLF_P_IFUNCV) = r->param_addr + KCLF_P_SIZE + (r->init_count + r->fini_count) * 8;
    *(u64 *)(p + KCLF_P_IFUNCN) = r->ifunc_count;
    *(u64 *)(p + KCLF_P_IFARG) = 24;
    *(u64 *)(p + KCLF_P_IFARG + 8) = r->hwcap;
    *(u64 *)(p + KCLF_P_IFARG + 16) = r->hwcap2;
    *(u64 *)(p + KCLF_P_TLS_INIT) = r->tls_init;
    *(u64 *)(p + KCLF_P_TLS_ARG) = r->tls_arg;
}

/* --- provider file view: begin --- */
/* Read through the page cache at an absolute file position.  A short read is
 * retried; EOF is an error because every caller already bounded the range by
 * the provider's own PT_LOAD p_filesz. */
static int provider_file_read(struct km_provider_view *v, u64 offset, void *p, unsigned long n)
{
    loff_t pos;
    if (!v->file) return -ENOENT;
    if (offset > v->file_size || n > v->file_size - offset) return -ENOEXEC;
    pos = (loff_t)offset;
    while (n) {
        long got = kclf_ks.kernel_read(v->file, p, n, &pos);
        if (got <= 0 || (unsigned long)got > n) return got < 0 ? (int)got : -EIO;
        p = (u8 *)p + got;
        n -= (unsigned long)got;
    }
    return 0;
}

static int provider_view_read(void *context, u64 at, void *p, unsigned long n)
{
    struct km_provider_view *v = context;
    struct ke_object *o = v->object;

    if (!v->file || !o) return -ENOENT;
    while (n) {
        unsigned i;
        int found = 0;
        /* ke_headers_impl publishes o->phnum before it reads the phdr table,
         * so the view cannot key off phnum alone.  The ELF header and phdrs
         * are a contiguous file range; translate that range directly.  It is
         * also exactly what p0's segment translation would produce, because
         * header_off is the file position of p0's p_offset. */
        if (at >= v->header_addr && at < v->header_end) {
            u64 delta = at - v->header_addr;
            u64 chunk = v->header_end - at;
            if (chunk > n) chunk = n;
            if (v->header_off > ~0ULL - delta ||
                provider_file_read(v, v->header_off + delta, p, chunk))
                return -ENOEXEC;
            p = (u8 *)p + chunk;
            at += chunk;
            n -= (unsigned long)chunk;
            continue;
        }
        if (!o->phnum) return -ENOEXEC;
        for (i = 0; i < o->phnum; i++) {
            const struct ke_phdr *ph = &o->ph[i];
            u64 start, offset, chunk;
            if (ph->type != 1 || !ph->memsz) continue;
            start = v->bias + ph->vaddr;
            if (at < start || at - start >= ph->memsz) continue;
            offset = at - start;
            if (offset < ph->filesz) {
                chunk = ph->filesz - offset;
                if (chunk > n) chunk = n;
                if (v->file_base > ~0ULL - ph->offset ||
                    v->file_base + ph->offset > ~0ULL - offset ||
                    provider_file_read(v, v->file_base + ph->offset + offset, p, chunk))
                    return -ENOEXEC;
            } else {
                /* p_memsz > p_filesz is the loader's zero-filled .bss. */
                chunk = ph->memsz - offset;
                if (chunk > n) chunk = n;
                memset(p, 0, (size_t)chunk);
            }
            p = (u8 *)p + chunk;
            at += chunk;
            n -= (unsigned long)chunk;
            found = 1;
            break;
        }
        if (!found) return -ENOEXEC;
    }
    return 0;
}

static void provider_view_close(struct km_provider_view *v)
{
    if (v && v->file) {
        kclf_ks.fput(v->file);
        v->file = 0;
    }
}

/* Open @path and bind a page-cache view to the loaded instance at @address.
 * @offset is the mapping's vm_pgoff in bytes: for a normal .so it is zero, for
 * an APK-embedded library it is the zip entry's data offset.  The ELF header is
 * therefore at file position @offset; every PT_LOAD is translated through the
 * same base, which handles both layouts without reading target memory. */
static int provider_view_open(struct km_context *c, const char *path, u64 address, u64 offset,
                              struct ke_io *io, struct ke_object *o)
{
    struct km_provider_view *v = &c->probe;
    struct file *file;
    struct ke_ehdr eh;
    loff_t file_size;
    u64 phoff, phbytes, high = 0, bias = 0, file_base = 0, base_filesz = 0;
    unsigned i, bases = 0;
    int rc;

    memset(v, 0, sizeof(*v));
    if (!path || path[0] != '/' || offset == ~0ULL || !address ||
        address >= kclf_user_limit) return -ENOENT;
    if (!kclf_ks.filp_open || !kclf_ks.vfs_llseek || !kclf_ks.kernel_read || !kclf_ks.fput)
        return -EOPNOTSUPP;
    file = kclf_ks.filp_open(path, 0, 0);
    if (!file) return -ENOENT;
    if ((unsigned long)file >= (unsigned long)-4095) return (int)(long)file;
    v->file = file; /* Own the reference before any fallible size/header read. */
    file_size = kclf_ks.vfs_llseek(file, 0, 2);
    /* Unlike the payload snapshot, a provider is read through bounded file
     * offsets and never copied whole.  Large APKs (>64 MiB) are normal, so do
     * not apply KM_FILE_MAX here; only reject an unusable/overflowing size. */
    if (file_size < (loff_t)sizeof(eh) || (u64)file_size > (1ULL << 60)) {
        rc = -ENOEXEC;
        goto fail;
    }
    v->file_size = (u64)file_size;
    v->header_addr = address;
    v->header_off = offset;
    if ((rc = provider_file_read(v, offset, &eh, sizeof(eh)))) goto fail;
    if (memcmp(eh.ident, "\177ELF\2\1\1", 7) || eh.ehsize != sizeof(eh) ||
        eh.phentsize != sizeof(struct ke_phdr) || !eh.phnum || eh.phnum > KE_PHNUM ||
        eh.phoff < sizeof(eh) || eh.phoff > 1024 * 1024 ||
        offset > v->file_size || eh.phoff > v->file_size - offset) {
        rc = -ENOEXEC;
        goto fail;
    }
    phbytes = (u64)eh.phnum * sizeof(struct ke_phdr);
    phoff = offset + eh.phoff;
    if (phbytes > v->file_size - phoff) { rc = -ENOEXEC; goto fail; }
    if (phbytes > kclf_user_limit - address ||
        eh.phoff > kclf_user_limit - address - phbytes) { rc = -ENOEXEC; goto fail; }
    if ((rc = provider_file_read(v, phoff, c->probe_ph, (unsigned long)phbytes))) goto fail;
    v->header_end = address + eh.phoff + phbytes;
    for (i = 0; i < eh.phnum; i++) {
        const struct ke_phdr *p = &c->probe_ph[i];
        if (p->filesz > p->memsz || p->vaddr >= kclf_user_limit ||
            p->memsz > kclf_user_limit - p->vaddr) { rc = -ENOEXEC; goto fail; }
        if (p->type != 1) continue;
        if (p->vaddr + p->memsz > high) high = p->vaddr + p->memsz;
        if (!p->offset && p->filesz >= sizeof(eh)) {
            if (bases++ || address < p->vaddr) { rc = -ENOEXEC; goto fail; }
            bias = address - p->vaddr;
            file_base = offset - p->offset;
            base_filesz = p->filesz;
        }
    }
    if (!bases || !high || bias >= kclf_user_limit || high > kclf_user_limit - bias ||
        eh.phoff > base_filesz || phbytes > base_filesz - eh.phoff) {
        rc = -ENOEXEC;
        goto fail;
    }
    for (i = 0; i < eh.phnum; i++) {
        const struct ke_phdr *p = &c->probe_ph[i];
        if (p->type != 1) continue;
        if (file_base > v->file_size || p->offset > v->file_size - file_base ||
            p->filesz > v->file_size - file_base - p->offset) { rc = -ENOEXEC; goto fail; }
    }
    v->bias = bias;
    v->file_base = file_base;
    v->string_budget = KM_STRING_BUDGET;
    v->owner = c;
    v->object = o;
    memset(io, 0, sizeof(*io));
    io->ctx = v;
    io->limit = kclf_user_limit;
    io->read = provider_view_read;
    io->string_budget = &v->string_budget;
    return 0;
fail:
    provider_view_close(v);
    return rc;
}
/* --- provider file view: end --- */

long kclf_manual_finish(struct kclf_req *r)
{
    struct kclf_manual_image *m = r->image;
    struct pid *owner = 0;
    struct file *backing = 0;
    int ok, drop;
    long rc;
    if (!m) return 0;
    ok = kclf_state_load(r) == KCLF_DONE && (u64)r->handle == m->id;
    /* An entered initializer with a corrupted completion result cannot be
     * rolled back safely: it may have registered callbacks or spawned threads. */
    if (!ok && r->saved_valid && !r->unload_rc) {
        kclf_manual_abandon(r);
        kclf_fail(r, KCLF_FAILED, KCLF_ST_LOADER, -EPROTO, "manual: invalid completion; image abandoned until process exit");
        return 0;
    }
    drop = (r->image_action == KM_NEW && (!ok || (r->flags & KCLF_F_UNLOAD))) ||
           (ok && r->image_action == KM_DROP);
    if (drop && m->tls_code) {
        rc = kclf_ks.vm_munmap(m->tls_code, m->tls_code_len);
        if (rc) return rc;
        m->tls_code = m->tls_code_len = 0;
    }
    if (drop && m->tls_map) {
        rc = kclf_ks.vm_munmap(m->tls_map, m->tls_length);
        if (rc) return rc;
        m->tls_map = m->tls_length = 0;
    }
    if (drop && m->map) {
        rc = kclf_ks.vm_munmap(m->map, m->length);
        if (rc) return rc; /* retain ownership; the common cleanup retries */
        m->map = m->length = 0;
    }
    if (!lock_registry()) return -EAGAIN;
    if (ok) {
        if (r->image_action == KM_NEW) m->refs = 1;
        else if (r->image_action == KM_GET && !(r->flags & KCLF_F_UNLOAD)) m->refs++;
        else if (r->image_action == KM_PUT) m->refs--;
    }
    r->image_addr = m->map; r->image_len = m->length; r->image_refs = drop ? 0 : m->refs;
    if (drop) {
        owner = m->owner;
        backing = m->backing;
        memset(m, 0, sizeof(*m));
    } else m->state = KM_LIVE;
    r->image = 0;
    r->code_file = 0;
    unlock_registry();
    if (owner) kclf_ks.put_pid(owner);
    if (backing) kclf_ks.fput(backing);
    if (!ok && r->unload_rc)
        kclf_fail(r, KCLF_FAILED, KCLF_ST_LOADER, r->unload_rc, "manual: TLS/IFUNC initialization failed before constructors rc=%d", r->unload_rc);
    return 0;
}

void kclf_manual_abandon(struct kclf_req *r)
{
    struct kclf_manual_image *m = r->image;
    if (!m) return;
    /* Request ownership excludes other transactions on this image. Publishing
     * ABANDONED is the final operation; reap will only discard dead processes.
     * The published state also means no future request can claim this image's
     * trampoline slots, so dropping the claim here cannot race a reuse. */
    /* Abandoned images are never reused; reap discards their whole slot map.
     * No trylock or slot release is needed while the old VMA can still exist. */
    r->code_slot = 0;
    r->code_file_off = 0;
    r->code_shared = 0;
    r->image_addr = m->map; r->image_len = m->length; r->image_refs = m->refs;
    r->image = 0;
    r->code_file = 0;
    __atomic_store_n(&m->state, KM_ABANDONED, __ATOMIC_RELEASE);
}

void kclf_manual_reap(void)
{
    struct file *files[KM_IMAGES];
    int i, nfiles = 0;
    if (!lock_registry()) return;
    for (i = 0; i < KM_IMAGES; i++) {
        struct kclf_manual_image *m = &images[i];
        if (!m->state || m->state == KM_BUSY) continue;
        if (!kclf_process_mm_alive(m->owner, m->mm)) {
            kclf_ks.put_pid(m->owner);
            if (m->backing) files[nfiles++] = m->backing;
            memset(m, 0, sizeof(*m)); /* old mm, not the controller's mm, owns the mapping */
        }
    }
    unlock_registry();
    for (i = 0; i < nfiles; i++) kclf_ks.fput(files[i]);
}

int kclf_manual_busy(void)
{
    int i, busy = 0;
    if (!lock_registry()) return 1;
    for (i = 0; i < KM_IMAGES; i++) if (images[i].state) { busy = 1; break; }
    unlock_registry();
    return busy;
}

int kclf_manual_status(char *out, int length, unsigned start)
{
    unsigned i;
    int off = 0, count = 0;
    if (start >= KM_IMAGES) return kclf_scnprintf(out, length, "invalid image cursor (0..31)\n");
    if (!lock_registry()) return kclf_scnprintf(out, length, "images busy; retry\n");
    for (i = start; i < KM_IMAGES; i++) {
        struct kclf_manual_image *m = &images[i];
        if (!m->state) continue;
        /* Reserve enough space for a complete path/status and continuation;
         * never silently truncate an image that the controller must release. */
        if (length - off < KCLF_PATH_MAX + 256) {
            off += kclf_scnprintf(out + off, length - off, "next=%u (use images,%u)\n", i, i);
            break;
        }
        count++;
        if (m->state == KM_BUSY) {
            off += kclf_scnprintf(out + off, length - off, "image=%llu state=busy original_tid=%d path=%s\n",
                                  (unsigned long long)m->id, m->original_tid, m->path);
            continue;
        }
        {
            const char *nodelete = "";
            if (m->nodelete & KM_NODELETE_TLS)
                nodelete = " nodelete=tls";
            else if ((m->nodelete & KM_NODELETE_ELF) && (m->nodelete & KM_NODELETE_EMUTLS))
                nodelete = " nodelete=elf,emutls";
            else if (m->nodelete & KM_NODELETE_EMUTLS)
                nodelete = " nodelete=emutls";
            else if (m->nodelete)
                nodelete = " nodelete=elf";
            off += kclf_scnprintf(out + off, length - off, "image=%llu state=%s refs=%u original_tid=%d base=%llx size=%llu hdr=%s path=%s%s backing=%s shared=%s\n",
                                 (unsigned long long)m->id, m->state == KM_LIVE ? "live" :
                                 (m->state == KM_BUSY ? "busy" : "abandoned"), m->refs, m->original_tid,
                                 (unsigned long long)m->map, (unsigned long long)m->length,
                                 m->hdr_kept ? "kept" : "scrubbed", m->path, nodelete,
                                 m->backing ? "memfd" : "file", m->shared_backing ? "yes" : "no");
        }
    }
    if (!count) off += kclf_scnprintf(out + off, length - off, "no manual images\n");
    unlock_registry();
    return off;
}

int kclf_manual_shutdown(void)
{
    int i, orphaned = 0;
    /* Only called after all callbacks have drained. A stock KP host ignores
     * exit errors: do not leak kernel PID references on a forced unload.
     * User mappings are NOT torn down behind live payload code. */
    for (i = 0; i < KM_IMAGES; i++) {
        if (!images[i].state) continue;
        orphaned++;
        if (images[i].owner) kclf_ks.put_pid(images[i].owner);
        if (images[i].backing) kclf_ks.fput(images[i].backing);
        memset(&images[i], 0, sizeof(images[i]));
    }
    return orphaned;
}
