/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * KCLF - Kernel Controlled Loading Framework, KPM implementation.
 *
 * Deviations from kclf-design.md required by the KPM environment (they are
 * documented rather than silently ignored):
 *
 *   - UAPI: a misc device with ioctl/poll is replaced by the KernelPatch
 *     superkey protected ctl0 string channel. ABI, state machine, error model
 *     and audit output are kept.
 *   - The framework runs entirely from a loadable module, so the fault-time
 *     dispatch point (handle_mm_fault) of kclf-shadow-design.md is not
 *     available. A request is armed with task_work (the target already entered
 *     the kernel: no ptrace or SIGSTOP). Preparation and loading may sleep, and
 *     the return-to-user register file redirects one thread to the trampoline.
 *   - Cleanup attempts to remove the transient trampoline mapping and now
 *     verifies the munmap result instead of clearing the bookkeeping
 *     unconditionally. Libraries loaded by dlopen retain their normal
 *     mappings and linker records unless the caller opts into "unload", in
 *     which case the trampoline calls __loader_dlclose after the constructors
 *     ran. Other threads can still observe changes to the shared address
 *     space during loading.
 *   - Completion is EL0 only: the generated program restores the interrupted
 *     register file and publishes a per-request random token, then branches
 *     back to the interrupted PC.  No syscall, signal or library call belongs
 *     to the framework's completion path.  The token is observed at an
 *     ordinary watched target syscall entry or by a controller poll callback,
 *     and cleanup then runs in the target's context as task_work.
 */
#include <kclf_internal.h>
#include <common.h>
#include <log.h>
#include <kputils.h>
#include <pgtable.h>
#include <syscall.h>
#include <asm/processor.h>
#include <linux/string.h>
#include <linux/kernel.h>
#include <uapi/asm-generic/errno.h>
#include <uapi/asm-generic/unistd.h>

#ifndef UROV_KCLF_EMBEDDED
KPM_NAME("kclf");
KPM_VERSION(KCLF_VER);
KPM_LICENSE("GPL v2");
KPM_AUTHOR("bmax121");
KPM_DESCRIPTION("Kernel Controlled Loading Framework - shadow library loading backend");
#endif

struct kclf_syms kclf_ks;
struct kclf_req kclf_reqs[KCLF_MAX_REQ];
volatile int kclf_unloading;
volatile int kclf_loading_num;
int kclf_page_size;
u64 kclf_user_limit;
int kclf_user_tbi;
int kclf_ready;
int kclf_mm_off = -1;

static u64 kclf_next_id = 1;
static int kclf_control_busy;
static int kclf_preflight_done;
static void (*kclf_rcu_read_lock)(void);
static void (*kclf_rcu_read_unlock)(void);
static u64 (*kclf_ktime_get)(void);

#define KCLF_SLOT_OFFSET(r) ((int)((r)-kclf_reqs))

/* the module cannot link against the kernel's page_size symbol */
static int kclf_detect_page_size(void)
{
    u64 tcr = 0;
    u64 tg0;

    asm volatile("mrs %0, tcr_el1" : "=r"(tcr));
    unsigned int user_va_bits = 64 - (tcr & 63);
    if (user_va_bits < 32 || user_va_bits > 52) return 0;
    kclf_user_limit = 1ULL << user_va_bits;
    kclf_user_tbi = !!(tcr & (1ULL << 37));
    tg0 = (tcr >> 14) & 3;
    if (tg0 == 0) return 4096;
    if (tg0 == 2) return 16384;
    if (tg0 == 1) return 65536;
    return 0; /* reserved granule: fail closed */
}

static const char *kclf_state_name(int state)
{
    switch (state) {
    case KCLF_IDLE:
        return "idle";
    case KCLF_ARMED:
        return "armed";
    case KCLF_PREPARING:
        return "preparing";
    case KCLF_READY:
        return "ready";
    case KCLF_RUNNING:
        return "running";
    case KCLF_DONE:
        return "done";
    case KCLF_FAILED:
        return "failed";
    case KCLF_CANCELLED:
        return "cancelled";
    default:
        return "?";
    }
}

static const char *kclf_stage_name(int stage)
{
    switch (stage) {
    case KCLF_ST_NONE:
        return "-";
    case KCLF_ST_QUEUE:
        return "queue";
    case KCLF_ST_PREPARE:
        return "prepare";
    case KCLF_ST_HIJACK:
        return "hijack";
    case KCLF_ST_LOADER:
        return "loader";
    case KCLF_ST_RESTORE:
        return "restore";
    default:
        return "?";
    }
}

u64 kclf_now(void)
{
    return kclf_ktime_get ? kclf_ktime_get() : 0;
}

void kclf_set_err(struct kclf_req *r, const char *fmt, ...)
{
    va_list args;

    if (!fmt || !fmt[0]) return;
    va_start(args, fmt);
    vsnprintf(r->err, sizeof(r->err), fmt, args);
    va_end(args);
}

/* ------------------------------------------------------------------ */
/* symbol resolution                                                    */
/* ------------------------------------------------------------------ */

/* Exact-name lookup; do not guess unrelated LTO/CFI symbol suffixes. */
unsigned long kclf_lookup(const char *name)
{
    return kallsyms_lookup_name(name);
}

int kclf_sym_lookup_all(void)
{
    const char *missing = 0;

    memset(&kclf_ks, 0, sizeof(kclf_ks));

#define KCLF_KS(field, symbol)                                      \
    do {                                                            \
        kclf_ks.field = (typeof(kclf_ks.field))kclf_lookup(symbol); \
        if (!kclf_ks.field && !missing) missing = symbol;           \
    } while (0)

    KCLF_KS(task_work_add, "task_work_add");
    /* Android backports changed task_work_cancel from func->pointer to
     * object->bool. Prefer the unambiguous match/func APIs, not a version test. */
    kclf_ks.task_work_cancel_match = (typeof(kclf_ks.task_work_cancel_match))kclf_lookup("task_work_cancel_match");
    kclf_ks.task_work_cancel_func = (typeof(kclf_ks.task_work_cancel_func))kclf_lookup("task_work_cancel_func");
    /* Ambiguous task_work_cancel is selected only after BTF/ABI validation. */
    KCLF_KS(find_get_pid, "find_get_pid");
    KCLF_KS(pid_task, "pid_task");
    KCLF_KS(put_pid, "put_pid");
    kclf_ks.task_pid_nr_ns = (typeof(kclf_ks.task_pid_nr_ns))kclf_lookup("__task_pid_nr_ns");
    kclf_ks.get_task_pid = (typeof(kclf_ks.get_task_pid))kclf_lookup("get_task_pid");
    kclf_ks.vmalloc = (typeof(kclf_ks.vmalloc))kclf_lookup("vmalloc");
    if (!kclf_ks.vmalloc) kclf_ks.vmalloc = (typeof(kclf_ks.vmalloc))kclf_lookup("vmalloc_noprof");
    if (!kclf_ks.vmalloc && !missing) missing = "vmalloc/vmalloc_noprof";
    KCLF_KS(vfree, "vfree");
    kclf_ks.vfs_llseek = (typeof(kclf_ks.vfs_llseek))kclf_lookup("vfs_llseek");
    KCLF_KS(vm_mmap, "vm_mmap");
    KCLF_KS(vm_munmap, "vm_munmap");
    kclf_ks.find_vma = (typeof(kclf_ks.find_vma))kclf_lookup("find_vma");
    /* Some Android LTO kernels inline find_vma but retain this exact-name
     * accessor. It has the same next-VMA semantics plus an output argument. */
    kclf_ks.find_vma_prev = (typeof(kclf_ks.find_vma_prev))kclf_lookup("find_vma_prev");
    KCLF_KS(filp_open, "filp_open");
    KCLF_KS(kernel_read, "kernel_read");
    /* Optional tmp-path backing. Compatibility validation gates their use. */
    kclf_ks.kernel_write = (typeof(kclf_ks.kernel_write))kclf_lookup("kernel_write");
    kclf_ks.shmem_file_setup = (typeof(kclf_ks.shmem_file_setup))kclf_lookup("shmem_file_setup");
    kclf_ks.vfs_read = (typeof(kclf_ks.vfs_read))kclf_lookup("vfs_read");
    KCLF_KS(fput, "fput");
    /* Optional: lets the locked VMA walker name providers when procfs maps is
     * inaccessible (non-dumpable target).  Missing means provider pathnames
     * stay empty and dependency selection falls back to the resident-only,
     * no-fault in-memory parser. */
    kclf_ks.d_path = (typeof(kclf_ks.d_path))kclf_lookup("d_path");
    kclf_ks.copy_from_user_nofault = (typeof(kclf_ks.copy_from_user_nofault))kclf_lookup("copy_from_user_nofault");
    if (!kclf_ks.copy_from_user_nofault)
        kclf_ks.copy_from_user_nofault = (typeof(kclf_ks.copy_from_user_nofault))kclf_lookup("probe_user_read");
#ifdef KCLF_TEST_NO_NOFAULT
    kclf_ks.copy_from_user_nofault = 0; /* exercise the sleepable poll fallback */
#endif
    KCLF_KS(access_process_vm, "access_process_vm");
    kclf_ks.access_remote_vm = (typeof(kclf_ks.access_remote_vm))kclf_lookup("access_remote_vm");
    if (!kclf_ks.access_remote_vm) kclf_ks.access_remote_vm = 0;
    KCLF_KS(get_task_mm, "get_task_mm");
    KCLF_KS(mmput_async, "mmput_async");
#undef KCLF_KS

    kclf_rcu_read_lock = (typeof(kclf_rcu_read_lock))kclf_lookup("__rcu_read_lock");
    kclf_rcu_read_unlock = (typeof(kclf_rcu_read_unlock))kclf_lookup("__rcu_read_unlock");
    kclf_ktime_get = (typeof(kclf_ktime_get))kclf_lookup("ktime_get");
    kclf_ks.down_read = (typeof(kclf_ks.down_read))kclf_lookup("down_read");
    kclf_ks.up_read = (typeof(kclf_ks.up_read))kclf_lookup("up_read");
    kclf_ks.mmap_read_lock = (typeof(kclf_ks.mmap_read_lock))kclf_lookup("mmap_read_lock");
    kclf_ks.mmap_read_unlock = (typeof(kclf_ks.mmap_read_unlock))kclf_lookup("mmap_read_unlock");
    kclf_ks.msleep = (typeof(kclf_ks.msleep))kclf_lookup("msleep");
    /* Optional: preparation on a kernel worker.  Without these symbols the
     * framework keeps the historical target-thread preparation, which is
     * functional but leaves a per-thread min_flt/stime signature. */
    kclf_ks.kthread_create_on_node =
        (typeof(kclf_ks.kthread_create_on_node))kclf_lookup("kthread_create_on_node");
    kclf_ks.wake_up_process = (typeof(kclf_ks.wake_up_process))kclf_lookup("wake_up_process");
    kclf_ks.kthread_should_stop = (typeof(kclf_ks.kthread_should_stop))kclf_lookup("kthread_should_stop");
    kclf_ks.kthread_stop = (typeof(kclf_ks.kthread_stop))kclf_lookup("kthread_stop");
    kclf_ks.kthread_use_mm = (typeof(kclf_ks.kthread_use_mm))kclf_lookup("kthread_use_mm");
    kclf_ks.kthread_unuse_mm = (typeof(kclf_ks.kthread_unuse_mm))kclf_lookup("kthread_unuse_mm");
    kclf_ks.mmput = (typeof(kclf_ks.mmput))kclf_lookup("mmput");
    kclf_ks.get_task_cred = (typeof(kclf_ks.get_task_cred))kclf_lookup("get_task_cred");
    kclf_ks.override_creds = (typeof(kclf_ks.override_creds))kclf_lookup("override_creds");
    kclf_ks.revert_creds = (typeof(kclf_ks.revert_creds))kclf_lookup("revert_creds");
    kclf_ks.put_cred = (typeof(kclf_ks.put_cred))kclf_lookup("put_cred");
    /* Optional: older arm64 kernels may not expose the accessor symbols. */
    kclf_ks.cpu_get_elf_hwcap = (typeof(kclf_ks.cpu_get_elf_hwcap))kclf_lookup("cpu_get_elf_hwcap");
    kclf_ks.cpu_get_elf_hwcap2 = (typeof(kclf_ks.cpu_get_elf_hwcap2))kclf_lookup("cpu_get_elf_hwcap2");

    if (missing) {
        logke("kclf: kernel symbol missing: %s\n", missing);
        return -ENOENT;
    }
    if (!kclf_rcu_read_lock || !kclf_rcu_read_unlock) {
        logke("kclf: RCU accessor pair required for task lookup\n");
        return -EOPNOTSUPP;
    }
    return 0;
}

/* RESUME=1 is also true for the old bool task_work_add ABI. */
#define KCLF_TWA_RESUME 1
#define KCLF_TWA_SIGNAL 2

/* ------------------------------------------------------------------ */
/* slot bookkeeping                                                     */
/* ------------------------------------------------------------------ */

static int kclf_task_alive(struct task_struct *task, struct kclf_req *r)
{
    if (!task || (u64)task != r->task) return 0;
    if ((u64)kclf_task_mm(task) != r->mm) return 0;
    return 1;
}

int kclf_process_mm_alive(struct pid *pid, u64 identity)
{
    struct task_struct *task;
    struct mm_struct *mm = 0;
    int alive;
    kclf_rcu_read_lock();
    task = pid ? kclf_ks.pid_task(pid, 1 /* PIDTYPE_TGID */) : 0;
    if (task) mm = kclf_task_mm(task);
    /* A zombie group leader may have living threads with the original mm. */
    alive = task && (!mm || (u64)mm == identity);
    kclf_rcu_read_unlock();
    return alive;
}

static bool kclf_work_matches(struct callback_head *work, void *data)
{
    return work == data;
}

/* Only one active request per task; the old function-based cancellation is
 * therefore unambiguous too. RCU protects lookup through cancellation. */
static int kclf_cancel_work(struct kclf_req *r, struct callback_head *work)
{
    struct task_struct *task;
    struct callback_head *removed = 0;

    kclf_rcu_read_lock();
    task = r->pid_ref ? kclf_ks.pid_task(r->pid_ref, 0) : 0;
    if (task && (u64)task == r->task) {
        if (kclf_ks.task_work_cancel_match)
            removed = kclf_ks.task_work_cancel_match(task, kclf_work_matches, work);
        else if (kclf_ks.task_work_cancel_object)
            removed = kclf_ks.task_work_cancel_object(task, work) ? work : 0;
        else
            removed = kclf_ks.task_work_cancel_func(task, work->func);
    }
    kclf_rcu_read_unlock();
    if (removed != work) return 0; /* already detached/running is NOT cancelled */
    __atomic_sub_fetch(&r->pending, 1, __ATOMIC_RELEASE);
    return 1;
}

static int kclf_queue_work(struct kclf_req *r, struct task_struct *task, struct callback_head *work, int notify)
{
    int rc;
    __atomic_add_fetch(&r->pending, 1, __ATOMIC_ACQ_REL);
    rc = kclf_ks.task_work_add(task, work, notify);
    if (rc) __atomic_sub_fetch(&r->pending, 1, __ATOMIC_RELEASE);
    return rc;
}

static void kclf_work_prepare(struct callback_head *head);
static void kclf_work_hijack(struct callback_head *head);
static void kclf_work_cleanup(struct callback_head *head);
static void kclf_work_poll(struct callback_head *head);
static int kclf_read_results(struct kclf_req *r, int sleepable);
static void kclf_release_prep_refs(struct kclf_req *r);
static int kclf_worker_busy(const struct kclf_req *r)
{
    int phase = __atomic_load_n(&r->worker_phase, __ATOMIC_ACQUIRE);
    return phase != 0 && phase != 3;
}

static void kclf_slot_reset(struct kclf_req *r)
{
    if (r->image) kclf_manual_abandon(r);
    /* The target mm is deliberately NOT pinned for the request lifetime.
     * Holding mm_users after the target exits defers exit_mmap(), which in
     * turn defers binder VMA teardown and makes ActivityManager wait for a
     * process that is already gone ("refused to die"). The (pinned) struct pid
     * keeps the PID identity stable; callbacks verify current->mm instead.
     * The preparation worker is the only holder, and it drops the reference
     * before the EL0 phase. */
    kclf_release_prep_refs(r);
    if (r->pid_ref) kclf_ks.put_pid(r->pid_ref);
    memset(r, 0, sizeof(*r));
    kclf_state_store(r, KCLF_IDLE);
    r->work_prepare.func = kclf_work_prepare;
    r->work_hijack.func = kclf_work_hijack;
    r->work_cleanup.func = kclf_work_cleanup;
    r->work_poll.func = kclf_work_poll;
}

static int kclf_slot_reclaimable(struct kclf_req *r)
{
    int state;
    /* task_work pending does not count the preparation/rollback worker. Its
     * last release-store must precede any inspection or reuse of this slot. */
    if (kclf_worker_busy(r)) return 0;
    if (!__atomic_load_n(&r->finished, __ATOMIC_ACQUIRE)) return 0;
    state = kclf_state_load(r);
    if (state != KCLF_DONE && state != KCLF_FAILED && state != KCLF_CANCELLED) return 0;
    /* Completion must precede the FINAL reference check: RUNNING/0 can race
     * newly queued cleanup publishing finished=1 while still in its callback. */
    return !r->map_addr && !r->busy && !r->completing && !__atomic_load_n(&r->pending, __ATOMIC_ACQUIRE);
}

static struct kclf_req *kclf_slot_alloc(void)
{
    struct kclf_req *free_slot = 0;
    int i;

    for (i = 0; i < KCLF_MAX_REQ; i++) {
        struct kclf_req *r = &kclf_reqs[i];
        if (kclf_state_load(r) == KCLF_IDLE) return r;
        /* only reclaim slots whose target side resources are gone */
        if (kclf_slot_reclaimable(r)) {
            if (!free_slot || r->j_done < free_slot->j_done) free_slot = r;
        }
    }
    if (free_slot) {
        kclf_slot_reset(free_slot);
        return free_slot;
    }
    return 0;
}

struct kclf_req *kclf_slot_by_task(struct task_struct *task)
{
    int i;
    for (i = 0; i < KCLF_MAX_REQ; i++) {
        struct kclf_req *r = &kclf_reqs[i];
        if (kclf_state_load(r) != KCLF_RUNNING || r->run_task != (u64)task) continue;
        /* A reused task_struct address must not be mistaken for the thread
         * that actually runs the trampoline: the pinned struct pid is the
         * authoritative identity. */
        if (r->pid_ref) {
            struct task_struct *owner;
            kclf_rcu_read_lock();
            owner = kclf_ks.pid_task(r->pid_ref, 0);
            kclf_rcu_read_unlock();
            if (owner != task) continue;
        }
        return r;
    }
    return 0;
}

static void kclf_free_user(struct kclf_req *r, int capture_err)
{
    if (r->map_addr && (u64)kclf_task_mm(current) == r->mm) {
        long rc = kclf_exec_finish(r, capture_err);
        if (rc) {
            /* Keep the range and retry from the cleanup callback, which runs
             * in the same target context.  Never pretend a failed munmap made
             * the transient mapping disappear. */
            kclf_set_err(r, "munmap failed rc=%ld", rc);
            r->cleanup_tries = 0;
            if (kclf_queue_work(r, current, &r->work_cleanup, KCLF_TWA_RESUME))
                kclf_set_err(r, "munmap failed; cleanup queue rejected");
            return;
        }
    } else {
        kclf_manual_abandon(r);
        r->map_addr = 0;
        r->map_len = 0;
        r->code_addr = 0;
        r->code_len = 0;
    }
    __atomic_store_n(&r->finished, 1, __ATOMIC_RELEASE);
}

void kclf_fail(struct kclf_req *r, int state, int stage, long err, const char *fmt, ...)
{
    va_list args;

    r->stage = stage;
    if (fmt && fmt[0]) {
        va_start(args, fmt);
        vsnprintf(r->err, sizeof(r->err), fmt, args);
        va_end(args);
    }
    if (!r->err[0]) snprintf(r->err, sizeof(r->err), "err %ld (0x%llx)", err, (unsigned long long)err);
    kclf_state_store(r, state);
    r->j_done = kclf_now();
}

/* ------------------------------------------------------------------ */
/* preparation worker                                                   */
/*                                                                      */
/* Mapping the payload, walking every loaded provider and relocating the */
/* image all fault pages into the target mm and burn CPU time.  Running  */
/* that on the borrowed thread leaves a monotonic, trivially visible      */
/* delta in /proc/<pid>/task/<tid>/stat: min_flt jumps by the number of   */
/* parsed pages and stime by the preparation time, on a thread that is    */
/* otherwise idle.  The measured cost on the reference target is ~1900    */
/* minor faults and ~50 ms of system time for an empty payload, because   */
/* the manual backend parses the provider ELF headers of the whole        */
/* address space.  In-process anti-cheat drivers poll exactly that file.  */
/*                                                                       */
/* A kernel thread that enters the target mm through kthread_use_mm      */
/* performs the same work against the same address space, with the        */
/* target's credentials (override_creds) and with the fault/CPU           */
/* accounting charged to the worker.  The borrowed thread is left with    */
/* the EL0 payload execution only, and every page the payload can touch   */
/* has already been populated by kclf_prefault_user().                    */
/* ------------------------------------------------------------------ */

#define KCLF_WORKER_IDLE_MS 20
/* The manual registry serializes image transactions within one target mm.
 * Retry queued siblings without blocking independent targets/backends. */
#define KCLF_PREP_RETRIES 2000
#define KCLF_WPHASE_ROLLBACK 4

static struct task_struct *kclf_worker_task;
static int kclf_worker_ok;

int kclf_worker_available(void)
{
    return kclf_worker_ok;
}

static void kclf_release_prep_refs(struct kclf_req *r)
{
    if (r->cred_ref) {
        if (kclf_ks.put_cred) kclf_ks.put_cred(r->cred_ref);
        r->cred_ref = 0;
    }
    if (r->mm_ref) {
        /* Cancellation and failed submission run in ctl0, where older KP
         * hosts hold an outer RCU read lock. The final mmput may sleep. */
        kclf_ks.mmput_async(r->mm_ref);
        r->mm_ref = 0;
    }
    if (r->owner_pid) {
        kclf_ks.put_pid(r->owner_pid);
        r->owner_pid = 0;
    }
    /* The caller still owns the slot. Only the worker loop may publish its
     * final phase after every access, including these reference releases. */
}

/* Tear a failed preparation down in the worker's target-mm context.  This is
 * the same teardown as kclf_free_user(), but synchronous: a retry callback
 * cannot be queued on the worker, which is not the request's own thread. */
static void kclf_free_user_here(struct kclf_req *r)
{
    long rc = kclf_exec_finish(r, 0);

    if (rc) {
        kclf_set_err(r, "munmap failed rc=%ld; mapping retained", rc);
        return;
    }
    __atomic_store_n(&r->finished, 1, __ATOMIC_RELEASE);
}

/* Works from the target thread itself (legacy path) and from the worker. */
static int kclf_queue_hijack(struct kclf_req *r)
{
    int notify = ((r->flags & KCLF_F_WAKE) && kclf_wake_supported) ? KCLF_TWA_SIGNAL : KCLF_TWA_RESUME;
    struct task_struct *task;
    int rc;

    if ((u64)r->task == (u64)current) return kclf_queue_work(r, current, &r->work_hijack, notify);
    if (!r->pid_ref) return -ESRCH;
    kclf_rcu_read_lock();
    task = kclf_ks.pid_task(r->pid_ref, 0);
    if (task && (u64)task == r->task) rc = kclf_queue_work(r, task, &r->work_hijack, notify);
    else rc = -ESRCH;
    kclf_rcu_read_unlock();
    return rc;
}

/* Is the borrowed thread (r->pid_ref is its PID, not the TGID) still in the
 * request's address space?  Compared under RCU: no reference is taken. */
static int kclf_target_mm_alive(struct kclf_req *r)
{
    struct task_struct *task;
    int alive = 0;

    kclf_rcu_read_lock();
    task = r->pid_ref ? kclf_ks.pid_task(r->pid_ref, 0) : 0;
    if (task && (!r->mm || (u64)kclf_task_mm(task) == r->mm)) alive = 1;
    kclf_rcu_read_unlock();
    return alive;
}

/* Match reserve_image's per-mm transaction exclusion, including release and
 * different paths. Linker requests have no manual registry transaction. */
static int kclf_prepare_busy(const struct kclf_req *r)
{
    int i, busy = 0;

    if (r->flags & KCLF_F_LINKER) return 0;
    /* ctl0 owns slot reset/reuse. Do not read another slot's identity while a
     * controller can replace it. Never hold this gate across a sleeping call. */
    if (__atomic_exchange_n(&kclf_control_busy, 1, __ATOMIC_ACQUIRE)) return 1;

    for (i = 0; i < KCLF_MAX_REQ; i++) {
        const struct kclf_req *q = &kclf_reqs[i];
        int st;
        if (q == r) continue;
        st = kclf_state_load(q);
        if (st != KCLF_PREPARING && st != KCLF_READY && st != KCLF_RUNNING) continue;
        if (q->mm != r->mm || (q->flags & KCLF_F_LINKER)) continue;
        busy = 1;
        break;
    }
    __atomic_store_n(&kclf_control_busy, 0, __ATOMIC_RELEASE);
    return busy;
}

/* Return 1 to retry later. The loop retains exclusive worker ownership until
 * this function returns and publishes the next phase as its final slot access. */
static int kclf_worker_prepare(struct kclf_req *r)
{
    struct mm_struct *mm = r->mm_ref;
    const struct cred *old_cred = 0;
    long rc;

    r->prep_worker = 1;
    if ((kclf_unloading && !(r->flags & KCLF_F_RELEASE)) || kclf_state_load(r) != KCLF_ARMED) {
        kclf_fail(r, KCLF_CANCELLED, KCLF_ST_QUEUE, -ECANCELED, "quiescing");
        __atomic_store_n(&r->finished, 1, __ATOMIC_RELEASE);
        kclf_release_prep_refs(r);
        return 0;
    }
    /* Check death before a same-image retry, so a blocked sibling cannot keep
     * the exited target's mm pinned for the whole retry budget. */
    if (!mm || !kclf_target_mm_alive(r)) {
        kclf_fail(r, KCLF_FAILED, KCLF_ST_PREPARE, -ESRCH, "target address space replaced");
        __atomic_store_n(&r->finished, 1, __ATOMIC_RELEASE);
        kclf_release_prep_refs(r);
        return 0;
    }
    if (kclf_prepare_busy(r)) {
        /* Another manual image transaction in this mm has not finished. */
        if (++r->prep_retries < KCLF_PREP_RETRIES) return 1;
        kclf_fail(r, KCLF_FAILED, KCLF_ST_PREPARE, -EBUSY, "manual transaction busy in target mm");
        __atomic_store_n(&r->finished, 1, __ATOMIC_RELEASE);
        kclf_release_prep_refs(r);
        return 0;
    }
    kclf_state_store(r, KCLF_PREPARING);
    r->stage = KCLF_ST_PREPARE;
    if (r->cred_ref && kclf_ks.override_creds) old_cred = kclf_ks.override_creds(r->cred_ref);
    /* The worker is a PF_KTHREAD task, so access_process_vm(current, ...) would
     * see no mm.  Publish the request's mm for the duration of the preparation;
     * kclf_remote_vm() addresses it through access_remote_vm(). */
    kclf_io_mm = mm;
    kclf_io_worker = current;
    kclf_io_tgid = r->tgid;
    kclf_ks.kthread_use_mm(mm);
    rc = kclf_exec_prepare(r);
    if (rc) {
        int cancelled = kclf_state_load(r) == KCLF_CANCELLED;
        kclf_free_user_here(r);
        if (!cancelled) kclf_fail(r, KCLF_FAILED, KCLF_ST_PREPARE, rc, 0);
        goto out;
    }
    r->j_ready = kclf_now();
    r->stage = KCLF_ST_HIJACK;
    {
        /* Only publish a fully prepared request. Controllers cannot cancel a
         * slot while the worker owns it; quiesce is checked by the callback. */
        int expected = KCLF_PREPARING;
        if (!__atomic_compare_exchange_n(&r->state, &expected, KCLF_READY, 0, __ATOMIC_ACQ_REL,
                                         __ATOMIC_ACQUIRE)) {
            kclf_free_user_here(r);
            goto out;
        }
    }
    rc = kclf_queue_hijack(r);
    if (rc) {
        kclf_free_user_here(r);
        kclf_fail(r, KCLF_FAILED, KCLF_ST_HIJACK, rc, "cannot arm return boundary work");
    }
out:
    kclf_ks.kthread_unuse_mm(mm);
    kclf_io_mm = 0;
    kclf_io_worker = 0;
    kclf_io_tgid = 0;
    if (old_cred) kclf_ks.revert_creds(old_cred);
    /* Drop the address-space reference before the EL0 phase: a request that
     * waits for its hijack boundary must never delay exit_mmap(). */
    kclf_release_prep_refs(r);
    return 0;
}

static int kclf_worker_take(struct kclf_req **out)
{
    static unsigned next;
    int i;

    for (i = 0; i < KCLF_MAX_REQ; i++) {
        unsigned index = (next + (unsigned)i) % KCLF_MAX_REQ;
        struct kclf_req *r = &kclf_reqs[index];
        int expected = 1;

        if (!__atomic_compare_exchange_n(&r->worker_phase, &expected, 2, 0, __ATOMIC_ACQ_REL,
                                         __ATOMIC_ACQUIRE))
            continue;
        *out = r;
        next = (index + 1) % KCLF_MAX_REQ;
        return 1;
    }
    return 0;
}

/* Reclaim a prepared-but-never-executed request from the worker: the EL0 phase
 * did not start, so the transient mapping and the image belong to nobody.  The
 * target thread may be blocked for a long time; the controller must not have to
 * wait for its next return boundary. */
static int kclf_worker_rollback_take(struct kclf_req **out)
{
    int i;

    for (i = 0; i < KCLF_MAX_REQ; i++) {
        struct kclf_req *r = &kclf_reqs[i];
        int expected = KCLF_WPHASE_ROLLBACK;

        if (!__atomic_compare_exchange_n(&r->worker_phase, &expected, 5, 0, __ATOMIC_ACQ_REL,
                                         __ATOMIC_ACQUIRE))
            continue;
        *out = r;
        return 1;
    }
    return 0;
}

static void kclf_worker_rollback(struct kclf_req *r)
{
    struct mm_struct *mm = 0;
    struct task_struct *task;

    kclf_rcu_read_lock();
    task = r->pid_ref ? kclf_ks.pid_task(r->pid_ref, 0) : 0;
    if (task) mm = kclf_ks.get_task_mm(task);
    kclf_rcu_read_unlock();
    /* exec can replace task->mm between an identity read and get_task_mm().
     * Validate the reference actually acquired before entering/unmapping it. */
    if (mm && (u64)mm != r->mm) {
        kclf_ks.mmput(mm);
        mm = 0;
    }
    if (mm) {
        kclf_io_mm = mm;
        kclf_io_worker = current;
        kclf_io_tgid = r->tgid;
        kclf_ks.kthread_use_mm(mm);
        kclf_free_user_here(r);
        kclf_ks.kthread_unuse_mm(mm);
        kclf_io_mm = 0;
        kclf_io_worker = 0;
        kclf_io_tgid = 0;
        kclf_ks.mmput(mm);
    } else {
        /* The address space is gone; its mappings went with it. */
        kclf_manual_abandon(r);
        r->map_addr = 0;
        r->map_len = 0;
        r->code_addr = 0;
        r->code_len = 0;
        __atomic_store_n(&r->finished, 1, __ATOMIC_RELEASE);
    }
}

static int kclf_worker_fn(void *arg)
{
    (void)arg;
    while (!kclf_ks.kthread_should_stop()) {
        struct kclf_req *r = 0;

        if (kclf_worker_rollback_take(&r)) {
            kclf_worker_rollback(r);
            __atomic_store_n(&r->worker_phase, 3, __ATOMIC_RELEASE);
            continue;
        }
        if (!kclf_worker_take(&r)) {
            if (kclf_ks.msleep) kclf_ks.msleep(KCLF_WORKER_IDLE_MS);
            continue;
        }
        {
            int retry = kclf_worker_prepare(r);
            /* FINAL slot access: after this store a controller may cancel or
             * recycle it. In particular, never write a phase after refs were
             * dropped and the controller has already reused the slot. */
            __atomic_store_n(&r->worker_phase, retry ? 1 : 3, __ATOMIC_RELEASE);
            if (retry) kclf_ks.msleep(5);
        }
    }
    return 0;
}

int kclf_worker_init(void)
{
    struct task_struct *task;

    if (kclf_worker_task) return 0;
    kclf_worker_ok = 0;
    if (!kclf_ks.kthread_create_on_node || !kclf_ks.wake_up_process || !kclf_ks.kthread_should_stop ||
        !kclf_ks.kthread_stop || !kclf_ks.kthread_use_mm || !kclf_ks.kthread_unuse_mm || !kclf_ks.mmput ||
        !kclf_ks.mmput_async || !kclf_ks.get_task_cred || !kclf_ks.access_remote_vm ||
        !kclf_ks.override_creds || !kclf_ks.revert_creds || !kclf_ks.put_cred || !kclf_ks.msleep)
        return -EOPNOTSUPP;
    /* kthread creation waits for kthreadd. Only module initialization is a
     * sleepable lifecycle boundary on legacy KP; ctl0 may hold host RCU. */
    task = kclf_ks.kthread_create_on_node(kclf_worker_fn, 0, -1 /* NUMA_NO_NODE */, "kclf-prep");
    if (!task || (unsigned long)task >= (unsigned long)-4095) return task ? (int)(long)task : -ENOMEM;
    kclf_worker_task = task;
    kclf_worker_ok = 1;
    kclf_ks.wake_up_process(task);
    logki("kclf: preparation worker started\n");
    return 0;
}

void kclf_worker_shutdown(void)
{
    struct task_struct *task = kclf_worker_task;

    kclf_worker_ok = 0;
    if (!task) return;
    kclf_worker_task = 0;
    if (kclf_ks.kthread_stop) (void)kclf_ks.kthread_stop(task);
}

int kclf_worker_submit(struct kclf_req *r)
{
    if (!kclf_worker_ok || !kclf_worker_task) {
        /* Submission owns the references even on a rejected request. */
        kclf_release_prep_refs(r);
        return -EOPNOTSUPP;
    }
    __atomic_store_n(&r->worker_phase, 1, __ATOMIC_RELEASE);
    kclf_ks.wake_up_process(kclf_worker_task);
    return 0;
}

/* 0: cancelled before the worker started; -EBUSY: already running. */
int kclf_worker_cancel(struct kclf_req *r)
{
    int expected = 1;

    if (!__atomic_compare_exchange_n(&r->worker_phase, &expected, 0, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        return -EBUSY;
    kclf_release_prep_refs(r);
    return 0;
}

/* ------------------------------------------------------------------ */
/* task_work callbacks (run inside the target task, mm == target mm)     */
/* ------------------------------------------------------------------ */

static void kclf_work_prepare_body(struct callback_head *head)
{
    struct kclf_req *r = local_container_of(head, struct kclf_req, work_prepare);
    struct mm_struct *mm;
    long rc;

    if ((kclf_unloading && !(r->flags & KCLF_F_RELEASE)) || kclf_state_load(r) != KCLF_ARMED) {
        kclf_fail(r, KCLF_CANCELLED, KCLF_ST_QUEUE, -ECANCELED, "quiescing");
        __atomic_store_n(&r->finished, 1, __ATOMIC_RELEASE);
        return;
    }
    r->busy = 1;
    kclf_state_store(r, KCLF_PREPARING);
    r->stage = KCLF_ST_PREPARE;

    mm = kclf_task_mm(current);
    if (!mm || (u64)mm != r->mm) {
        kclf_fail(r, KCLF_FAILED, KCLF_ST_PREPARE, -ESRCH, "target address space replaced");
        __atomic_store_n(&r->finished, 1, __ATOMIC_RELEASE);
        r->busy = 0;
        return;
    }

    rc = kclf_exec_prepare(r);
    if (rc) {
        kclf_free_user(r, 0);
        kclf_fail(r, KCLF_FAILED, KCLF_ST_PREPARE, rc, 0);
        r->busy = 0;
        return;
    }

    r->j_ready = kclf_now();
    r->stage = KCLF_ST_HIJACK;
    kclf_state_store(r, KCLF_READY);
    rc = kclf_queue_work(r, current, &r->work_hijack, KCLF_TWA_RESUME);
    if (rc) {
        kclf_free_user(r, 0);
        kclf_fail(r, KCLF_FAILED, KCLF_ST_HIJACK, rc, "cannot arm return boundary work");
    }
    r->busy = 0;
}

static void kclf_work_hijack_body(struct callback_head *head)
{
    struct kclf_req *r = local_container_of(head, struct kclf_req, work_hijack);
    int rc;

    if ((kclf_unloading && !(r->flags & KCLF_F_RELEASE)) || kclf_state_load(r) != KCLF_READY) {
        kclf_free_user(r, 0);
        kclf_fail(r, KCLF_CANCELLED, KCLF_ST_HIJACK, -ECANCELED, "quiescing");
        return;
    }
    r->busy = 1;

    if ((u64)kclf_task_mm(current) != r->mm) {
        kclf_free_user(r, 0);
        kclf_fail(r, KCLF_FAILED, KCLF_ST_HIJACK, -ESRCH, "target address space replaced");
        r->busy = 0;
        return;
    }

    rc = kclf_exec_hijack(r);
    if (rc == -EAGAIN) {
        /* Requeueing inside task_work_run repeats the SAME return boundary;
         * it cannot find a different safe point. Fail and let the caller retry. */
        kclf_free_user(r, 0);
        kclf_fail(r, KCLF_FAILED, KCLF_ST_HIJACK, rc, "unsafe return boundary; retry later");
        r->busy = 0;
        return;
    }
    if (rc) {
        kclf_free_user(r, 0);
        kclf_fail(r, KCLF_FAILED, KCLF_ST_HIJACK, rc, 0);
        r->busy = 0;
        return;
    }

    r->run_task = (u64)current;
    r->stage = KCLF_ST_LOADER;
    __atomic_add_fetch(&kclf_loading_num, 1, __ATOMIC_SEQ_CST);
    kclf_state_store(r, KCLF_RUNNING);
    r->busy = 0;
}

static void kclf_work_cleanup_body(struct callback_head *head)
{
    struct kclf_req *r = local_container_of(head, struct kclf_req, work_cleanup);
    int st = kclf_state_load(r);
    const char *operation = "resource cleanup";
    s64 handle;
    long rc = 0;

    r->busy = 1;
    r->completing = 0;
    if ((u64)kclf_task_mm(current) == r->mm) {
        if (r->map_addr) {
            if (st == KCLF_DONE) {
                /* kclf_complete() committed a complete result snapshot.
                 * Do not sample mutable EL0 results again during retries. */
                rc = kclf_apply_relro(r);
                if (rc) operation = "RELRO protection";
            }
            /* Never commit a resident image before all protections succeed. */
            if (!rc) rc = kclf_exec_finish(r, 1);
            if (rc) {
                if (++r->cleanup_tries <= KCLF_CLEANUP_RETRIES &&
                    !kclf_queue_work(r, current, &r->work_cleanup, KCLF_TWA_RESUME)) {
                    r->busy = 0;
                    return;
                }
                /* Constructors may already have run. Retain ownership rather
                 * than unmapping live code or claiming a successful load.
                 * The controller must stop the owned target and reap it. */
                kclf_fail(r, KCLF_FAILED, KCLF_ST_RESTORE, rc,
                          "%s failed rc=%ld after %d attempts; mapping retained",
                          operation, rc, r->cleanup_tries);
                return;
            }
        }
    } else {
        /* The address space is gone; its mappings went with it. */
        kclf_manual_abandon(r);
        r->map_addr = 0;
        r->map_len = 0;
        r->code_addr = 0;
        r->code_len = 0;
    }
    __atomic_store_n(&r->finished, !r->map_addr, __ATOMIC_RELEASE);

    handle = r->handle;
    if (st == KCLF_RUNNING) {
        /* trampoline finished but the completion token was never observed */
        kclf_fail(r, KCLF_FAILED, KCLF_ST_RESTORE, -EPROTO, "completion token not observed");
    } else if (st == KCLF_DONE && !handle) {
        /* the framework restored the target, the loader itself failed */
        kclf_fail(r, KCLF_FAILED, KCLF_ST_LOADER, 0, 0);
        if (!r->err[0]) snprintf(r->err, sizeof(r->err), "loader returned no handle");
    }
}

/* ------------------------------------------------------------------ */
/* Callback references include detached-but-not-entered work. Controllers must
 * never reset a slot until the final reference is released. */
#define KCLF_WORK_WRAPPER(name)                                                      \
    static void kclf_work_##name(struct callback_head *head)                         \
    {                                                                                \
        struct kclf_req *r = local_container_of(head, struct kclf_req, work_##name); \
        kclf_work_##name##_body(head);                                               \
        r->busy = 0;                                                                 \
        __atomic_sub_fetch(&r->pending, 1, __ATOMIC_RELEASE);                        \
    }
KCLF_WORK_WRAPPER(prepare)
KCLF_WORK_WRAPPER(hijack)
KCLF_WORK_WRAPPER(cleanup)

/* ------------------------------------------------------------------ */
/* EL0 completion observation                                           */
/*                                                                      */
/* The generated program issues no syscall and calls no library          */
/* function.  It restores the interrupted register file in EL0, writes a */
/* per-request random completion token into its private page and        */
/* branches back to the interrupted PC itself.  There is therefore no    */
/* completion syscall, no signal, no library frame carrying a return    */
/* address into the transient code page, no fixed call stub and no      */
/* private-page pointer in a fixed stack slot for an observer to        */
/* anchor on.                                                           */
/*                                                                      */
/* The token is noticed from two independent places, neither of which   */
/* touches the target's register file:                                  */
/*                                                                      */
/*   - watched syscalls: a before-hook on a set of ordinary app        */
/*     syscalls checks the token whenever the hijacked thread enters    */
/*     the kernel;                                                      */
/*   - controller poll: status/reap/quiesce queue a poll callback on    */
/*     the target thread, so a thread that issues no watched syscall is */
/*     still drained and the transient mapping is torn down.            */
/*                                                                      */
/* Both paths then queue the cleanup callback in the target's context,  */
/* which collects the payload result, applies the deferred RELRO        */
/* protection and releases the transient mapping.                       */
/* ------------------------------------------------------------------ */

#define KCLF_VIA_NONE 0
#define KCLF_VIA_SYSCALL 1
#define KCLF_VIA_POLL 2
#define KCLF_WATCH_MAX 96

static int kclf_hook_ok; /* watched-syscall observation installed */
static u8 kclf_watch_installed[KCLF_WATCH_MAX];
static int kclf_watch_installed_num;
static u64 kclf_token_hits;

/* Syscall hooks use only nofault access; task_work can fault pages in through
 * GUP. Publish a complete result, never a partial or fabricated zero result. */
static int kclf_read_results(struct kclf_req *r, int sleepable)
{
    u64 handle = 0, errp = 0, rc = 0;
    int (*read)(u64, void *, int) = sleepable ? kclf_urds : kclf_urd;

    if (!r->priv_layout_ok) return -EINVAL;
    if (read(r->priv_addr + r->pl.handle, &handle, 8) ||
        read(r->priv_addr + r->pl.errptr, &errp, 8) || read(r->priv_addr + r->pl.rc, &rc, 8)) return -EFAULT;
    r->handle = (s64)handle;
    r->err_user = errp;
    r->unload_rc = (s32)rc;
    if (r->flags & KCLF_F_UNLOAD) r->unloaded = r->handle && (r->unload_rc == 0);
    return 0;
}

/* Learn the pt_regs frame size from an EL0 syscall frame on kernels without
 * BTF (the KPM cannot assume the host knows the layout). */
static void kclf_learn_regs_size(struct pt_regs *regs)
{
    u64 top = (u64)get_stack(current) + (u64)thread_size;
    u64 size;

    if (!regs || __atomic_load_n(&kclf_regs_size, __ATOMIC_RELAXED)) return;
    if ((u64)regs >= top) return;
    size = top - (u64)regs;
    if (size >= 288 && size <= 512 && !(size & 15)) __atomic_store_n(&kclf_regs_size, (int)size, __ATOMIC_RELEASE);
}

/* Finish a request after its token was observed in target context. */
static void kclf_complete(struct kclf_req *r, int via, int force_drain)
{
    if (kclf_state_load(r) != KCLF_RUNNING) return;
    if (kclf_read_results(r, via == KCLF_VIA_POLL)) return; /* retry from poll */
    r->completion_via = (u8)via;
    r->completing = 1;
    r->stage = KCLF_ST_RESTORE;
    r->j_done = kclf_now();
    kclf_state_store(r, KCLF_DONE);
    __atomic_sub_fetch(&kclf_loading_num, 1, __ATOMIC_SEQ_CST);
    if (kclf_queue_work(r, current, &r->work_cleanup,
                        force_drain ? (kclf_wake_supported ? KCLF_TWA_SIGNAL : KCLF_TWA_RESUME) : KCLF_TWA_RESUME)) {
        /* Nothing will tear the transient mapping down for this request.  Do
         * not leave it marked as an in-flight completion, so reap/quiesce can
         * still report (and release) the slot. */
        r->completing = 0;
        kclf_set_err(r, "cleanup queue rejected; mapping retained");
    }
}

/* Observation point 1: any watched syscall entered by the hijacked thread after
 * the EL0 phase finished.  The callback never consumes or modifies the syscall;
 * it only reads the token from the private page. */
static void kclf_token_before(hook_fargs4_t *args, void *udata)
{
    struct pt_regs *regs;
    struct kclf_req *r;
    u64 done = 0;

    (void)udata;
    if (!has_syscall_wrapper) return;
    regs = (struct pt_regs *)args->args[0];
    if (!regs) return;
    kclf_learn_regs_size(regs);
#ifdef KCLF_TEST_NO_TOKEN_HOOK
    /* Test build: the hooks are installed only to learn pt_regs.  Completion
     * must be observed by the controller poll path. */
    return;
#endif
    if (!__atomic_load_n(&kclf_loading_num, __ATOMIC_RELAXED)) return;
    r = kclf_slot_by_task(current);
    if (!r || !r->saved_valid || !r->priv_layout_ok) return;
    if ((u64)kclf_task_mm(current) != r->mm) return;
    if (kclf_urd(r->priv_addr + r->pl.done, &done, 8)) return;
    if (!r->done_token || done != r->done_token) return;
    __atomic_add_fetch(&kclf_token_hits, 1, __ATOMIC_RELAXED);
    kclf_complete(r, KCLF_VIA_SYSCALL, 1);
}

/* Observation point 2: the controller queues this callback on the target thread
 * (status/reap/quiesce).  It runs in target context at the next return-to-user
 * boundary, so it can read the private page safely even when the thread never
 * issues a watched syscall. */
static void kclf_work_poll_body(struct callback_head *head)
{
    struct kclf_req *r = local_container_of(head, struct kclf_req, work_poll);
    u64 done = 0;

    r->busy = 1;
    if (kclf_state_load(r) != KCLF_RUNNING) return;
    if ((u64)kclf_task_mm(current) != r->mm) return;
    if (!r->priv_layout_ok) return;
    if (kclf_urds(r->priv_addr + r->pl.done, &done, 8)) return;
    if (!r->done_token || done != r->done_token) return;
    if (!kclf_exec_poll_ready(r)) return;
    kclf_complete(r, KCLF_VIA_POLL, 0);
}

/* Wrapper for the poll callback.  The head must stay marked in flight until the
 * callback actually ran, otherwise a controller polling faster than the target
 * returns to user could queue the same callback_head twice. */
static void kclf_work_poll(struct callback_head *head)
{
    struct kclf_req *r = local_container_of(head, struct kclf_req, work_poll);

    kclf_work_poll_body(head);
    __atomic_store_n(&r->poll_queued, 0, __ATOMIC_RELEASE);
    r->busy = 0;
    __atomic_sub_fetch(&r->pending, 1, __ATOMIC_RELEASE);
}

/* Ask every live request's thread to check its token.  Called from the control
 * plane; the memory access happens in the callback, in the target's context. */
static void kclf_poll_running(void)
{
    int i;

    for (i = 0; i < KCLF_MAX_REQ; i++) {
        struct kclf_req *r = &kclf_reqs[i];
        struct task_struct *task;

        if (kclf_state_load(r) != KCLF_RUNNING) continue;
        if (__atomic_exchange_n(&r->poll_queued, 1, __ATOMIC_ACQ_REL)) continue;
        kclf_rcu_read_lock();
        task = r->pid_ref ? kclf_ks.pid_task(r->pid_ref, 0) : 0;
        if (task && (u64)task == r->task) {
            /* The EL0 phase can finish immediately before the thread blocks
             * again. RESUME alone cannot run poll on an indefinite read/futex,
             * so a wake request must also allow its completion observer to
             * wake the thread. Keep default resume requests non-waking. */
            int notify = (r->flags & KCLF_F_WAKE) && kclf_wake_supported ?
                         KCLF_TWA_SIGNAL : KCLF_TWA_RESUME;
            if (!kclf_queue_work(r, task, &r->work_poll, notify)) {
                kclf_rcu_read_unlock();
                continue;
            }
        }
        kclf_rcu_read_unlock();
        __atomic_store_n(&r->poll_queued, 0, __ATOMIC_RELEASE);
    }
}

static int kclf_hook_install(void)
{
    int i;

    if (!has_syscall_wrapper) {
        logkw("kclf: no syscall wrapper, watched-syscall completion unavailable\n");
        return 0;
    }
    if (kclf_watch_pool_num > KCLF_WATCH_MAX) return -E2BIG;
    /* A syscall number that the running kernel does not implement simply does
     * not install; the rest of the watch set stays usable. */
    for (i = 0; i < kclf_watch_pool_num; i++) {
        if (hook_syscalln(kclf_watch_pool[i], 0, kclf_token_before, 0, 0)) continue;
        kclf_watch_installed[i] = 1;
        kclf_watch_installed_num++;
    }
    if (!kclf_watch_installed_num) {
        logke("kclf: no watched syscall could be installed\n");
        return -ENOENT;
    }
    kclf_hook_ok = 1;
    logki("kclf: EL0 completion watch installed on %d of %d syscalls\n", kclf_watch_installed_num,
          kclf_watch_pool_num);
    return 0;
}

static void kclf_hook_remove(void)
{
    int i;

    if (!kclf_hook_ok) return;
    for (i = 0; i < kclf_watch_pool_num; i++)
        if (kclf_watch_installed[i]) unhook_syscalln(kclf_watch_pool[i], kclf_token_before, 0);
    kclf_watch_installed_num = 0;
    kclf_hook_ok = 0;
}

/* ------------------------------------------------------------------ */
/* control plane                                                        */
/* ------------------------------------------------------------------ */

static void kclf_status_line(char *out, int outlen, int *off, struct kclf_req *r)
{
    int i = KCLF_SLOT_OFFSET(r);
    if (kclf_worker_busy(r)) {
        *off += kclf_scnprintf(out + *off, outlen - *off,
                              "#%d id=%llu pid=%d(%s) state=%s pending=worker\n", i,
                              (unsigned long long)r->id, r->pid, r->comm,
                              kclf_state_name(kclf_state_load(r)));
        return;
    }
    *off += kclf_scnprintf(out + *off, outlen - *off, "#%d id=%llu pid=%d(%s) state=%s stage=%s", i,
                           (unsigned long long)r->id, r->pid, r->comm, kclf_state_name(kclf_state_load(r)),
                           kclf_stage_name(r->stage));
    if (kclf_state_load(r) == KCLF_ARMED && r->j_queued && kclf_now() - r->j_queued > 1000000000ULL)
        *off += kclf_scnprintf(out + *off, outlen - *off, " hint=blocked(use wake)");
    if (__atomic_load_n(&r->pending, __ATOMIC_ACQUIRE) || r->completing) {
        *off += kclf_scnprintf(out + *off, outlen - *off, " pending=%d\n", r->pending);
        return;
    }
    if (kclf_state_load(r) == KCLF_DONE) {
        *off += kclf_scnprintf(out + *off, outlen - *off, " handle=%llx done=%s", (unsigned long long)r->handle,
                               r->completion_via == KCLF_VIA_SYSCALL ? "syscall" :
                               (r->completion_via == KCLF_VIA_POLL ? "poll" : "?"));
        *off += kclf_scnprintf(out + *off, outlen - *off, " stack=%s/%u",
                               r->stack_borrowed ? "task" : "transient", r->stack_state);
        if (r->ld.sym) *off += kclf_scnprintf(out + *off, outlen - *off, " via=%s", r->ld.sym);
        if (!(r->flags & KCLF_F_LINKER))
            *off += kclf_scnprintf(out + *off, outlen - *off, " image=%llu refs=%u resident=%llx+%llu hdr=%s",
                                  (unsigned long long)r->image_id, r->image_refs,
                                  (unsigned long long)r->image_addr, (unsigned long long)r->image_len,
                                  r->image_hdr_kept ? "kept" : "scrubbed");
        if (r->flags & KCLF_F_UNLOAD) {
            *off += kclf_scnprintf(out + *off, outlen - *off, " unload=%s rc=%d", r->unloaded ? "ok" : "failed",
                                   r->unload_rc);
            if (r->ld.close_sym) *off += kclf_scnprintf(out + *off, outlen - *off, " by=%s", r->ld.close_sym);
        }
    }
    if (r->map_addr || r->code_addr)
        *off += kclf_scnprintf(out + *off, outlen - *off, " map=%llx+%llu code=%llx+%llu guard=%llx stack=%s/%u",
                               (unsigned long long)r->map_addr, (unsigned long long)r->map_len,
                               (unsigned long long)r->code_addr, (unsigned long long)r->code_len,
                               (unsigned long long)r->guard_addr,
                               r->stack_borrowed ? "task" : "transient", r->stack_state);
    if (r->err[0]) *off += kclf_scnprintf(out + *off, outlen - *off, " err=\"%s\"", r->err);
    *off += kclf_scnprintf(out + *off, outlen - *off, "\n");
}

/* Decimal ctl0 integers only: no signs, prefixes, truncation or wraparound. */
static int kclf_parse_uint(const char *text, u64 maximum, u64 *result)
{
    u64 value = 0;

    if (!text || !text[0] || !result) return -EINVAL;
    while (*text) {
        unsigned digit;

        if (*text < '0' || *text > '9') return -EINVAL;
        digit = (unsigned)(*text++ - '0');
        if (digit > maximum || value > (maximum - digit) / 10) return -ERANGE;
        value = value * 10 + digit;
    }
    *result = value;
    return 0;
}

static int kclf_parse_flags(char *tok[], int ntok, int release, int *result)
{
    int flags = release ? (KCLF_F_RELEASE | KCLF_F_UNLOAD) : 0;
    int backend_seen = 0, notify_seen = 0;
    int i;

    for (i = 3; i < ntok; i++) {
        int flag;

        if (!strcmp(tok[i], "manual") || !strcmp(tok[i], "linker")) {
            if (release || backend_seen++) return -EINVAL;
            if (!strcmp(tok[i], "linker")) flags |= KCLF_F_LINKER;
            continue;
        }
        if (!strcmp(tok[i], "wake") || !strcmp(tok[i], "resume")) {
            if (notify_seen++) return -EINVAL;
            if (!strcmp(tok[i], "wake")) flags |= KCLF_F_WAKE;
            continue;
        }
        if (!strcmp(tok[i], "force"))
            flag = KCLF_F_FORCE;
        else if (!strcmp(tok[i], "unload") && !release)
            flag = KCLF_F_UNLOAD;
        else if (!strcmp(tok[i], "keepelf") && !release)
            flag = KCLF_F_KEEPELF;
        else if (!strcmp(tok[i], "borrowstack") && !release)
            flag = KCLF_F_BORROWSTACK;
        else
            return -EINVAL;
        if (flags & flag) return -EINVAL;
        flags |= flag;
    }
    if ((flags & KCLF_F_LINKER) && (flags & KCLF_F_KEEPELF)) return -EINVAL;
    *result = flags;
    return 0;
}

static long kclf_cmd_inject(char *tok[], int ntok, char *out, int outlen, int *off)
{
    u64 pid = 0;
    const char *path;
    int release = !strcmp(tok[0], "release");
    int flags;
    u64 requested_image = 0;
    int i;
    struct kclf_req *r;
    struct task_struct *task;
    struct mm_struct *mm;
    struct pid *pid_ref;
    int rc;

    /* The controller poll path is sufficient only when the pt_regs frame is
     * already known (BTF).  Without BTF the first watched syscall is what
     * teaches kclf_regs_size, so there is no safe return boundary to hijack. */
    if (!kclf_hook_ok && !kclf_regs_size) {
        *off += kclf_scnprintf(out + *off, outlen - *off,
                               "error: no completion observation (watch unavailable, no BTF pt_regs)\n");
        return -EOPNOTSUPP;
    }
    if (kclf_unloading && !release) {
        *off += kclf_scnprintf(out + *off, outlen - *off, "error: module quiescing\n");
        return -ESHUTDOWN;
    }
    if (!kclf_ks.access_process_vm) {
        *off += kclf_scnprintf(out + *off, outlen - *off, "error: user copy primitive unavailable\n");
        return -EOPNOTSUPP;
    }
    if (ntok < 3) {
        *off += kclf_scnprintf(out + *off, outlen - *off, "error: inject,<tid>,<path>[,manual|linker][,force][,wake][,unload][,keepelf] or release,<tid>,<image-id>[,wake]\n");
        return -EINVAL;
    }
    rc = kclf_parse_uint(tok[1], 2147483647U, &pid);
    if (rc || !pid) {
        *off += kclf_scnprintf(out + *off, outlen - *off, "error: bad tid\n");
        return rc ? rc : -EINVAL;
    }
    path = tok[2];
    rc = kclf_parse_flags(tok, ntok, release, &flags);
    if (rc) {
        *off += kclf_scnprintf(out + *off, outlen - *off, "error: unknown, duplicate or conflicting option\n");
        return rc;
    }
    /* 5.8-5.10 use JOBCTL_TASK_WORK; 5.11+ use NOTIFY_SIGNAL. Both execute
     * task_work in target context. Pending signals are not a refusal. */
    if ((flags & KCLF_F_WAKE) && !kclf_wake_supported) return -EOPNOTSUPP;
    if (release) {
        rc = kclf_parse_uint(path, ~0ULL, &requested_image);
        if (rc || !requested_image) return rc ? rc : -EINVAL;
    } else if (path[0] != '/') {
        *off += kclf_scnprintf(out + *off, outlen - *off, "error: path must be absolute\n");
        return -EINVAL;
    }
    if (strlen(path) >= KCLF_PATH_MAX) {
        *off += kclf_scnprintf(out + *off, outlen - *off, "error: path too long\n");
        return -EINVAL;
    }

    for (i = 0; i < KCLF_MAX_REQ; i++) {
        struct kclf_req *q = &kclf_reqs[i];
        if (kclf_state_load(q) != KCLF_IDLE && q->pid == (pid_t)pid &&
            (kclf_worker_busy(q) || !__atomic_load_n(&q->finished, __ATOMIC_ACQUIRE) || q->map_addr ||
             __atomic_load_n(&q->pending, __ATOMIC_ACQUIRE))) {
            *off += kclf_scnprintf(out + *off, outlen - *off, "error: task already has a request\n");
            return -EBUSY;
        }
    }
    r = kclf_slot_alloc();
    if (!r) {
        *off += kclf_scnprintf(out + *off, outlen - *off, "error: no free request slot\n");
        return -EBUSY;
    }

    pid_ref = kclf_ks.find_get_pid((int)pid);
    kclf_rcu_read_lock();
    task = pid_ref ? kclf_ks.pid_task(pid_ref, 0) : 0;
    if (!task) {
        kclf_rcu_read_unlock();
        if (pid_ref) kclf_ks.put_pid(pid_ref);
        *off += kclf_scnprintf(out + *off, outlen - *off, "error: no such task\n");
        kclf_slot_reset(r);
        return -ESRCH;
    }
    mm = kclf_ks.get_task_mm(task);
    if (!mm) {
        kclf_rcu_read_unlock();
        kclf_ks.put_pid(pid_ref);
        *off += kclf_scnprintf(out + *off, outlen - *off, "error: kernel thread\n");
        kclf_slot_reset(r);
        return -EINVAL;
    }
    kclf_slot_reset(r);
    r->id = __atomic_fetch_add(&kclf_next_id, 1, __ATOMIC_SEQ_CST);
    r->pid = (pid_t)pid;
    r->pid_ref = pid_ref;
    r->mm = (u64)mm;
    r->task = (u64)task;
    r->flags = flags;
    r->image_id = requested_image;
    r->stage = KCLF_ST_QUEUE;
    snprintf(r->comm, sizeof(r->comm), "%s", get_task_comm(task));
    strncpy(r->path, path, sizeof(r->path) - 1);
    r->j_queued = kclf_now();
    kclf_state_store(r, KCLF_ARMED);

    /* Queue before notification; never synthesize TIF_SIGPENDING. */
    r->woke = !!(flags & KCLF_F_WAKE);
    if (kclf_worker_available()) {
        /* The worker owns the address-space and credential references while it
         * prepares; the historical immediate mmput_async() would free the mm
         * identity it needs.  They are dropped again before the EL0 phase.
         * Everything task-derived is captured under RCU here; reference
         * release uses mmput_async even if the host holds an outer RCU lock. */
        r->mm_ref = mm;
        if (kclf_ks.get_task_cred) r->cred_ref = kclf_ks.get_task_cred(task);
        if (kclf_ks.get_task_pid) r->owner_pid = kclf_ks.get_task_pid(task, 1 /* PIDTYPE_TGID */);
        if (kclf_ks.task_pid_nr_ns) r->tgid = kclf_ks.task_pid_nr_ns(task, 1 /* PIDTYPE_TGID */, 0);
        kclf_rcu_read_unlock();
        rc = kclf_worker_submit(r);
    } else {
        /* Only the address-space identity is needed; release the temporary
         * reference immediately so a later target exit is not held up. */
        kclf_ks.mmput_async(mm);
        rc = kclf_queue_work(r, task, &r->work_prepare, r->woke ? KCLF_TWA_SIGNAL : KCLF_TWA_RESUME);
        kclf_rcu_read_unlock();
    }
    if (rc) {
        *off += kclf_scnprintf(out + *off, outlen - *off, "error: queue failed %d\n", rc);
        kclf_fail(r, KCLF_FAILED, KCLF_ST_QUEUE, rc, "preparation queue failed");
        __atomic_store_n(&r->finished, 1, __ATOMIC_RELEASE);
        return rc;
    }

    *off += kclf_scnprintf(out + *off, outlen - *off, "queued id=%llu tid=%d comm=%s path=%s mode=%s%s%s prep=%s\n",
                           (unsigned long long)r->id, r->pid, r->comm, r->path,
                           (flags & KCLF_F_FORCE) ? "force" : "safe", (flags & KCLF_F_WAKE) ? ",wake" : "",
                           (flags & KCLF_F_UNLOAD) ? ",unload" : "",
                           kclf_worker_available() ? "worker" : "task");
    return 0;
}

/* Cancel a request that has not started executing in EL0 yet.  A request may be
 * queued for preparation (ARMED) or already prepared while its target thread is
 * still blocked (READY); the latter only needs the pending hijack dropped and
 * the worker asked to reclaim the mappings. */
static long kclf_cancel_request(struct kclf_req *r)
{
    int st = kclf_state_load(r);

    if (st == KCLF_ARMED || st == KCLF_PREPARING) {
        if (!kclf_worker_available()) {
            if (st != KCLF_ARMED || !kclf_cancel_work(r, &r->work_prepare)) return -EBUSY;
            kclf_fail(r, KCLF_CANCELLED, KCLF_ST_QUEUE, -ECANCELED, "cancelled by controller");
            __atomic_store_n(&r->finished, 1, __ATOMIC_RELEASE);
            return 0;
        }
        /* Claim QUEUED before writing state or releasing refs. Once RUNNING,
         * the worker may be publishing READY or queuing a live callback.
         * Return EBUSY so the controller can retry; never overwrite its state. */
        if (st != KCLF_ARMED || kclf_worker_cancel(r)) return -EBUSY;
        kclf_fail(r, KCLF_CANCELLED, KCLF_ST_QUEUE, -ECANCELED, "cancelled by controller");
        __atomic_store_n(&r->finished, 1, __ATOMIC_RELEASE);
        return 0;
    }
    if (st == KCLF_READY && kclf_worker_available()) {
        if (kclf_worker_busy(r)) return -EBUSY;
        if (!kclf_cancel_work(r, &r->work_hijack)) return -EBUSY;
        kclf_fail(r, KCLF_CANCELLED, KCLF_ST_HIJACK, -ECANCELED, "cancelled before execution");
        __atomic_store_n(&r->worker_phase, KCLF_WPHASE_ROLLBACK, __ATOMIC_RELEASE);
        if (kclf_worker_task) kclf_ks.wake_up_process(kclf_worker_task);
        return 0;
    }
    return -EBUSY;
}

static long kclf_cmd_cancel(char *tok[], int ntok, char *out, int outlen, int *off)
{
    u64 idx;
    struct kclf_req *r;
    long rc;

    if (ntok != 2 || kclf_parse_uint(tok[1], KCLF_MAX_REQ - 1, &idx)) return -EINVAL;
    r = &kclf_reqs[idx];
    rc = kclf_cancel_request(r);
    if (rc) {
        *off += kclf_scnprintf(out + *off, outlen - *off, "error: work already running or not armed\n");
        return -EBUSY;
    }
    *off += kclf_scnprintf(out + *off, outlen - *off, "cancelled #%u id=%llu\n", (unsigned)idx,
                           (unsigned long long)r->id);
    return 0;
}

static long kclf_cmd_status(char *out, int outlen, int *off)
{
    int i, n = 0;

    for (i = 0; i < KCLF_MAX_REQ; i++) {
        struct kclf_req *r = &kclf_reqs[i];
        if (kclf_state_load(r) == KCLF_IDLE) continue;
        kclf_status_line(out, outlen, off, r);
        n++;
    }
    if (!n) *off += kclf_scnprintf(out + *off, outlen - *off, "no requests\n");
    *off += kclf_scnprintf(out + *off, outlen - *off, "watch=%s installed=%d/%d loading=%d page=%d\n",
                           kclf_hook_ok ? "on" : "off", kclf_watch_installed_num, kclf_watch_pool_num,
                           kclf_loading_num, kclf_page_size);
    /* Render before queuing this command's poll. A sleeping RUNNING thread
     * cannot consume that work yet; queuing it first hides its stable mapping
     * diagnostics behind pending=1 on the very first status read. Existing
     * in-flight work still takes the conservative pending-only path above. */
    kclf_poll_running();
    return 0;
}

static long kclf_cmd_reap(char *out, int outlen, int *off)
{
    int i;

    kclf_poll_running();
    for (i = 0; i < KCLF_MAX_REQ; i++) {
        struct kclf_req *r = &kclf_reqs[i];
        struct task_struct *task;
        int alive;
        if (kclf_worker_busy(r) || kclf_state_load(r) == KCLF_IDLE ||
            __atomic_load_n(&r->pending, __ATOMIC_ACQUIRE) || r->completing)
            continue;
        kclf_rcu_read_lock();
        task = r->pid_ref ? kclf_ks.pid_task(r->pid_ref, 0) : 0;
        alive = kclf_task_alive(task, r);
        kclf_rcu_read_unlock();
        if (!alive && !__atomic_load_n(&r->finished, __ATOMIC_ACQUIRE)) {
            if (__atomic_load_n(&r->pending, __ATOMIC_ACQUIRE) || r->completing) continue;
            if (kclf_state_load(r) == KCLF_RUNNING) __atomic_sub_fetch(&kclf_loading_num, 1, __ATOMIC_SEQ_CST);
            kclf_fail(r, KCLF_FAILED, r->stage, -ESRCH, "target exited or exec'd");
            kclf_manual_abandon(r);
            if (r->map_addr) {
                *off += kclf_scnprintf(out + *off, outlen - *off,
                                       "orphaned map #%d %llx+%llu (released with old mm, not unmapped here)\n", i,
                                       (unsigned long long)r->map_addr, (unsigned long long)r->map_len);
                r->map_addr = r->map_len = 0;
            }
            __atomic_store_n(&r->finished, 1, __ATOMIC_RELEASE);
        }
        if (kclf_slot_reclaimable(r)) {
            kclf_slot_reset(r);
            *off += kclf_scnprintf(out + *off, outlen - *off, "reclaimed #%d\n", i);
        } else if (r->map_addr) {
            *off += kclf_scnprintf(out + *off, outlen - *off, "cleanup incomplete #%d\n", i);
        }
    }
    kclf_manual_reap();
    return 0;
}

static int kclf_has_work(void)
{
    int i;
    for (i = 0; i < KCLF_MAX_REQ; i++) {
        struct kclf_req *r = &kclf_reqs[i];
        if (kclf_worker_busy(r)) return 1;
        if (kclf_state_load(r) != KCLF_IDLE && !kclf_slot_reclaimable(r)) return 1;
    }
    return kclf_manual_busy();
}

static long kclf_cmd_quiesce(char *out, int outlen, int *off)
{
    int i, busy;
    __atomic_store_n(&kclf_unloading, 1, __ATOMIC_RELEASE);
    for (i = 0; i < KCLF_MAX_REQ; i++) {
        struct kclf_req *r = &kclf_reqs[i];
        if ((r->flags & KCLF_F_RELEASE)) continue;
        if (kclf_state_load(r) != KCLF_ARMED && kclf_state_load(r) != KCLF_READY) continue;
        /* A detached callback or an active worker retains ownership on EBUSY.
         * Its own quiesce check will stop it at the next safe boundary. */
        (void)kclf_cancel_request(r);
    }
    kclf_poll_running();
    kclf_manual_reap();
    busy = kclf_has_work();
    *off += kclf_scnprintf(out + *off, outlen - *off, "quiesce=%s; new requests disabled\n",
                           busy ? "busy (wait/reap, DO NOT unload)" : "idle");
    return busy ? -EBUSY : 0;
}

static long kclf_cmd_sym(char *out, int outlen, int *off)
{
    static const char *const names[] = {
        "__copy_from_user",
        "copy_from_user",
        "fault_in_pages_readable",
        "access_process_vm",
        "_copy_from_user",
        "__arch_copy_from_user",
        "__arch_copy_to_user",
        "_copy_to_user",
        "copy_from_user_nofault",
        "task_work_add",
        "task_work_cancel",
        "task_work_cancel_func",
        "find_task_by_vpid",
        "vm_mmap",
        "vm_munmap",
        "find_vma",
        "find_vma_prev",
        "shmem_file_setup",
        "kernel_write",
        "filp_open",
        "kernel_read",
        "fput",
        "get_task_mm",
        "mmput",
        "__rcu_read_lock",
        "__rcu_read_unlock",
        "ktime_get",
        "msleep",
        "init_mm",
        "init_task",
        "page_offset_base",
    };
    unsigned int i;

    *off += kclf_scnprintf(out + *off, outlen - *off, "user_io=access_process_vm nofault=%llx\n",
                           (unsigned long long)kclf_ks.copy_from_user_nofault);
    for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        unsigned long a = kclf_lookup(names[i]);
        *off += kclf_scnprintf(out + *off, outlen - *off, "%-24s %llx\n", names[i], (unsigned long long)a);
    }
    *off += kclf_scnprintf(out + *off, outlen - *off, "mm_off=%d stack_off=%d pid_off=%d tsize=%d\n", kclf_mm_off,
                           stack_in_task_offset, task_struct_offset.pid_offset, thread_size);
    return 0;
}

/*
 * The ctl0 channel reaches the module as a single string; controllers may
 * quote it or not, so the grammar is separator tolerant:
 *
 *   inject,<tid>,<path>[,force][,wake][,unload]
 *   inject <tid> <path> [force] [wake] [unload]
 */
#define KCLF_MAX_TOK 8

static int kclf_tokenize(const char *args, char *buf, int buflen, char *tok[], int maxtok)
{
    int n = 0;
    int len = 0;

    if (!args || !buf || buflen <= 0 || !tok || maxtok <= 0) return -EINVAL;
    while (len < buflen - 1 && args[len]) {
        char c = args[len];
        buf[len] = (c == ',' || c == '\t' || c == '\n' || c == '\r') ? ' ' : c;
        if ((unsigned char)buf[len] < ' ' || (unsigned char)buf[len] == 0x7f) return -EINVAL;
        len++;
    }
    buf[len] = 0;
    if (args[len]) return -E2BIG;

    for (int i = 0; i < len;) {
        while (buf[i] == ' ')
            buf[i++] = 0;
        if (!buf[i]) break;
        if (n == maxtok) return -E2BIG;
        tok[n++] = buf + i;
        while (buf[i] && buf[i] != ' ')
            i++;
    }
    return n;
}

static void kclf_usage(char *out, int outlen, int *off)
{
    *off += kclf_scnprintf(out + *off, outlen - *off,
                           "kclf " KCLF_VER " - no-ptrace library loading\n"
                           "  probe                      runtime compatibility diagnostics\n"
                           "  inject,<tid>,<path>[,manual|linker][,force][,wake][,unload][,keepelf][,borrowstack]\n"
                           "  images[,cursor]            list resident manual images (paged)\n"
                           "  release,<tid>,<image-id>[,wake][,force]   release one manual reference\n"
                           "  status                     request table\n"
                           "  cancel,<slot>              cancel a queued request\n"
                           "  reap                       reclaim finished slots / dead targets\n"
                           "  quiesce                    stop accepting loads; check drain before unload\n"
                           "  sym                        kernel symbol resolution dump\n"
                           "  help                       this text\n");
}

static long kclf_ctl0(const char *args, char *__user out_msg, int outlen)
{
    char out[1024];
    char argv_buf[512];
    char *tok[KCLF_MAX_TOK];
    int ntok = 0;
    int off = 0;
    long rc = 0;

    if (!args) return -EINVAL;
    if (__atomic_exchange_n(&kclf_control_busy, 1, __ATOMIC_ACQUIRE)) return -EBUSY;
    out[0] = 0;
    ntok = kclf_tokenize(args, argv_buf, sizeof(argv_buf), tok, KCLF_MAX_TOK);

    if (ntok < 0) {
        rc = ntok;
        off = kclf_scnprintf(out, sizeof(out), "error: invalid command, too long or too many tokens\n");
    } else if (!ntok) {
        kclf_usage(out, sizeof(out), &off);
    } else if (ntok != 1 && strcmp(tok[0], "inject") && strcmp(tok[0], "release") && strcmp(tok[0], "cancel") && strcmp(tok[0], "images")) {
        rc = -EINVAL;
        off = kclf_scnprintf(out, sizeof(out), "error: unexpected arguments\n");
    } else if (!strcmp(tok[0], "probe")) {
        int n = kclf_exec_probe(out, sizeof(out) - 64);
        if (n > 0) off = n;
        off += kclf_scnprintf(out + off, sizeof(out) - off,
                              "completion=el0 watch=%s installed=%d/%d syscall_wrapper=%d tokens=%llu\n",
                              kclf_hook_ok ? "on" : "off", kclf_watch_installed_num, kclf_watch_pool_num,
                              has_syscall_wrapper, (unsigned long long)kclf_token_hits);
    } else if (!strcmp(tok[0], "inject") || !strcmp(tok[0], "release")) {
        rc = kclf_cmd_inject(tok, ntok, out, sizeof(out), &off);
    } else if (!strcmp(tok[0], "images")) {
        u64 cursor = 0;
        if (ntok > 2) rc = -EINVAL;
        if (ntok == 2) rc = kclf_parse_uint(tok[1], KCLF_MAX_IMAGES - 1, &cursor);
        if (!rc) {
            kclf_manual_reap();
            off = kclf_manual_status(out, sizeof(out), (unsigned)cursor);
        }
    } else if (!strcmp(tok[0], "quiesce")) {
        rc = kclf_cmd_quiesce(out, sizeof(out), &off);
    } else if (!strcmp(tok[0], "status")) {
        rc = kclf_cmd_status(out, sizeof(out), &off);
    } else if (!strcmp(tok[0], "cancel")) {
        rc = kclf_cmd_cancel(tok, ntok, out, sizeof(out), &off);
    } else if (!strcmp(tok[0], "reap")) {
        rc = kclf_cmd_reap(out, sizeof(out), &off);
    } else if (!strcmp(tok[0], "sym")) {
        rc = kclf_cmd_sym(out, sizeof(out), &off);
    } else {
        kclf_usage(out, sizeof(out), &off);
        if (strcmp(tok[0], "help")) rc = -EINVAL;
    }

    if (rc && !off) off = kclf_scnprintf(out, sizeof(out), "error: rc=%ld\n", rc);
    if (out_msg && outlen > 0) {
        if (off > outlen - 1) off = outlen - 1;
        if (off < 0) off = 0;
        out[off] = 0;
        if (compat_copy_to_user(out_msg, out, off + 1) != off + 1) rc = -EFAULT;
    }
    __atomic_store_n(&kclf_control_busy, 0, __ATOMIC_RELEASE);
    return rc;
}

/* ------------------------------------------------------------------ */
/* lifecycle                                                            */
/* ------------------------------------------------------------------ */

/* No hooks or asynchronous work here. The embedded overlay invokes this
 * before installing its own hooks, so missing loader facilities cannot make
 * module_init fail after publishing module callbacks to the running kernel. */
static int kclf_preflight(void)
{
    int rc;

    if (kclf_preflight_done) return 0;
    for (rc = 0; rc < KCLF_MAX_REQ; rc++)
        kclf_slot_reset(&kclf_reqs[rc]);
    kclf_page_size = kclf_detect_page_size();
    if (!kclf_page_size || (kclf_page_size & (kclf_page_size - 1))) {
        logke("kclf: bad page size %d\n", kclf_page_size);
        return -EINVAL;
    }
    if (stack_in_task_offset <= 0 || !thread_size) {
        logke("kclf: task layout unknown stack=%d tsize=%d\n", stack_in_task_offset, thread_size);
        return -EINVAL;
    }

    rc = kclf_sym_lookup_all();
    if (rc) return rc;

    rc = kclf_compat_init();
    if (rc) return rc;
    rc = kclf_exec_init();
    if (rc) return rc;
    kclf_preflight_done = 1;
    return 0;
}

static long kclf_init(const char *args, const char *event, void *reserved)
{
    int rc;

    (void)args;
    (void)event;
    (void)reserved;
    rc = kclf_preflight();
    if (rc) return rc;

    /* Preparation outside the borrowed thread is what keeps a protected
     * target's per-thread /proc accounting clean; a kernel without the kthread
     * helpers still loads, using the historical target-thread preparation. */
    rc = kclf_worker_init();
    if (rc) {
        logkw("kclf: preparation worker unavailable (%d); preparing in the target thread\n", rc);
        rc = 0;
    }

    rc = kclf_hook_install();
    if (rc) {
        /* Keep the module loaded so the failure is inspectable.  The controller
         * poll path can still finish requests on kernels where BTF already
         * describes pt_regs; without BTF there is no safe hijack boundary. */
        logkw("kclf: watched-syscall completion unavailable (%d); controller poll only\n", rc);
    }

    kclf_ready = 1;
    return 0;
}

/* Module text is only safe to release when no callback can enter it and no
 * trampoline is still executing. A leftover transient mapping (no callback)
 * is a leak, not a use-after-free. */
static int kclf_exit_unsafe(void)
{
    int i;
    for (i = 0; i < KCLF_MAX_REQ; i++) {
        struct kclf_req *r = &kclf_reqs[i];
        int st = kclf_state_load(r);
        if (kclf_worker_busy(r)) return 1;
        if (st == KCLF_IDLE) continue;
        if (st == KCLF_RUNNING || st == KCLF_PREPARING || st == KCLF_READY) return 1;
        if (r->busy || r->completing || __atomic_load_n(&r->pending, __ATOMIC_ACQUIRE)) return 1;
    }
    return 0;
}

static long kclf_exit(void *reserved)
{
    int i, tries, unsafe;

    (void)reserved;
    /* The stock KernelPatch loader frees the module even if this callback
     * returns an error, so the controller MUST obtain quiesce=idle first.
     * What we can do here is cancel queued work and wait a bounded time for
     * in-flight callbacks. The syscall hooks are removed unconditionally: on a
     * stock host the alternative is a global syscall hook pointing at freed
     * module text. A task_work callback that is still queued cannot be fixed
     * from here; quiesce/drain is the only safe path. */
    kclf_unloading = 1;
    /* Stop the preparation worker first: it executes module text and must not
     * be able to enter it after this point.  kthread_stop() waits for the
     * current preparation iteration to finish. */
    kclf_worker_shutdown();
    for (i = 0; i < KCLF_MAX_REQ; i++) {
        struct kclf_req *r = &kclf_reqs[i];
        if (kclf_state_load(r) == KCLF_ARMED && kclf_cancel_work(r, &r->work_prepare)) {
            kclf_fail(r, KCLF_CANCELLED, KCLF_ST_QUEUE, -ECANCELED, "module unload");
            __atomic_store_n(&r->finished, 1, __ATOMIC_RELEASE);
        }
    }
    for (tries = 0; tries < 200 && kclf_exit_unsafe(); tries++) {
        if (!kclf_ks.msleep) break;
        kclf_ks.msleep(10);
    }
    unsafe = __atomic_load_n(&kclf_control_busy, __ATOMIC_ACQUIRE) || kclf_exit_unsafe();
    kclf_hook_remove();
    if (unsafe) {
        logke("kclf: unload with live callbacks; hook removed, but stock KP frees module text. "
              "Quiesce and drain before unload.\n");
        return -EBUSY;
    }
    for (i = 0; i < KCLF_MAX_REQ; i++)
        kclf_slot_reset(&kclf_reqs[i]);
    i = kclf_manual_shutdown();
    kclf_ready = 0;
    if (i) logke("kclf: forced unload orphaned %d manual images; target process exit required\n", i);
    return i ? -EBUSY : 0;
}

#ifdef UROV_KCLF_EMBEDDED
#include "embedded.h"
int urov_kclf_preflight(void) { return kclf_preflight(); }
const char *urov_kclf_label(void) { return KCLF_NAME "-" KCLF_VER; }
long urov_kclf_init(void) { return kclf_init(0, 0, 0); }
long urov_kclf_control(const char *args, char *out, int len) { return kclf_ctl0(args, out, len); }
long urov_kclf_exit(void) { return kclf_exit(0); }
#else
KPM_INIT(kclf_init);
KPM_CTL0(kclf_ctl0);
KPM_EXIT(kclf_exit);
#endif
