#pragma once
/*
 * PS5 libSceNet Process Emulator
 *
 * Maps real PS5 SPRXes and kernel data at fixed addresses,
 * runs native x86-64 code with PLT/GOT stubs and kernel
 * function entry-point patching.
 *
 * Build: make -C emu
 * Run:   python3 tools/run_emu.py <fw> [-v]
 */

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cstdint>
#include <cstdarg>
#include <csignal>
#include <csetjmp>
#include <cerrno>
#include <ctime>
#include <sys/mman.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <unistd.h>
#include <elf.h>
#include <pthread.h>
#include <arpa/inet.h>
#include <ucontext.h>

// ── Memory layout ──────────────────────────────────────────────
constexpr uint64_t N_BASE      = 0x800000000ULL;  // libSceNet
constexpr uint64_t LC_BASE     = 0x900000000ULL;  // libSceLibcInternal
constexpr uint64_t LK_BASE     = 0xA00000000ULL;  // libkernel_sys
constexpr uint64_t HEAP_BASE   = 0x300000000ULL;
constexpr uint64_t HEAP_SIZE   = 0x4000000;
constexpr uint64_t KERNEL_BASE = 0xB00000000ULL;
constexpr uint64_t KERNEL_MAX  = 0x10000000;      // 256MB

// ── Runtime offsets (from offsets.py via CLI) ──────────────────
struct ScenetOffsets {
    uint32_t buf_recv, data_start, timer_mgr, session_head;
    uint32_t build_request, sendnotif, got_memset, got_close;
    uint32_t dispatcher, pool_start, pool_end;
    uint32_t plt_memcpy, plt_socketex, plt_bind, plt_listen, plt_accept;
    uint32_t plt_ioctl, plt_read, plt_usleep;
    uint32_t plt_pthread_create, plt_pthread_join, plt_pthread_mutex_unlock;
    uint32_t signal_eventloop, thread_exit, sync_signal, sync_obj_direct;
};

struct LkOffsets {
    uint32_t socket, write, read, close, pipe2, getpid;
    uint32_t mmap, recvfrom, sendmsg, setsockopt, connect;
    uint32_t sysctlbyname, kernel_dlsym, clean_syscall;
};

struct SysctlSim {
    uint32_t kindByte3_rva;
    uint32_t deadSink_rva;
    uint32_t arg1Value_rva;
    uint32_t oid_a_rva;
    uint32_t handler_rva;
    uint32_t real_handler_rva;
    uint32_t securelevel_gt_rva;
    uint32_t writable_kind;
    uint32_t node_mutex_rva;
    int      cancel_count;
};

// ── Global state ──────────────────────────────────────────────
extern ScenetOffsets OFF;
extern LkOffsets     LK_OFF;
extern SysctlSim     g_sysctl_sim;

extern uint8_t  *g_base;           // libSceNet mapping
extern size_t    g_mapped_size;
extern uint64_t  g_heap_ptr;
extern int       g_verbose;
extern uint64_t  g_rtmsg2_ret_rva;

// Kernel mapping
extern size_t    g_kernel_mapped_size;
extern uint64_t  g_kernel_elf_base;
extern uint64_t  g_kernel_orig_base;
extern uint32_t  g_sysctl_root_head_rva;

// SPRX segment info
extern uint8_t  *g_raw;
extern uint64_t  g_code_end;
extern uint64_t  g_relro_start, g_relro_end;
extern uint64_t  g_bss_end;

// Captures
constexpr int MAX_CAPTURES = 16;
struct Capture { uint8_t data[2048]; size_t len; };
extern Capture g_captures[MAX_CAPTURES];
extern int g_capture_count;

// Crash recovery
extern sigjmp_buf g_crash_jmp;
extern volatile int g_crashed;

// Phase 4 syscall interception
constexpr int MAX_LK_BP = 8;
extern struct LkBreakpoint {
    uint64_t addr;
    const char *name;
    uint8_t orig_byte;
} g_lk_bp[MAX_LK_BP];
extern int g_lk_bp_count;
extern int g_phase4_calls;
extern int g_phase4_next_fd;
extern uint64_t g_sim_kernel_base;

// Error injection
extern struct FaultConfig {
    int sysno, call_nr, count;
    int fired;
} g_fault;
extern int g_clobber_r8;
extern uint64_t g_last_r8;
extern int g_last_sysno;

constexpr int MAX_SYSCALL_PATCHES = 512;
extern uint64_t g_syscall_addrs[MAX_SYSCALL_PATCHES];
extern int g_syscall_patch_count;

// PS5 syscall numbers
constexpr int PS5_SYS_READ       = 3;
constexpr int PS5_SYS_WRITE      = 4;
constexpr int PS5_SYS_CLOSE      = 6;
constexpr int PS5_SYS_GETPID     = 20;
constexpr int PS5_SYS_RECVFROM   = 30;
constexpr int PS5_SYS_RECVFROM_RAW = 29;
constexpr int PS5_SYS_SENDMSG    = 28;
constexpr int PS5_SYS_SOCKET     = 97;
constexpr int PS5_SYS_CONNECT    = 98;
constexpr int PS5_SYS_SETSOCKOPT = 105;
constexpr int PS5_SYS_SOCKETPAIR = 135;
constexpr int PS5_SYS_SYSCTL     = 202;
constexpr int PS5_SYS_SYSCTLBYNAME = 570;
constexpr int PS5_SYS_MMAP       = 477;
constexpr int PS5_SYS_JITSHM     = 533;
constexpr int PS5_SYS_AIO_POLL   = 664;
constexpr int PS5_SYS_AIO_CANCEL = 666;
constexpr int PS5_SYS_AIO_CMD    = 669;
constexpr int PS5_SYS_PIPE2      = 687;

// PLT/GOT
constexpr int MAX_PLT = 256;
extern struct PltEntry { uint32_t plt; uint32_t got; } g_plt_map[MAX_PLT];
extern int g_plt_count;

// Pool
extern uint64_t g_pool_addr, g_pool_chunk0;

// ROP phase tracking
extern int g_rop_phase, g_rop_call_count;

// TCP helper
extern int g_live_tcp;
extern int g_tcp_listen_fd, g_tcp_client_fd;
extern uint64_t g_stack_canary;

// Simulated creds for native kernel calls
extern char g_sim_td[0x600];
extern char g_sim_ucred[0x40];
extern char g_sim_prison[0x100];

// ── loader.cpp ────────────────────────────────────────────────
int  load_kernel_data(const char *fw_dir);
int  apply_kernel_protections(const char *fw_dir);
int  load_sprx_at(const char *path, uint64_t base, size_t *out_size);
int  load_sprx(const char *path);

// ── kernel.cpp ────────────────────────────────────────────────
int  build_sysctl_tree(uint64_t known_oid_va);
void setup_sim_cred(int securelevel);
void install_kern_stub();
void patch_kern_trampoline(uint32_t rva, void *host_fn);
int  nop_far_calls(uint32_t func_rva, int scan_len);
int  call_kernel_sysctl_handler(uint32_t handler_rva, uint32_t oid_rva,
                                 uint32_t arg1_rva, uint64_t arg2_val, int is_write);
void *kernel_at(uint64_t rva);
uint32_t kernel_read32(uint64_t rva);
uint64_t kernel_read64(uint64_t rva);
const char *kernel_string(uint64_t rva);
uint8_t *koid_at(uint32_t rva);
uint32_t koid_read32(uint32_t rva);
void *host_kernel_malloc(uint64_t size, void *type, int flags);
void  host_kernel_free(void *ptr, void *type);
void  patch_kern_kprintf(uint32_t rva);
int   disable_kernel_cfi();
int   disable_inline_cfi(uint32_t func_rva, int scan_len);

// sysctl_req layout for native calls
struct SimSysctlReq {
    void *td;
    char _pad[0x20];
    void *(*old_func)(void *req, void *data, int len);
    void *newp;
    uint64_t newlen;
    char _pad2[8];
    void *(*new_func)(void *req, void *data, int len);
};
extern int32_t g_sysctl_out_value;
extern int32_t g_sysctl_in_value;
void *stub_sysctl_out(void *req, void *data, int len);
void *stub_sysctl_in(void *req, void *data, int len);

// Native traverse state (set during kernel setup in main.cpp)
extern uint32_t g_traverse_rva;
extern int      g_traverse_4arg;

// High-level native sysctl operations
// Returns 0 on success, writes result to *out_value.
// is_write: 0=read, 1=write (write_value used).
int native_sysctlbyname(const char *name, int32_t *out_value,
                         int is_write, int32_t write_value);

// ── plt.cpp ───────────────────────────────────────────────────
void scan_plt();
uint32_t got_for_plt(uint32_t plt_addr);
void patch_got_auto();
void patch_got_live_tcp();
void patch_got_restore_stubs();
int  parse_offset(const char *arg);

// ── syscall.cpp ───────────────────────────────────────────────
void lk_bp_install_at(uint64_t addr, const char *name);
void lk_phase4_install();
void lk_phase4_restore();
void phase4_sigill_handler(int sig, siginfo_t *si, void *ctx);
void phase4_sigtrap_handler(int sig, siginfo_t *si, void *ctx);
void crash_handler(int sig, siginfo_t *si, void *ctx);

// ── sim.cpp ───────────────────────────────────────────────────
void init_pool();
void reset_pool();
uint32_t find_freechunk();
uint32_t find_timer_tick();

// ── stubs (PLT replacement functions) ─────────────────────────
uint64_t stub_unknown();
int  stub_sendto(int fd, void *buf, size_t len, int flags,
                  struct sockaddr *dest, socklen_t destlen);
int  stub_get_time(uint64_t *out);
uint64_t stub_get_time_ret();
int  stub_mutex_lock(void *m);
int  stub_mutex_unlock(void *m);
int  stub_condvar_wait(void *cv, void *m);
int  stub_condvar_timedwait(void *cv, void *m, int t);
uint64_t stub_stack_canary();
int  stub_klog_printf(const char *fmt, ...);
int64_t stub_real_socketex(int name, int domain, int type, int protocol, int unk);
int64_t stub_real_bind(int fd, struct sockaddr *addr, socklen_t len);
int64_t stub_real_listen(int fd, int backlog);
int64_t stub_real_accept(int fd, struct sockaddr *addr, socklen_t *len);
int64_t stub_real_read(int fd, void *buf, size_t len);
int64_t stub_real_ioctl(int fd, unsigned long req, void *arg);
int64_t stub_real_usleep(uint64_t us);
void _tcp_send_all(int fd, const uint8_t *buf, size_t len);

struct TcpHelperArgs {
    uint16_t port;
    uint8_t *kaslr;       size_t kaslr_len;
    uint8_t *bootstrap;   size_t bootstrap_len;
    uint8_t *stage_done;  size_t stage_done_len;
    uint64_t rtmsg2_ret_rva;
};
void *tcp_helper_thread(void *arg);

// ── sim.cpp ───────────────────────────────────────────────────
size_t build_exploit_reply(uint8_t *pkt, size_t max_len, uint32_t timer_mgr_off);

struct KernCallArgs {
    void *fn;
    void *arg0; int *mib; int miblen; void *req;
    volatile int rv;
    volatile int done;
    volatile int crashed;
    volatile uint64_t fault_addr;
};
void  kern_call_sighandler(int sig, siginfo_t *si, void *ctx);
void *kern_call_thread(void *arg);
