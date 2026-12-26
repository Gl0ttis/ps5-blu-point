#include "emu.h"

// Runtime offsets
ScenetOffsets OFF = {};
LkOffsets     LK_OFF = {};
SysctlSim     g_sysctl_sim = {};

// Core emulator state
uint8_t  *g_base = nullptr;
size_t    g_mapped_size = 0;
uint64_t  g_heap_ptr = 0;
int       g_verbose = 0;
uint64_t  g_rtmsg2_ret_rva = 0;

// Kernel mapping
size_t    g_kernel_mapped_size = 0;
uint64_t  g_kernel_elf_base = 0;
uint64_t  g_kernel_orig_base = 0;
uint32_t  g_sysctl_root_head_rva = 0;

// SPRX segment info
uint8_t  *g_raw = nullptr;
uint64_t  g_code_end = 0;
uint64_t  g_relro_start = 0;
uint64_t  g_relro_end = 0;
uint64_t  g_bss_end = 0;

// Captures
Capture g_captures[MAX_CAPTURES] = {};
int g_capture_count = 0;

// Crash recovery
sigjmp_buf g_crash_jmp;
volatile int g_crashed = 0;

// Phase 4 syscall interception
LkBreakpoint g_lk_bp[MAX_LK_BP] = {};
int g_lk_bp_count = 0;
int g_phase4_calls = 0;
int g_phase4_next_fd = 100;
uint64_t g_sim_kernel_base = 0;

// Error injection
FaultConfig g_fault = {};
int g_clobber_r8 = 0;
uint64_t g_last_r8 = 0;
int g_last_sysno = 0;

uint64_t g_syscall_addrs[MAX_SYSCALL_PATCHES] = {};
int g_syscall_patch_count = 0;

// PLT/GOT
PltEntry g_plt_map[MAX_PLT] = {};
int g_plt_count = 0;

// Pool
uint64_t g_pool_addr = 0;
uint64_t g_pool_chunk0 = 0;

// ROP phase tracking
int g_rop_phase = 0;
int g_rop_call_count = 0;

// TCP helper
int g_live_tcp = 0;
int g_tcp_listen_fd = -1;
int g_tcp_client_fd = -1;
uint64_t g_stack_canary = 0xDEADBEEFCAFEF00DULL;

// Simulated creds for native kernel calls
char g_sim_td[0x600] = {};
char g_sim_ucred[0x40] = {};
char g_sim_prison[0x100] = {};

// Sysctl stubs
int32_t g_sysctl_out_value = 0;
int32_t g_sysctl_in_value = 0;

