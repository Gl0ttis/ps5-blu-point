#include "emu.h"

static uint32_t g_stub_rva = 0;
uint32_t g_keep_call_target = 0;
static uint64_t g_kern_heap_ptr = 0;

// ── Sysctl OID tree builder ───────────────────────────────────

int build_sysctl_tree(uint64_t known_oid_va) {
    if (!g_kernel_mapped_size || !g_kernel_elf_base) return 0;

    uint64_t *best_start = NULL;
    int best_count = 0;
    uint8_t *km = (uint8_t *)KERNEL_BASE;

    if (known_oid_va) {
        uint64_t oid_a_va = known_oid_va;
        uint32_t check_rva = 0x2479778;
        if (check_rva + 8 < g_kernel_mapped_size) {
            uint64_t chk = *(uint64_t *)(km + check_rva);
            fprintf(stderr, "  [KERNEL] data at RVA 0x%x = 0x%lx (looking for 0x%lx)\n",
                    check_rva, chk, oid_a_va);
        }
        for (size_t off = 0; off + 8 < g_kernel_mapped_size; off += 8) {
            if (*(uint64_t *)(km + off) != oid_a_va) continue;
            size_t start = off;
            while (start >= 8) {
                uint64_t prev = *(uint64_t *)(km + start - 8);
                if (prev <= g_kernel_elf_base || prev >= g_kernel_elf_base + g_kernel_mapped_size)
                    break;
                start -= 8;
            }
            size_t end = off + 8;
            while (end + 8 < g_kernel_mapped_size) {
                uint64_t next = *(uint64_t *)(km + end);
                if (next <= g_kernel_elf_base || next >= g_kernel_elf_base + g_kernel_mapped_size)
                    break;
                end += 8;
            }
            int count = (int)((end - start) / 8);
            fprintf(stderr, "  [KERNEL] OID-A anchored array: %d entries at RVA 0x%lx\n",
                    count, (unsigned long)(start));
            if (count > best_count) {
                best_count = count;
                best_start = (uint64_t *)(km + start);
            }
        }
    }

    if (best_count < 10)
    for (size_t off = 0; off + 8 < g_kernel_mapped_size; off += 8) {
        uint64_t val = *(uint64_t *)(km + off);
        if (val <= g_kernel_elf_base || val >= g_kernel_elf_base + g_kernel_mapped_size)
            continue;
        int count = 0;
        for (int j = 0; j < 8000; j++) {
            if (off + (j+1) * 8 >= g_kernel_mapped_size) break;
            uint64_t v = *(uint64_t *)(km + off + j * 8);
            if (v <= g_kernel_elf_base || v >= g_kernel_elf_base + g_kernel_mapped_size)
                break;
            uint32_t rva = (uint32_t)(v - g_kernel_elf_base);
            if (rva + 0x20 >= g_kernel_mapped_size) break;
            uint32_t kind = *(uint32_t *)(km + rva + 0x1C);
            int ctype = kind & 0xf;
            if (ctype < 1 || ctype > 15) break;
            count++;
        }
        if (count > best_count) {
            best_count = count;
            best_start = (uint64_t *)(km + off);
        }
        if (count > 10) off += count * 8 - 8;
    }

    if (best_count < 10) {
        fprintf(stderr, "  [KERNEL] sysctl linker set: not found (best=%d)\n", best_count);
        return 0;
    }
    uint32_t set_rva = (uint32_t)((uint8_t *)best_start - km);
    fprintf(stderr, "  [KERNEL] sysctl linker set: %d OIDs at RVA 0x%x\n",
            best_count, set_rva);

    // Step 2: Group OIDs by parent pointer
    struct oid_entry { uint64_t oid_va; uint32_t oid_rva; uint64_t parent_va; int32_t number; };
    oid_entry *entries = (oid_entry *)calloc(best_count, sizeof(oid_entry));
    int valid_count = 0;
    for (int i = 0; i < best_count; i++) {
        uint64_t oid_va = best_start[i];
        uint32_t rva = (uint32_t)(oid_va - g_kernel_elf_base);
        if (rva + 0x40 >= g_kernel_mapped_size) continue;
        uint32_t kind = *(uint32_t *)(km + rva + 0x1C);
        int ctype = kind & 0xf;
        if (ctype < 1 || ctype > 15) continue;
        uint64_t parent = *(uint64_t *)(km + rva + 0x08);
        if (parent <= g_kernel_elf_base) continue;
        entries[valid_count].oid_va = oid_va;
        entries[valid_count].oid_rva = rva;
        entries[valid_count].parent_va = parent;
        entries[valid_count].number = *(int32_t *)(km + rva + 0x18);
        valid_count++;
    }
    best_count = valid_count;

    // Step 3: For each parent group, sort by number and chain oid_link (+0x10)
    int linked = 0;
    for (int i = 0; i < best_count; i++) {
        if (entries[i].parent_va == 0) continue;
        uint64_t parent = entries[i].parent_va;

        int children[256];
        int nchildren = 0;
        for (int j = i; j < best_count && nchildren < 256; j++) {
            if (entries[j].parent_va == parent) {
                children[nchildren++] = j;
            }
        }
        if (nchildren == 0) continue;

        for (int a = 1; a < nchildren; a++) {
            int key = children[a];
            int b = a - 1;
            while (b >= 0 && entries[children[b]].number > entries[key].number) {
                children[b+1] = children[b];
                b--;
            }
            children[b+1] = key;
        }

        int auto_num = 0x80000100;
        for (int c = 0; c < nchildren; c++) {
            uint32_t rva = entries[children[c]].oid_rva;
            int32_t num = *(int32_t *)(km + rva + 0x18);
            if (num == -1) {
                *(int32_t *)(km + rva + 0x18) = auto_num++;
            }
        }

        for (int c = 0; c < nchildren - 1; c++) {
            uint32_t rva = entries[children[c]].oid_rva;
            uint64_t next_va = entries[children[c+1]].oid_va;
            *(uint64_t *)(km + rva + 0x10) = next_va;
        }
        *(uint64_t *)(km + entries[children[nchildren-1]].oid_rva + 0x10) = 0;

        uint32_t parent_rva = (uint32_t)(parent - g_kernel_elf_base);
        if (parent_rva < g_kernel_mapped_size) {
            *(uint64_t *)(km + parent_rva) = entries[children[0]].oid_va;
        }

        for (int c = 0; c < nchildren; c++)
            entries[children[c]].parent_va = 0;
        linked += nchildren;
    }

    // Step 4: Walk UP from each linked OID's parent chain to discover ancestor NODEs
    {
        uint64_t ancestors[512];
        int n_ancestors = 0;
        uint64_t root_list_head_va = 0;
        for (int i = 0; i < best_count; i++) {
            uint64_t oid_va = best_start[i];
            uint32_t rva = (uint32_t)(oid_va - g_kernel_elf_base);
            if (rva + 0x40 >= g_kernel_mapped_size) continue;
            uint64_t cur = *(uint64_t *)(km + rva + 0x08);
            int depth = 0;
            while (cur > g_kernel_elf_base && cur < g_kernel_elf_base + g_kernel_mapped_size
                   && depth < 10) {
                uint32_t prva = (uint32_t)(cur - g_kernel_elf_base);
                if (prva + 0x40 >= g_kernel_mapped_size) break;
                uint32_t pkind = *(uint32_t *)(km + prva + 0x1C);
                if ((pkind & 0xf) != 1) break;
                int dup = 0;
                for (int k = 0; k < n_ancestors; k++) {
                    if (ancestors[k] == cur) { dup = 1; break; }
                }
                if (!dup && n_ancestors < 512)
                    ancestors[n_ancestors++] = cur;
                cur = *(uint64_t *)(km + prva + 0x08);
                depth++;
            }
        }
        if (!root_list_head_va && known_oid_va) {
            uint32_t rva = (uint32_t)(known_oid_va - g_kernel_elf_base);
            uint64_t cur_parent = *(uint64_t *)(km + rva + 0x08);
            for (int d = 0; d < 10; d++) {
                if (cur_parent <= g_kernel_elf_base ||
                    cur_parent >= g_kernel_elf_base + g_kernel_mapped_size) break;
                uint32_t crva = (uint32_t)(cur_parent - g_kernel_elf_base);
                if (crva + 0x40 >= g_kernel_mapped_size) break;
                uint32_t ckind = *(uint32_t *)(km + crva + 0x1C);
                if ((ckind & 0xf) != 1) {
                    root_list_head_va = cur_parent;
                    break;
                }
                cur_parent = *(uint64_t *)(km + crva + 0x08);
            }
        }
        if (root_list_head_va) {
            uint32_t rlh_rva = (uint32_t)(root_list_head_va - g_kernel_elf_base);
            fprintf(stderr, "  [KERNEL] root list head at RVA 0x%x\n", rlh_rva);
            g_sysctl_root_head_rva = rlh_rva;
        }

        int ancestor_linked = 0;
        for (int i = 0; i < n_ancestors; i++) {
            uint32_t rva = (uint32_t)(ancestors[i] - g_kernel_elf_base);
            if (*(uint64_t *)(km + rva + 0x10) != 0) continue;
            uint64_t parent = *(uint64_t *)(km + rva + 0x08);
            if (parent <= g_kernel_elf_base) continue;
            int sibs[64], nsib = 0;
            for (int j = i; j < n_ancestors && nsib < 64; j++) {
                uint32_t rva2 = (uint32_t)(ancestors[j] - g_kernel_elf_base);
                if (*(uint64_t *)(km + rva2 + 0x08) == parent &&
                    *(uint64_t *)(km + rva2 + 0x10) == 0) {
                    sibs[nsib++] = j;
                }
            }
            if (nsib == 0) continue;
            for (int a = 1; a < nsib; a++) {
                int key = sibs[a];
                int b = a - 1;
                uint32_t krva = (uint32_t)(ancestors[key] - g_kernel_elf_base);
                while (b >= 0) {
                    uint32_t brva = (uint32_t)(ancestors[sibs[b]] - g_kernel_elf_base);
                    if (*(int32_t *)(km + brva + 0x18) <= *(int32_t *)(km + krva + 0x18)) break;
                    sibs[b+1] = sibs[b]; b--;
                }
                sibs[b+1] = key;
            }
            for (int c = 0; c < nsib - 1; c++) {
                uint32_t crva = (uint32_t)(ancestors[sibs[c]] - g_kernel_elf_base);
                *(uint64_t *)(km + crva + 0x10) = ancestors[sibs[c+1]];
            }
            uint32_t last_rva = (uint32_t)(ancestors[sibs[nsib-1]] - g_kernel_elf_base);
            *(uint64_t *)(km + last_rva + 0x10) = 0;
            uint32_t parent_rva = (uint32_t)(parent - g_kernel_elf_base);
            if (parent_rva < g_kernel_mapped_size)
                *(uint64_t *)(km + parent_rva) = ancestors[sibs[0]];
            ancestor_linked += nsib;
        }
        if (ancestor_linked)
            fprintf(stderr, "  [KERNEL] sysctl ancestors: %d NODEs discovered and linked\n",
                    ancestor_linked);
    }

    int full_linked = 0;
    free(entries);
    fprintf(stderr, "  [KERNEL] sysctl tree: %d from linker set + %d from full scan = %d total\n",
            linked, full_linked, linked + full_linked);
    return linked + full_linked;
}

// ── Simulated credentials ─────────────────────────────────────

void setup_sim_cred(int securelevel) {
    memset(g_sim_td, 0, sizeof(g_sim_td));
    memset(g_sim_ucred, 0, sizeof(g_sim_ucred));
    memset(g_sim_prison, 0, sizeof(g_sim_prison));
    *(int *)(g_sim_prison + 0xFC) = securelevel;
    *(void **)(g_sim_ucred + 0x30) = g_sim_prison;
    *(void **)(g_sim_td + 0x140) = g_sim_ucred;

    /* Set up %gs base to point to our synthetic curthread.
       This lets native kernel lock functions (sx_slock, rm_rlock)
       read curthread fields via %gs:0. */
    *(int *)(g_sim_td + 0x108) = 0;   // td_owepreempt
    *(short *)(g_sim_td + 0x10a) = 0;  // td_locks (lock count)
    *(short *)(g_sim_td + 0x112) = 1;  // td_spinlock_count = 1 (pretend spin held)
    // With spinlock_count > 0, sx_slock/rm_rlock return immediately
    // without touching per-CPU data (which we don't have from boot).
    *(int *)(g_sim_td + 0x370) = 0;    // td_critnest
    *(int *)(g_sim_td + 0x47c) = 0;    // td_rw_rlocks
    *(int *)(g_sim_td + 0x524) = 0;    // td_oncpu (CPU 0)
    *(int *)(g_sim_td + 0x5a8) = 0;    // td_lk_slocks

    // Set GS base to our curthread
    // Linux: arch_prctl(ARCH_SET_GS, addr)
    syscall(158 /*ARCH_SET_GS*/, g_sim_td);
    if (g_verbose)
        printf("  GS base set to curthread at %p\n", (void *)g_sim_td);
}

// ── Sysctl req stubs ──────────────────────────────────────────

void *stub_sysctl_out(void *req, void *data, int len) {
    if (len == 4 && data) memcpy(&g_sysctl_out_value, data, 4);
    return nullptr;
}

void *stub_sysctl_in(void *req, void *data, int len) {
    if (len == 4 && data) memcpy(data, &g_sysctl_in_value, 4);
    return nullptr;
}

// ── Kernel stub / trampoline infrastructure ───────────────────

void install_kern_stub() {
    if (g_stub_rva || !g_kernel_mapped_size) return;
    g_stub_rva = (g_kernel_mapped_size - 16) & ~0xFUL;
    uint8_t *p = (uint8_t *)(KERNEL_BASE + g_stub_rva);
    p[0] = 0x31; p[1] = 0xC0;
    p[2] = 0xC3;
}

void patch_kern_trampoline(uint32_t rva, void *host_fn) {
    if (!g_kernel_mapped_size || rva + 12 >= g_kernel_mapped_size) return;
    uint8_t *p = (uint8_t *)(KERNEL_BASE + rva);
    p[0] = 0x48; p[1] = 0xB8;
    memcpy(p + 2, &host_fn, 8);
    p[10] = 0xFF; p[11] = 0xE0;
}

// kprintf trampoline: kernel calls kprintf(flags, facility, fmt, ...)
// We shift args to call host printf(fmt, ...) — skips flags and facility.
static int host_kprintf(uint32_t flags, uint32_t facility,
                         const char *fmt, ...) {
    if (!g_verbose) return 0;
    va_list ap;
    va_start(ap, fmt);
    fprintf(stderr, "  [KERN] ");
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    return 0;
}

void patch_kern_kprintf(uint32_t rva) {
    patch_kern_trampoline(rva, (void *)host_kprintf);
}

// Disable CFI validation by finding the cfi_slowpath disable flag.
// The CFI validator checks a global byte; if nonzero, it returns immediately.
// Auto-detected by searching for the "cfi_check_fail" string reference.
int disable_kernel_cfi() {
    if (!g_kernel_mapped_size) return 0;
    uint8_t *km = (uint8_t *)KERNEL_BASE;

    // Find "cfi_check_fail" string in the kernel data
    const char *needle = "cfi_check_fail";
    size_t nlen = strlen(needle);
    uint8_t *found = nullptr;
    for (size_t i = 0; i + nlen < g_kernel_mapped_size; i++) {
        if (memcmp(km + i, needle, nlen) == 0) {
            found = km + i;
            break;
        }
    }
    if (!found) return 0;

    // The CFI validator function references this string and also checks
    // a byte via: cmp byte ptr [rip+disp], 0 (80 3D xx xx xx xx 00)
    // Search backward from the string ref for the validator function.
    uint32_t str_rva = (uint32_t)(found - km);

    // Find code that LEA-references this string (48 8D xx xx xx xx xx with
    // displacement pointing to str_rva). Search in the code segment.
    for (uint32_t s = 0; s + 7 < g_kernel_mapped_size && s < 0xC00000; s++) {
        if (km[s] != 0x80 || km[s+1] != 0x3D || km[s+6] != 0x00) continue;
        // Check: is there a reference to our string within 0x100 bytes ahead?
        int has_str_ref = 0;
        for (uint32_t c = s; c < s + 0x100 && c + 7 < g_kernel_mapped_size; c++) {
            if (km[c] == 0x48 && km[c+1] == 0x8D) {
                int32_t disp;
                memcpy(&disp, km + c + 3, 4);
                uint32_t target = c + 7 + disp;
                if (target == str_rva) { has_str_ref = 1; break; }
            }
        }
        if (!has_str_ref) continue;

        // Found! Extract the flag address from the cmp byte [rip+disp], 0
        int32_t disp;
        memcpy(&disp, km + s + 2, 4);
        uint32_t flag_rva = s + 7 + disp;
        if (flag_rva < g_kernel_mapped_size) {
            km[flag_rva] = 1; // disable CFI
            return (int)flag_rva;
        }
    }
    return 0;
}

int disable_inline_cfi(uint32_t func_rva, int scan_len) {
    if (!g_kernel_mapped_size || func_rva >= g_kernel_mapped_size) return 0;
    uint8_t *code = (uint8_t *)(KERNEL_BASE + func_rva);
    int patched = 0;
    for (int i = 0; i + 14 < scan_len; i++) {
        // Pattern: ror $3, %rax (48 C1 C8 03) followed within ~6 bytes by ja (0F 87)
        if (code[i] == 0x48 && code[i+1] == 0xC1 && code[i+2] == 0xC8 && code[i+3] == 0x03) {
            for (int j = i+4; j < i+14 && j + 6 < scan_len; j++) {
                if (code[j] == 0x0F && code[j+1] == 0x87) {
                    memset(code + j, 0x90, 6);
                    patched++;
                    break;
                }
            }
        }
    }
    return patched;
}

void *host_kernel_malloc(uint64_t size, void *type, int flags) {
    if (!g_kern_heap_ptr) {
        g_kern_heap_ptr = KERNEL_BASE + g_kernel_mapped_size - 0x100000;
    }
    uint64_t ptr = (g_kern_heap_ptr + 15) & ~15ULL;
    g_kern_heap_ptr = ptr + size;
    memset((void *)ptr, 0, size);
    return (void *)ptr;
}

void host_kernel_free(void *ptr, void *type) {
    (void)ptr; (void)type;
}

int nop_far_calls(uint32_t func_rva, int scan_len) {
    if (!g_kernel_mapped_size || func_rva >= g_kernel_mapped_size) return 0;
    install_kern_stub();
    uint8_t *code = (uint8_t *)(KERNEL_BASE + func_rva);
    int patched = 0;
    for (int i = 0; i < scan_len - 5; i++) {
        if (code[i] != 0xE8) continue;
        int32_t rel;
        memcpy(&rel, code + i + 1, 4);
        int64_t dist = (int64_t)(func_rva + i + 5 + rel) - (int64_t)func_rva;
        if (dist < -0x10000 || dist > 0x10000) {
            uint32_t calltgt = func_rva + i + 5 + rel;
            if (g_keep_call_target && calltgt == g_keep_call_target) continue;
            int32_t new_rel = (int32_t)(g_stub_rva - (func_rva + i + 5));
            code[i] = 0xE8;
            memcpy(code + i + 1, &new_rel, 4);
            patched++;
        }
    }
    return patched;
}

// ── Direct handler call ───────────────────────────────────────

int call_kernel_sysctl_handler(uint32_t handler_rva, uint32_t oid_rva,
                                uint32_t arg1_rva, uint64_t arg2_val,
                                int is_write) {
    if (!g_kernel_mapped_size || handler_rva >= g_kernel_mapped_size)
        return -1;

    typedef int (*handler_fn)(void *oid, void *arg1, long arg2, void *req);
    handler_fn fn = (handler_fn)(KERNEL_BASE + handler_rva);

    uint8_t *code = (uint8_t *)(KERNEL_BASE + handler_rva);
    if (code[0] == 0xE9) {
        int32_t rel32;
        memcpy(&rel32, code + 1, 4);
        fn = (handler_fn)(code + 5 + rel32);
    }

    void *oid_ptr = (void *)(KERNEL_BASE + oid_rva);
    void *arg1_ptr = arg1_rva ? (void *)(KERNEL_BASE + arg1_rva) : nullptr;

    SimSysctlReq req;
    memset(&req, 0, sizeof(req));
    req.td = g_sim_td;
    req.old_func = (void *(*)(void*,void*,int))stub_sysctl_out;
    req.new_func = (void *(*)(void*,void*,int))stub_sysctl_in;
    if (is_write) {
        req.newp = &g_sysctl_in_value;
        req.newlen = 4;
    }

    g_sysctl_out_value = 0;

    if (g_verbose) {
        fprintf(stderr, "      [HANDLER] calling RVA 0x%x: oid=%p arg1=%p arg2=0x%lx req=%p\n",
                handler_rva, oid_ptr, arg1_ptr, arg2_val, &req);
        fprintf(stderr, "      [HANDLER] req.old_func=%p req.new_func=%p req.newp=%p\n",
                (void *)req.old_func, (void *)req.new_func, req.newp);
    }

    return fn(oid_ptr, arg1_ptr, (long)arg2_val, &req);
}

// ── Kernel memory accessors ───────────────────────────────────

void *kernel_at(uint64_t rva) {
    if (rva >= g_kernel_mapped_size) return nullptr;
    return (void *)(KERNEL_BASE + rva);
}

uint32_t kernel_read32(uint64_t rva) {
    void *p = kernel_at(rva);
    if (!p) return 0;
    uint32_t v; memcpy(&v, p, 4); return v;
}

uint64_t kernel_read64(uint64_t rva) {
    void *p = kernel_at(rva);
    if (!p) return 0;
    uint64_t v; memcpy(&v, p, 8); return v;
}

const char *kernel_string(uint64_t rva) {
    char *p = (char *)kernel_at(rva);
    if (!p) return "(unmapped)";
    return p;
}

uint8_t *koid_at(uint32_t rva) { return (uint8_t *)kernel_at(rva); }
uint32_t koid_read32(uint32_t rva) { return kernel_read32(rva); }

// ── Native traverse state ────────────────────────────────────
uint32_t g_traverse_rva = 0;
int      g_traverse_4arg = 0;

typedef int (*traverse3_fn)(int *mib, int miblen, void *req);
typedef int (*traverse4_fn)(void *cookie, int *mib, int miblen, void *req);

static int call_traverse(int *mib, int miblen, SimSysctlReq *req) {
    if (!g_traverse_rva) return -1;
    void *fn = (void *)(KERNEL_BASE + g_traverse_rva);
    if (g_traverse_4arg)
        return ((traverse4_fn)fn)(nullptr, mib, miblen, req);
    else
        return ((traverse3_fn)fn)(mib, miblen, req);
}

// ── Name2oid SYSCTL_IN/OUT callbacks ─────────────────────────
static int32_t s_n2o_mib[24];
static int     s_n2o_mib_len;
static const char *s_n2o_name;
static int     s_n2o_name_len;

static void *n2o_out(void *req, void *data, int len) {
    if (len > 0 && data && len <= (int)sizeof(s_n2o_mib))
        memcpy(s_n2o_mib, data, len);
    s_n2o_mib_len = len / 4;
    return nullptr;
}

static void *n2o_in(void *req, void *data, int len) {
    if (len > 0 && data && s_n2o_name)
        memcpy(data, s_n2o_name, len < s_n2o_name_len ? len : s_n2o_name_len);
    return nullptr;
}

// ── High-level native sysctlbyname ───────────────────────────
int native_sysctlbyname(const char *name, int32_t *out_value,
                         int is_write, int32_t write_value) {
    if (!g_traverse_rva || !g_kernel_mapped_size) return -1;

    // Step 1: name → MIB
    // On live dumps where traverse({0,3}) doesn't work correctly
    // (13.20/13.60 inline CFI + req passing differences), call the
    // name2oid handler directly: handler(oid, arg1, arg2, req).
    // This bypasses traverse and HandleSysctlRootLocked.
    // TODO: detect and use direct handler call when traverse name2oid fails
    s_n2o_name = name;
    s_n2o_name_len = strlen(name);
    s_n2o_mib_len = 0;
    memset(s_n2o_mib, 0, sizeof(s_n2o_mib));

    SimSysctlReq req = {};
    req.td = g_sim_td;
    req.old_func = n2o_out;
    req.new_func = n2o_in;
    req.newp = (void *)name;
    req.newlen = s_n2o_name_len;

    int n2o_mib[2] = {0, 3};
    int rv = call_traverse(n2o_mib, 2, &req);

    // Fallback: if traverse returned wrong MIB (first entry=0 means it matched
    // sysctl node instead of kern), call the name2oid handler directly.
    if (rv == 0 && s_n2o_mib_len > 0 && s_n2o_mib[0] == 0) {
        uint64_t root_first = kernel_read64(g_sysctl_root_head_rva);
        uint64_t sysctl_va = 0;
        for (uint64_t c = root_first; c > g_kernel_elf_base; c = kernel_read64((uint32_t)(c - g_kernel_elf_base) + 0x10))
            if (kernel_read32((uint32_t)(c - g_kernel_elf_base) + 0x18) == 0) { sysctl_va = c; break; }
        if (sysctl_va) {
            uint32_t srva = (uint32_t)(sysctl_va - g_kernel_elf_base);
            for (uint64_t ch = kernel_read64(srva); ch > g_kernel_elf_base; ch = kernel_read64((uint32_t)(ch - g_kernel_elf_base) + 0x10)) {
                uint32_t chrva = (uint32_t)(ch - g_kernel_elf_base);
                if (kernel_read32(chrva + 0x18) != 3) continue;
                uint64_t h = kernel_read64(chrva + 0x38);
                if (h <= g_kernel_elf_base) break;
                uint32_t hrva = (uint32_t)(h - g_kernel_elf_base);
                uint8_t *km = (uint8_t *)KERNEL_BASE;
                if (km[hrva] == 0xE9) { int32_t jr; memcpy(&jr, km+hrva+1, 4); hrva += 5 + jr; }
                disable_inline_cfi(hrva, 0x300);
                s_n2o_mib_len = 0;
                memset(s_n2o_mib, 0, sizeof(s_n2o_mib));
                req = {};
                req.td = g_sim_td;
                req.old_func = n2o_out;
                req.new_func = n2o_in;
                req.newp = (void *)name;
                req.newlen = s_n2o_name_len;
                typedef int (*hfn)(void*, void*, long, void*);
                rv = ((hfn)(KERNEL_BASE + hrva))(
                    (void *)(KERNEL_BASE + chrva),
                    kernel_at(chrva + 0x20),
                    (long)kernel_read64(chrva + 0x28),
                    &req);
                if (g_verbose)
                    fprintf(stderr, "  [NATIVE] name2oid direct: rv=%d mib_len=%d\n", rv, s_n2o_mib_len);
                break;
            }
        }
    }

    if (rv != 0 || s_n2o_mib_len < 1) {
        if (g_verbose)
            fprintf(stderr, "  [NATIVE] name2oid(\"%s\") failed: rv=%d\n", name, rv);
        return rv ? rv : -1;
    }

    if (g_verbose >= 2) {
        fprintf(stderr, "  [NATIVE] name2oid(\"%s\") → MIB[%d] = {", name, s_n2o_mib_len);
        for (int i = 0; i < s_n2o_mib_len; i++)
            fprintf(stderr, "%s%d", i ? "," : "", s_n2o_mib[i]);
        fprintf(stderr, "}\n");
    }

    // Step 2: traverse with resolved MIB
    memset(&req, 0, sizeof(req));
    req.td = g_sim_td;
    req.old_func = stub_sysctl_out;
    req.new_func = stub_sysctl_in;
    g_sysctl_out_value = 0;

    if (is_write) {
        g_sysctl_in_value = write_value;
        req.newp = &g_sysctl_in_value;
        req.newlen = 4;
    }

    rv = call_traverse(s_n2o_mib, s_n2o_mib_len, &req);

    if (rv == 0 && out_value)
        *out_value = g_sysctl_out_value;

    if (g_verbose)
        fprintf(stderr, "  [NATIVE] sysctlbyname(\"%s\") %s rv=%d val=0x%x\n",
                name, is_write ? "WRITE" : "READ", rv, g_sysctl_out_value);

    return rv;
}
