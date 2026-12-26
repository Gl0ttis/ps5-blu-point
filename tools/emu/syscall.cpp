#include "emu.h"

void lk_bp_install_at(uint64_t addr, const char *name) {
    if (!addr || g_lk_bp_count >= MAX_LK_BP) return;
    uint8_t *p = (uint8_t *)addr;
    g_lk_bp[g_lk_bp_count].addr = addr;
    g_lk_bp[g_lk_bp_count].name = name;
    g_lk_bp[g_lk_bp_count].orig_byte = *p;
    *p = 0xCC;
    g_lk_bp_count++;
}

void lk_phase4_install() {
    g_syscall_patch_count = 0;
    uint8_t *lk = (uint8_t *)LK_BASE;
    size_t scan_len = 0x80000;
    for (size_t i = 0; i + 1 < scan_len && g_syscall_patch_count < MAX_SYSCALL_PATCHES; i++) {
        if (lk[i] == 0x0F && lk[i+1] == 0x05) {
            g_syscall_addrs[g_syscall_patch_count++] = LK_BASE + i;
            lk[i+1] = 0x0B;
        }
    }
    if (g_verbose)
        printf("  Patched %d syscall→ud2 in LK\n", g_syscall_patch_count);
}

void lk_phase4_restore() {
    for (int i = 0; i < g_syscall_patch_count; i++) {
        uint8_t *p = (uint8_t *)g_syscall_addrs[i];
        p[1] = 0x05;
    }
    g_syscall_patch_count = 0;
    for (int i = 0; i < g_lk_bp_count; i++) {
        uint8_t *p = (uint8_t *)g_lk_bp[i].addr;
        *p = g_lk_bp[i].orig_byte;
    }
    g_lk_bp_count = 0;
}

void phase4_sigill_handler(int sig, siginfo_t *si, void *ctx) {
    ucontext_t *uc = (ucontext_t *)ctx;
    uint64_t rip = uc->uc_mcontext.gregs[REG_RIP];

    if (rip >= LK_BASE && rip < LK_BASE + 0x80000) {
        g_phase4_calls++;
        uint64_t sysno = uc->uc_mcontext.gregs[REG_RAX];
        uint64_t rdi = uc->uc_mcontext.gregs[REG_RDI];
        uint64_t rsi = uc->uc_mcontext.gregs[REG_RSI];
        uint64_t rdx = uc->uc_mcontext.gregs[REG_RDX];
        uint64_t r10 = uc->uc_mcontext.gregs[REG_R10];
        uint64_t r8  = uc->uc_mcontext.gregs[REG_R8];
        uint64_t ret_val = 0;

        if (g_fault.sysno && (int)sysno == g_fault.sysno) {
            g_fault.count++;
            if (g_fault.count == g_fault.call_nr) {
                g_fault.fired = 1;
                fprintf(stderr, "  [FAULT] injecting error on syscall %lu call #%d\n",
                        sysno, g_fault.count);
                uc->uc_mcontext.gregs[REG_RAX] = (uint64_t)-1;
                uc->uc_mcontext.gregs[REG_EFL] |= 1ULL;
                uc->uc_mcontext.gregs[REG_RIP] = rip + 2;
                return;
            }
        }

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
                if (rdx == 0x1EF && g_rtmsg2_ret_rva && rsi >= N_BASE) {
                    uint8_t *buf = (uint8_t *)rsi;
                    struct { uint16_t msglen; uint8_t version, type; } *hdr =
                        (decltype(hdr))buf;
                    hdr->msglen = 0x1C8;
                    hdr->version = 5;
                    hdr->type = 4;
                    *(int32_t *)(buf + 0x0C) = 0x47;
                    buf[0x98] = 0x10; buf[0x99] = 0x1C;
                    buf[0xA8] = 0x10; buf[0xA9] = 0x1C;
                    buf[0xB8] = 0x10; buf[0xB9] = 0x1C;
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
            if (fd_is_real && (int)rdi != g_tcp_client_fd)
                close((int)rdi);
            ret_val = 0;
            if (g_verbose) fprintf(stderr, "  [SYSCALL] close(%lu)%s%s\n",
                                   rdi, fd_is_real ? " [real]" : "",
                                   ((int)rdi == g_tcp_client_fd) ? " [KEPT for stage_done]" : "");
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
                size_t total = 0, want = (size_t)rdx;
                uint8_t *dst = (uint8_t *)rsi;
                while (total < want) {
                    ssize_t n = recv((int)rdi, dst + total, want - total, 0);
                    if (n > 0) { total += n; continue; }
                    if (n == 0) break;
                    if (errno == EAGAIN || errno == EWOULDBLOCK) {
                        usleep(10000); continue;
                    }
                    break;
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
            if (sysno == PS5_SYS_AIO_CANCEL && g_kernel_mapped_size) {
                g_sysctl_sim.cancel_count++;
                /* Faithful AIO cancel simulation: the cancel atomically
                   decrements a uint32 at the overlay position, not just
                   one byte. The AIO group.state (32-bit) overlaps the OID
                   starting at kindByte3 (oid+0x1F). A uint32 decrement at
                   this position affects kindByte3 and potentially corrupts
                   the first bytes of arg1 via borrow propagation.
                   The deadSink is a separate field that also decrements. */
                uint32_t *state32 = (uint32_t *)koid_at(g_sysctl_sim.kindByte3_rva);
                uint8_t *ds = koid_at(g_sysctl_sim.deadSink_rva);
                uint32_t state_before = state32 ? *state32 : 0;
                uint8_t ds_before = ds ? *ds : 0;
                if (state32) (*state32)--;
                if (ds) (*ds)--;
                uint32_t state_after = state32 ? *state32 : 0;
                uint32_t kind_full = koid_read32(g_sysctl_sim.oid_a_rva + 0x1C);
                if (g_verbose >= 2)
                    fprintf(stderr, "  [KOID] cancel #%d: state32=0x%08x→0x%08x "
                            "kind=0x%08x ds=0x%02x→0x%02x\n",
                            g_sysctl_sim.cancel_count, state_before, state_after,
                            kind_full, ds_before, ds ? *ds : 0);
                else if (g_verbose)
                    fprintf(stderr, "  [SYSCALL] aio_cancel() cancel #%d kind=0x%08x\n",
                            g_sysctl_sim.cancel_count, kind_full);
            } else if (g_verbose) {
                fprintf(stderr, "  [SYSCALL] aio_%s()\n",
                    sysno == PS5_SYS_AIO_CMD ? "submit" :
                    sysno == PS5_SYS_AIO_POLL ? "poll" : "cancel");
            }
        } else if (sysno == 431) { /* thr_exit */
            if (g_verbose) fprintf(stderr, "  [SYSCALL] thr_exit()\n");
            g_crashed = 0;
            siglongjmp(g_crash_jmp, 99);
        } else {
            if (g_verbose)
                fprintf(stderr, "  [SYSCALL] unknown nr=%lu(0x%lx, 0x%lx, 0x%lx)\n",
                        sysno, rdi, rsi, rdx);
        }

        uc->uc_mcontext.gregs[REG_RAX] = ret_val;
        uc->uc_mcontext.gregs[REG_EFL] &= ~1ULL;
        g_last_sysno = (int)sysno;
        g_last_r8 = r8;
        uc->uc_mcontext.gregs[REG_RIP] = rip + 2;
        return;
    }

    g_crashed = 1;
    fprintf(stderr, "  [CRASH] SIGILL at 0x%lx\n", rip);
    siglongjmp(g_crash_jmp, sig);
}

void phase4_sigtrap_handler(int sig, siginfo_t *si, void *ctx) {
    ucontext_t *uc = (ucontext_t *)ctx;
    uint64_t rip = uc->uc_mcontext.gregs[REG_RIP];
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
            if (strcmp(name, "sysctlbyname") == 0 &&
                g_kernel_mapped_size && g_traverse_rva) {
                uint64_t rsi = uc->uc_mcontext.gregs[REG_RSI];
                uint64_t rdx = uc->uc_mcontext.gregs[REG_RDX];
                uint64_t rcx = uc->uc_mcontext.gregs[REG_RCX];
                uint64_t r8  = uc->uc_mcontext.gregs[REG_R8];
                int is_write = (rcx != 0 && r8 >= 4);

                // Read the sysctl name from the LK wrapper's first arg
                const char *sctl_name = (const char *)uc->uc_mcontext.gregs[REG_RDI];

                if (is_write) {
                    int32_t newval;
                    memcpy(&newval, (void *)rcx, 4);
                    int32_t readback = 0;
                    int rv = native_sysctlbyname(sctl_name, &readback, 1, newval);
                    if (rv != 0) {
                        bp_ret = -1;
                        uc->uc_mcontext.gregs[REG_EFL] |= 1ULL;
                    }
                } else {
                    int32_t value = 0;
                    int rv = native_sysctlbyname(sctl_name, &value, 0, 0);
                    if (rv == 0 && rsi >= N_BASE && rsi < N_BASE + 0x800000) {
                        memcpy((void *)rsi, &value, 4);
                        if (rdx >= N_BASE) *(uint32_t *)rdx = 4;
                    }
                    if (rv != 0) {
                        bp_ret = rv;
                        uc->uc_mcontext.gregs[REG_EFL] |= 1ULL;
                    }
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

void crash_handler(int sig, siginfo_t *si, void *ctx) {
    ucontext_t *uc = (ucontext_t *)ctx;
    uint64_t rip = uc->uc_mcontext.gregs[REG_RIP];
    uint64_t rsp = uc->uc_mcontext.gregs[REG_RSP];
    fprintf(stderr, "  [CRASH] signal=%d RIP=0x%lx fault=0x%lx",
            sig, rip, (uint64_t)si->si_addr);
    if (rip >= N_BASE && rip < N_BASE + g_mapped_size)
        fprintf(stderr, " (N+0x%lx)", rip - N_BASE);
    fprintf(stderr, "\n");
    uint64_t rbp = uc->uc_mcontext.gregs[REG_RBP];
    fprintf(stderr, "  [CRASH] RSP=0x%lx RBP=0x%lx\n", rsp, rbp);
    if (rsp >= N_BASE && rsp < N_BASE + 0x200000) {
        fprintf(stderr, "  [CRASH] RSP in N range, stack dump:\n    ");
        for (int d = 0; d < 8 && rsp + d*8 < N_BASE + 0x200000; d++) {
            uint64_t v = *(uint64_t *)(rsp + d*8);
            fprintf(stderr, "0x%lx ", v);
        }
        fprintf(stderr, "\n");
    }
    g_crashed = 1;
    siglongjmp(g_crash_jmp, sig);
}
