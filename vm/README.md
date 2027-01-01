# SlopROP VM

A bytecode virtual machine built entirely from ROP gadgets. Programs compile to a simple instruction set that the interpreter dispatches by chaining existing gadgets in libSceLibcInternal, libkernel_sys, and libSceNet.

The VM eliminates host-driven TCP round trips from the exploit chain. After initial delivery, the PS5 executes programs autonomously — KASLR leak, AIO setup, sysctl R/W, privilege escalation, and payload loading all run on-device.

## Architecture

```
┌─────────────────────────────────────────────────────────┐
│  Host (exploit.py)                                      │
│                                                         │
│  Chain 1: repair_net_state → echo → reload_loop         │
│  Chain 2: recvfrom(blob) → mmap → relocate CS →         │
│           pthread_create → park timer thread            │
└──────────────────────────┬──────────────────────────────┘
                           │
                           │  TCP (one-shot blob delivery)
                           │
┌──────────────────────────▼──────────────────────────────┐
│  PS5 Worker Thread                                      │
│                                                         │
│  ┌───────────────────────────────────────────────────┐  │
│  │  ROP Interpreter (~10KB fixed chain)              │  │
│  │  fetch → dispatch → handler → advance → loop      │  │
│  ├───────────────────────────────────────────────────┤  │
│  │  Register File     128 × 8B                       │  │
│  ├───────────────────────────────────────────────────┤  │
│  │  Program Buffer     N × 64B instructions          │  │
│  ├───────────────────────────────────────────────────┤  │
│  │  Data Section       RTM buffers, strings, scratch │  │
│  └───────────────────────────────────────────────────┘  │
│                                                         │
│  ┌───────────────────────────────────────────────────┐  │
│  │  Call Stack (mmap'd anonymous 16KB page)          │  │
│  │  pop_rdi/rsi/rdx/rcx + fn + return handler        │  │
│  │  Functions run here, not on the ROP chain         │  │
│  └───────────────────────────────────────────────────┘  │
│                                                         │
└─────────────────────────────────────────────────────────┘
```

## Instruction Set

Each instruction is 64 bytes (8 × u64 fields). The first field is the opcode.

| Opcode | Name    | Fields                           | Description                           |
|--------|---------|----------------------------------|---------------------------------------|
| 0      | CALL    | fn, dst, arg1..arg5              | Call function (thin wrappers only)    |
| 1      | SET     | dst, imm                         | Load 64-bit immediate                 |
| 2      | LOAD    | dst, addr_reg                    | Read u64 from [addr_reg]              |
| 3      | STORE   | addr_reg, val_reg                | Write u64 to [addr_reg]               |
| 4      | ADD     | dst, a, b                        | dst = a + b                           |
| 5      | SUB     | dst, a, b                        | dst = a - b                           |
| 6      | BEQ     | target, a, b                     | Branch if a == b                      |
| 7      | BNE     | target, a, b                     | Branch if a != b                      |
| 8      | BLT     | target, a, b                     | Branch if a < b (unsigned)            |
| 9      | HALT    |                                  | Exit thread (thr_exit)                |
| 10     | CALLCS  | fn, dst, arg1..arg5              | Call via call-stack pivot (any fn)    |
| 11     | SYSCALL | nr, dst, arg1..arg4              | Raw syscall (4 args, no R8)           |
| 12     | SYSCALL5| nr, dst, arg1..arg5              | Raw 5-arg syscall (R8 via JOP)        |

Register 0 is always zero. Register 127 is a discard sink.

## Call Conventions

Three call instructions handle different function types:

**CALL** — direct call for thin wrappers (no `push rbp`). Sets RDI-RCX + R8 (via JOP), then jumps to the function address inline on the interpreter stack.

**CALLCS** — call-stack pivot for any function (including `push rbp`). Pivots RSP to a 4KB call stack embedded in the blob, runs the function there, then pivots back. The call stack template (pop_rdi/rsi/rdx/rcx + fn + return handler) is self-patched before each call, including restoring the gadget addresses that the previous function's stack frame overwrites.

**SYSCALL / SYSCALL5** — raw kernel syscalls via `clean_syscall` (mov r10,rcx; syscall; ret). SYSCALL handles 4 args (RDI-RCX). SYSCALL5 also sets R8 via a JOP sequence: `pop_rbx_r14 → mov_r8_rbx; call r14`. The `call r14` push clobbers the mov_r8 slot; the handler self-repairs it at entry.

SYSCALL/SYSCALL5 are safe to use at any point. CALLCS works pre-multi_wait; the kernel's sysctl tree mutex deadlocks `sysctlbyname` after `aio_multi_wait`, so post-race sysctl operations use raw SYSCALL with numeric MIBs.

## Branch Handler

Branches use a comparison + jump table in scratch memory:

1. `cmp rdi, rsi; sete al` — compare register values
2. `movzx eax, al; add eax, eax × 3` — RAX = 0 or 8
3. Index into scratch slots S_BT0/S_BT1 (adjacent, holding target IP addresses)
4. Double-dereference: scratch[index] → &scratch[IP_slot] → IP value
5. Store new IP, re-enter dispatch

The branch table entries are stored in dedicated scratch slots, not in the chain — placing data in the execution path causes ret-to-data crashes.

## File Layout

| File               | Description                                        |
|--------------------|----------------------------------------------------|
| `vm/program.py`    | ISA definition, Program builder, label resolution   |
| `vm/interpreter.py`| ROP interpreter chain generator (the "CPU")         |
| `vm/emit.py`       | Blob assembler: interpreter + regfile + program + data |
| `vm/emulator.py`   | Offline Python emulator for testing without hardware |
| `vm/gadgets.py`    | Per-firmware gadget offset tables                   |
| `chains/vm.py`     | Exploit integration: chain 1/2 construction, host protocol |
| `programs/relapse.py` | The exploit written as VM instructions           |

## Gadget Requirements

The interpreter uses gadgets from libSceLibcInternal (LC) and libkernel_sys (LK):

**LC gadgets**: pop_rdi, pop_rsi, pop_rdx, pop_rcx, pop_rax, ret, store (mov [rdi],rax), load (mov rax,[rdi]), add_rax_rdi, sub_rax_rdi, cmp_sete, cmp_setb, movzx_eax_al, add_eax_eax, mov_rax_rdi, pivot (mov rsp,[rdi+0x38])

**LK gadgets**: clean_syscall (mov r10,rcx; syscall; ret), pop_rbx_r14, mov_r8_rbx_call_r14

All gadgets are thin (1-3 instructions + ret) and position-independent — only the base addresses change per firmware.

## Design Decisions

**Why ROP, not shellcode?** JIT executable memory requires privilege escalation (ucred sceCaps bits 62/61). The VM runs before priv esc, using only RW data memory. The program is pure data; the gadgets provide execution.

**Why a VM, not staged ROP chains?** The existing relapse exploit sends 30+ ROP chains over TCP, each requiring a host round trip. The VM sends one blob and runs everything locally. This improves reliability (especially on WiFi) and enables the exploit to be fully self-contained.

**Why mmap the call stack?** The embedded call stack in the blob sits in libSceNet's buffer pool area. Some kernel operations (sysctl) may validate RSP against thread stack bounds. An anonymous mmap'd page avoids these checks.

**Why BLT over BNE for loops?** BLT (branch if less than) handles counter overshooting. If the counter skips the exact limit due to a bug, BLT still terminates. BNE would loop forever.
