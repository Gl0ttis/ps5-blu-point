"""ROP Virtual Machine — a bytecode interpreter built from ROP gadgets.

The VM executes a program of typed instructions from a data buffer,
using only existing gadgets in libSceLibcInternal and libkernel.
No executable memory is required — the program is pure data.

Architecture:
  - 128 qword registers (memory slots)
  - Fixed ROP interpreter loop (~10KB, runs in a fetch-dispatch-execute cycle)
  - Program: flat array of 64-byte instructions in RW memory

Instruction set:
  CALL   fn_reg, arg1..5, dst_reg   Call function, store return value
  SET    dst_reg, imm64             Load immediate into register
  LOAD   dst_reg, addr_reg          dst = *(uint64_t*)[addr]
  STORE  addr_reg, val_reg          *(uint64_t*)[addr] = val
  ADD    dst, a, b                  dst = a + b
  SUB    dst, a, b                  dst = a - b
  BEQ    a, b, offset               Branch if a == b (relative)
  BNE    a, b, offset               Branch if a != b
  BLT    a, b, offset               Branch if a < b (unsigned)
  HALT                              Stop execution

See vm/gadgets.py for per-firmware gadget offset tables.
"""
import struct

# ═══════════════════════════════════════════════════════════════════
# Instruction opcodes
# ═══════════════════════════════════════════════════════════════════

OP_CALL   = 0
OP_SET    = 1
OP_LOAD   = 2
OP_STORE  = 3
OP_ADD    = 4
OP_SUB    = 5
OP_BEQ    = 6
OP_BNE    = 7
OP_BLT    = 8
OP_HALT   = 9
OP_CALLCS   = 10  # CALL via call-stack pivot (for functions with push rbp)
OP_SYSCALL  = 11  # Raw syscall via clean_syscall (RAX = syscall nr from reg)
OP_SYSCALL5 = 12  # Raw 5-arg syscall: like SYSCALL but sets R8 via JOP

OP_NAMES = {
    OP_CALL: 'CALL', OP_SET: 'SET', OP_LOAD: 'LOAD', OP_STORE: 'STORE',
    OP_ADD: 'ADD', OP_SUB: 'SUB', OP_BEQ: 'BEQ', OP_BNE: 'BNE',
    OP_BLT: 'BLT', OP_HALT: 'HALT', OP_CALLCS: 'CALLCS',
    OP_SYSCALL: 'SYSCALL', OP_SYSCALL5: 'SYSC5',
}

# VM gadget keys (added to the LC_GADGETS table per firmware)
VM_GADGETS = {
    'cmp_sete',         # cmp rdi, rsi; sete al; ret
    'cmp_setb',         # cmp rdi, rsi; setb al; ret
    'movzx_eax_al',     # movzx eax, al; ret
    'add_eax_eax',      # add eax, eax; ret
    'sbb_eax_eax',      # sbb eax, eax; ret
    'cmove_rax_rdi',    # cmove rax, rdi; ret
    'cmovne_rax_rdi',   # cmovne rax, rdi; ret
    'sub_rax_rdi',      # sub rax, rdi; ret
    'neg_rax',          # neg rax; ret
    'or_rax_rdi',       # or rax, rdi; ret
    'mov_rax_rdi',      # mov rax, rdi; ret
    'setne_al',         # setne al; ret
    'seta_al',          # seta al; ret
}

# ═══════════════════════════════════════════════════════════════════
# Instruction encoding — fixed 64-byte records
# ═══════════════════════════════════════════════════════════════════
#
# All fields are qwords.  Register references are byte offsets into
# the register file (reg_index * 8), so the VM can add them directly
# to the register file base without multiplication.
#
# Layout (8 × 8 = 64 bytes):
#   +0x00  opcode
#   +0x08  field_a    (dst_reg for most, branch_offset for Bxx)
#   +0x10  field_b    (src1 / fn_reg / addr_reg / cmp_a)
#   +0x18  field_c    (src2 / arg1_reg / val_reg / cmp_b)
#   +0x20  field_d    (arg2_reg)
#   +0x28  field_e    (arg3_reg)
#   +0x30  field_f    (arg4_reg)
#   +0x38  field_g    (arg5_reg)

INSN_SIZE = 64  # bytes per instruction
INSN_STRIDE = INSN_SIZE // 8  # qwords per instruction

NUM_REGS = 128
REGFILE_SIZE = NUM_REGS * 8  # 1024 bytes


def _roff(reg_index):
    """Convert register index to byte offset in register file."""
    if reg_index < 0 or reg_index >= NUM_REGS:
        raise ValueError(f'Register index {reg_index} out of range 0..{NUM_REGS-1}')
    return reg_index * 8


# ═══════════════════════════════════════════════════════════════════
# Program builder
# ═══════════════════════════════════════════════════════════════════

class Program:
    """Builds a VM program as a flat instruction buffer."""

    def __init__(self):
        self.insns = bytearray()
        self._labels = {}
        self._fixups = []  # (insn_index, field_offset, label_name)

    @property
    def count(self):
        return len(self.insns) // INSN_SIZE

    def _emit(self, opcode, a=0, b=0, c=0, d=0, e=0, f=0, g=0):
        idx = self.count
        self.insns += struct.pack('<QQQQQQQQ', opcode, a, b, c, d, e, f, g)
        return idx

    def label(self, name):
        """Mark the current position with a label for branch targets."""
        self._labels[name] = self.count

    def call(self, fn_reg, args, dst_reg):
        """CALL fn_reg(arg_regs...) → dst_reg.  Up to 5 args.
        Uses direct call path — only safe for thin wrappers (no push rbp)."""
        a = [_roff(r) for r in args] + [0] * (5 - len(args))
        return self._emit(OP_CALL, _roff(dst_reg), _roff(fn_reg),
                          a[0], a[1], a[2], a[3], a[4])

    def callcs(self, fn_reg, args, dst_reg):
        """CALLCS fn_reg(arg_regs...) → dst_reg.  Up to 5 args.
        Uses call-stack pivot — safe for any function including push rbp."""
        a = [_roff(r) for r in args] + [0] * (5 - len(args))
        return self._emit(OP_CALLCS, _roff(dst_reg), _roff(fn_reg),
                          a[0], a[1], a[2], a[3], a[4])

    def syscall(self, nr_reg, args, dst_reg):
        """SYSCALL nr_reg(arg_regs...) → dst_reg.  Up to 4 args.
        Sets RAX from nr_reg, then calls clean_syscall with RDI/RSI/RDX/RCX."""
        a = [_roff(r) for r in args] + [0] * (4 - len(args))
        return self._emit(OP_SYSCALL, _roff(dst_reg), _roff(nr_reg),
                          a[0], a[1], a[2], a[3])

    def syscall5(self, nr_reg, args, dst_reg):
        """SYSCALL5 nr_reg(arg_regs...) → dst_reg.  Up to 5 args.
        Like SYSCALL but also sets R8 from arg5 via the JOP gadget.
        Does NOT use the call stack — safe after aio_multi_wait."""
        a = [_roff(r) for r in args] + [0] * (5 - len(args))
        return self._emit(OP_SYSCALL5, _roff(dst_reg), _roff(nr_reg),
                          a[0], a[1], a[2], a[3], a[4])

    def set(self, dst_reg, imm64):
        """SET dst_reg = imm64."""
        return self._emit(OP_SET, _roff(dst_reg), imm64 & 0xFFFFFFFFFFFFFFFF)

    def load(self, dst_reg, addr_reg):
        """LOAD dst_reg = *addr_reg (read qword from memory)."""
        return self._emit(OP_LOAD, _roff(dst_reg), _roff(addr_reg))

    def store(self, addr_reg, val_reg):
        """STORE *addr_reg = val_reg (write qword to memory)."""
        return self._emit(OP_STORE, 0, _roff(addr_reg), _roff(val_reg))

    def add(self, dst_reg, a_reg, b_reg):
        """ADD dst = a + b."""
        return self._emit(OP_ADD, _roff(dst_reg), _roff(a_reg), _roff(b_reg))

    def sub(self, dst_reg, a_reg, b_reg):
        """SUB dst = a - b."""
        return self._emit(OP_SUB, _roff(dst_reg), _roff(a_reg), _roff(b_reg))

    def beq(self, a_reg, b_reg, label_name):
        """BEQ: branch to label if a == b."""
        idx = self._emit(OP_BEQ, 0, _roff(a_reg), _roff(b_reg))
        self._fixups.append((idx, 0x08, label_name))
        return idx

    def bne(self, a_reg, b_reg, label_name):
        """BNE: branch to label if a != b."""
        idx = self._emit(OP_BNE, 0, _roff(a_reg), _roff(b_reg))
        self._fixups.append((idx, 0x08, label_name))
        return idx

    def blt(self, a_reg, b_reg, label_name):
        """BLT: branch to label if a < b (unsigned)."""
        idx = self._emit(OP_BLT, 0, _roff(a_reg), _roff(b_reg))
        self._fixups.append((idx, 0x08, label_name))
        return idx

    def halt(self):
        """HALT: stop VM execution."""
        return self._emit(OP_HALT)

    def build(self):
        """Resolve labels and return the instruction buffer."""
        for insn_idx, field_off, label_name in self._fixups:
            if label_name not in self._labels:
                raise ValueError(f'Undefined label: {label_name}')
            target_idx = self._labels[label_name]
            buf_off = insn_idx * INSN_SIZE + field_off
            struct.pack_into('<Q', self.insns, buf_off, target_idx * INSN_SIZE)
        return bytes(self.insns)

    def disasm(self):
        """Return a human-readable disassembly."""
        inv_labels = {v: k for k, v in self._labels.items()}
        lines = []
        for i in range(self.count):
            off = i * INSN_SIZE
            fields = struct.unpack_from('<QQQQQQQQ', self.insns, off)
            op = fields[0]
            prefix = f'{inv_labels[i]}:' if i in inv_labels else ''
            name = OP_NAMES.get(op, f'UNK({op})')
            regs = ', '.join(f'r{f // 8}' if f < REGFILE_SIZE else f'0x{f:x}'
                             for f in fields[1:] if f != 0)
            lines.append(f'  {i:4d} {prefix:12s} {name:6s} {regs}')
        return '\n'.join(lines)
