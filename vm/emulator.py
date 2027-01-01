"""Offline emulator for the ROP VM instruction set.

Runs VM programs on the host for testing without a PS5.  Provides a
virtual memory space and pluggable function stubs so programs can be
debugged, traced, and unit-tested.

Usage:
    from vm import Program
    from vm.emulator import Emulator

    p = Program()
    p.set(1, 17)   # r1 = AF_ROUTE
    p.set(2, 3)    # r2 = SOCK_RAW
    p.call(0, [1, 2, 3], dst_reg=10)  # r10 = socket(r1, r2, r3)
    p.halt()

    emu = Emulator()
    emu.regs[0] = emu.stub('socket')
    emu.run(p.build())
"""
import struct

from vm.program import (
    INSN_SIZE,
    NUM_REGS,
    OP_ADD,
    OP_BEQ,
    OP_BLT,
    OP_BNE,
    OP_CALL,
    OP_CALLCS,
    OP_HALT,
    OP_LOAD,
    OP_NAMES,
    OP_SET,
    OP_STORE,
    OP_SUB,
    OP_SYSCALL,
    OP_SYSCALL5,
)


class MemoryError_(Exception):
    pass


class VirtualMemory:
    """Sparse virtual memory for the emulator."""

    def __init__(self):
        self._pages = {}
        self.PAGE_SIZE = 0x1000

    def _page(self, addr):
        base = addr & ~(self.PAGE_SIZE - 1)
        if base not in self._pages:
            self._pages[base] = bytearray(self.PAGE_SIZE)
        return self._pages[base], addr - base

    def read(self, addr, size):
        result = bytearray()
        while len(result) < size:
            page, off = self._page(addr + len(result))
            chunk = min(size - len(result), self.PAGE_SIZE - off)
            result += page[off:off + chunk]
        return bytes(result)

    def write(self, addr, data):
        offset = 0
        while offset < len(data):
            page, off = self._page(addr + offset)
            chunk = min(len(data) - offset, self.PAGE_SIZE - off)
            page[off:off + chunk] = data[offset:offset + chunk]
            offset += chunk

    def read_u64(self, addr):
        return struct.unpack('<Q', self.read(addr, 8))[0]

    def write_u64(self, addr, val):
        self.write(addr, struct.pack('<Q', val & 0xFFFFFFFFFFFFFFFF))

    def alloc(self, size, base=0x100000):
        """Find a free region and return its address."""
        addr = base
        while any((addr + i) & ~(self.PAGE_SIZE - 1) in self._pages
                  for i in range(0, size, self.PAGE_SIZE)):
            addr += self.PAGE_SIZE
        self.write(addr, b'\x00' * size)
        return addr


class Emulator:
    """Interprets VM bytecode on the host."""

    def __init__(self, trace=False):
        self.regs = [0] * NUM_REGS
        self.mem = VirtualMemory()
        self.trace = trace
        self._stubs = {}
        self._next_stub_id = 0x4000_0000_0000_0000
        self.ip = 0
        self.halted = False
        self.cycles = 0
        self.max_cycles = 100_000

    def stub(self, name, fn=None):
        """Register a named function stub. Returns a fake address
        that the VM will use as the function pointer.

        If fn is None, the stub returns 0 and logs the call.
        If fn is callable, it receives (args...) and returns an int."""
        addr = self._next_stub_id
        self._next_stub_id += 1
        self._stubs[addr] = (name, fn)
        return addr

    def run(self, program_bytes, reg_init=None):
        """Execute a program. reg_init is an optional dict {reg_idx: value}."""
        if reg_init:
            for k, v in reg_init.items():
                self.regs[k] = v & 0xFFFFFFFFFFFFFFFF

        prog_addr = self.mem.alloc(len(program_bytes))
        self.mem.write(prog_addr, program_bytes)

        self.ip = 0
        self.halted = False
        self.cycles = 0

        while not self.halted and self.cycles < self.max_cycles:
            insn_addr = prog_addr + self.ip
            fields = struct.unpack('<QQQQQQQQ', self.mem.read(insn_addr, INSN_SIZE))
            opcode = fields[0]
            self._exec(opcode, fields)
            self.cycles += 1

        if self.cycles >= self.max_cycles:
            raise RuntimeError(f'VM exceeded {self.max_cycles} cycles (infinite loop?)')

        return self.regs

    def _reg(self, byte_offset):
        """Convert byte offset to register index and return value."""
        idx = byte_offset // 8
        if idx >= NUM_REGS:
            return 0
        return self.regs[idx]

    def _set_reg(self, byte_offset, val):
        idx = byte_offset // 8
        if idx < NUM_REGS:
            self.regs[idx] = val & 0xFFFFFFFFFFFFFFFF

    def _exec(self, opcode, fields):
        if self.trace:
            name = OP_NAMES.get(opcode, f'???({opcode})')
            print(f'  [{self.cycles:4d}] IP={self.ip // INSN_SIZE:4d}  {name:6s}  '
                  f'{" ".join(f"{f:x}" for f in fields[1:] if f)}')

        if opcode == OP_HALT:
            self.halted = True
            return

        if opcode == OP_SET:
            self._set_reg(fields[1], fields[2])
            self.ip += INSN_SIZE
            return

        if opcode == OP_LOAD:
            addr = self._reg(fields[2])
            val = self.mem.read_u64(addr)
            self._set_reg(fields[1], val)
            self.ip += INSN_SIZE
            return

        if opcode == OP_STORE:
            addr = self._reg(fields[2])
            val = self._reg(fields[3])
            self.mem.write_u64(addr, val)
            self.ip += INSN_SIZE
            return

        if opcode == OP_ADD:
            a = self._reg(fields[2])
            b = self._reg(fields[3])
            self._set_reg(fields[1], a + b)
            self.ip += INSN_SIZE
            return

        if opcode == OP_SUB:
            a = self._reg(fields[2])
            b = self._reg(fields[3])
            self._set_reg(fields[1], (a - b) & 0xFFFFFFFFFFFFFFFF)
            self.ip += INSN_SIZE
            return

        if opcode in (OP_CALL, OP_CALLCS, OP_SYSCALL, OP_SYSCALL5):
            dst_off = fields[1]
            fn_addr = self._reg(fields[2])
            args = [self._reg(fields[i]) for i in range(3, 8)]

            if fn_addr in self._stubs:
                name, fn = self._stubs[fn_addr]
                if self.trace:
                    arg_str = ', '.join(f'0x{a:x}' for a in args if a)
                    print(f'         → {name}({arg_str})')
                if fn is not None:
                    result = fn(*args) or 0
                else:
                    result = 0
                result = result & 0xFFFFFFFFFFFFFFFF
            else:
                raise RuntimeError(
                    f'CALL to unknown function 0x{fn_addr:x} at IP={self.ip // INSN_SIZE}')

            self._set_reg(dst_off, result)
            self.ip += INSN_SIZE
            return

        if opcode in (OP_BEQ, OP_BNE, OP_BLT):
            a = self._reg(fields[2])
            b = self._reg(fields[3])
            target = fields[1]  # absolute byte offset into program

            take = False
            if opcode == OP_BEQ:
                take = (a == b)
            elif opcode == OP_BNE:
                take = (a != b)
            elif opcode == OP_BLT:
                take = (a < b)

            if take:
                if self.trace:
                    print(f'         → branch taken → IP={target // INSN_SIZE}')
                self.ip = target
            else:
                self.ip += INSN_SIZE
            return

        raise RuntimeError(f'Unknown opcode {opcode} at IP={self.ip // INSN_SIZE}')
