"""SlopROP VM — a bytecode interpreter built from ROP gadgets.

Package layout:
  vm/program.py      Instruction set, Program builder, disassembler
  vm/gadgets.py      Per-firmware gadget tables
  vm/interpreter.py  ROP interpreter loop (the "CPU")
  vm/emulator.py     Offline Python emulator for testing
  vm/emit.py         Blob assembler (interpreter + regfile + program + data)
"""
from vm.program import (
    INSN_SIZE,
    NUM_REGS,
    OP_ADD,
    OP_BEQ,
    OP_BLT,
    OP_BNE,
    OP_CALL,
    OP_HALT,
    OP_LOAD,
    OP_SET,
    OP_STORE,
    OP_SUB,
    REGFILE_SIZE,
    Program,
)

__all__ = [
    'INSN_SIZE',
    'NUM_REGS',
    'OP_ADD',
    'OP_BEQ',
    'OP_BLT',
    'OP_BNE',
    'OP_CALL',
    'OP_HALT',
    'OP_LOAD',
    'OP_SET',
    'OP_STORE',
    'OP_SUB',
    'REGFILE_SIZE',
    'Program',
]
