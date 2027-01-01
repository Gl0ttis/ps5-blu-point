"""Per-firmware VM gadget offsets (libSceLibcInternal).

These extend the base LC_GADGETS in offsets.py with the extra gadgets
the VM interpreter needs for branching, arithmetic, and dispatch.

All offsets are relative to the libSceLibcInternal base address.

Synthesized operations (no dedicated gadget needed):
  shl_rax_3     →  add_eax_eax × 3
  mov_rdi_rax   →  store rax to temp slot, self-patch a pop_rdi immediate
  test_rax      →  cmp_sete with rdi=rax, rsi=0
  and/xor/not   →  not needed for core VM ISA; add later per-FW if found
"""

VM_GADGET_TABLE = {
    '13.20': {
        # Branch / comparison
        'cmp_sete': 0x0c5ce0,         # cmp rdi, rsi; sete al; ret
        'cmp_setb': 0x01cc92,         # cmp rdi, rsi; setb al; ret
        'sete_al': 0x01f0c4,          # sete al; ret
        'setne_al': 0x00b9e5,         # setne al; ret
        'seta_al': 0x05f329,          # seta al; ret
        'setb_al': 0x01cc95,          # setb al; ret
        'movzx_eax_al': 0x04d34d,    # movzx eax, al; ret
        'add_eax_eax': 0x0c0a5c,     # add eax, eax; ret  (×3 = shl 3)
        'sbb_eax_eax': 0x01643f,     # sbb eax, eax; ret  (CF → 0/-1 mask)
        'cmove_rax_rdi': 0x0e1ec6,   # cmove rax, rdi; ret
        'cmovne_rax_rdi': 0x0da511,  # cmovne rax, rdi; ret
        # Arithmetic
        'add_rax_rdi': 0x0409f8,     # add rax, rdi; ret
        'sub_rax_rdi': 0x0047b4,     # sub rax, rdi; ret  (also sets CF for sbb)
        'neg_rax': 0x0d4a23,         # neg rax; ret
        'or_rax_rdi': 0x0d05c8,      # or rax, rdi; ret
        # Register transfer
        'mov_rax_rdi': 0x0152d0,     # mov rax, rdi; ret
        'mov_rax_rsi': 0x024097,     # mov rax, rsi; ret
        # Memory
        'load_rdi': 0x0360f0,        # mov rax, [rdi]; ret
        'store': 0x018267,           # mov [rdi], rax; ret
        # Stack / control
        'push_rax': 0x0783ac,        # push rax; ret
        'pop_rdi': 0x033ca2,
        'pop_rsi': 0x03b109,
        'pop_rdx': 0x05a7c3,
        'pop_rcx': 0x0468f3,
        'pop_rax': 0x0463ce,
        'ret': 0x0000c7,
    },
}

# Gadgets required by the interpreter loop — build will fail if any are missing
REQUIRED_GADGETS = frozenset({
    'cmp_sete', 'cmp_setb', 'movzx_eax_al', 'add_eax_eax',
    'add_rax_rdi', 'sub_rax_rdi', 'load_rdi', 'store',
    'pop_rdi', 'pop_rsi', 'pop_rdx', 'pop_rcx', 'pop_rax', 'ret',
})


def get_vm_gadgets(fw_version):
    """Return VM gadget offsets for a firmware, or raise if unsupported."""
    if fw_version not in VM_GADGET_TABLE:
        raise KeyError(
            f'No VM gadgets for FW {fw_version}. '
            f'Supported: {", ".join(sorted(VM_GADGET_TABLE))}'
        )
    table = VM_GADGET_TABLE[fw_version]
    missing = REQUIRED_GADGETS - set(table)
    if missing:
        raise KeyError(
            f'FW {fw_version} missing required VM gadgets: {", ".join(sorted(missing))}'
        )
    return table
