#include "emu.h"

// ── Kernel ELF/bin loader ─────────────────────────────────────

int load_kernel_data(const char *fw_dir) {
    char kpath[512];
    snprintf(kpath, sizeof(kpath), "%s/x86_kernel.elf", fw_dir);
    FILE *kf = fopen(kpath, "rb");
    if (!kf) { snprintf(kpath, sizeof(kpath), "%s/x86_kernel.bin", fw_dir); kf = fopen(kpath, "rb"); }
    if (!kf) return 0;

    fseek(kf, 0, SEEK_END);
    size_t file_size = ftell(kf);
    fseek(kf, 0, SEEK_SET);

    uint8_t magic[4];
    fread(magic, 1, 4, kf);
    int is_elf = (magic[0]==0x7f && magic[1]=='E' && magic[2]=='L' && magic[3]=='F');

    if (!is_elf) {
        size_t map_size = (file_size + 0xFFF) & ~0xFFFUL;
        if (map_size > KERNEL_MAX) map_size = KERNEL_MAX;
        void *m = mmap((void *)KERNEL_BASE, map_size, PROT_READ | PROT_WRITE | PROT_EXEC,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
        if (m == MAP_FAILED) { fclose(kf); return 0; }
        fseek(kf, 0, SEEK_SET);
        fread(m, 1, file_size < map_size ? file_size : map_size, kf);
        fclose(kf);
        g_kernel_mapped_size = map_size;
        if (g_kernel_elf_base && g_kernel_elf_base != KERNEL_BASE) {
            uint64_t elf_end = g_kernel_elf_base + map_size;
            int relocated = 0;
            uint64_t *p = (uint64_t *)m;
            for (size_t i = 0; i < map_size / 8; i++) {
                if (p[i] >= g_kernel_elf_base && p[i] < elf_end) {
                    p[i] = KERNEL_BASE + (p[i] - g_kernel_elf_base);
                    relocated++;
                }
            }
            g_kernel_orig_base = g_kernel_elf_base;
            g_kernel_elf_base = KERNEL_BASE;
            printf("  Kernel: relocated %d pointers in raw dump\n", relocated);
        }
        printf("  Kernel: mapped %zuMB raw dump at 0x%llx\n",
               map_size >> 20, (unsigned long long)KERNEL_BASE);
        return 1;
    }

    // ELF: parse program headers, find extent, mmap + load each segment
    uint64_t e_phoff; uint16_t e_phentsize, e_phnum;
    fseek(kf, 32, SEEK_SET); fread(&e_phoff, 8, 1, kf);
    fseek(kf, 54, SEEK_SET); fread(&e_phentsize, 2, 1, kf);
    fread(&e_phnum, 2, 1, kf);

    uint64_t elf_base = 0;
    uint64_t max_rva = 0;
    for (int i = 0; i < e_phnum; i++) {
        uint32_t p_type;
        fseek(kf, e_phoff + i * e_phentsize, SEEK_SET);
        fread(&p_type, 4, 1, kf);
        if (p_type != 1) continue;
        uint64_t p_offset, p_vaddr, p_filesz, p_memsz;
        fseek(kf, e_phoff + i * e_phentsize + 8, SEEK_SET);
        fread(&p_offset, 8, 1, kf); fread(&p_vaddr, 8, 1, kf);
        fseek(kf, 8, SEEK_CUR); fread(&p_filesz, 8, 1, kf); fread(&p_memsz, 8, 1, kf);
        if (!elf_base) { elf_base = p_vaddr; g_kernel_elf_base = p_vaddr; g_kernel_orig_base = p_vaddr; }
        uint64_t end_rva = (p_vaddr - elf_base) + p_memsz;
        if (end_rva > max_rva) max_rva = end_rva;
    }

    size_t map_size = (max_rva + 0xFFF) & ~0xFFFUL;
    if (map_size > KERNEL_MAX) map_size = KERNEL_MAX;
    void *m = mmap((void *)KERNEL_BASE, map_size, PROT_READ | PROT_WRITE | PROT_EXEC,
                   MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    if (m == MAP_FAILED) { fclose(kf); return 0; }

    for (int i = 0; i < e_phnum; i++) {
        uint32_t p_type;
        fseek(kf, e_phoff + i * e_phentsize, SEEK_SET);
        fread(&p_type, 4, 1, kf);
        if (p_type != 1) continue;
        uint64_t p_offset, p_vaddr, p_filesz, p_memsz;
        fseek(kf, e_phoff + i * e_phentsize + 8, SEEK_SET);
        fread(&p_offset, 8, 1, kf); fread(&p_vaddr, 8, 1, kf);
        fseek(kf, 8, SEEK_CUR); fread(&p_filesz, 8, 1, kf); fread(&p_memsz, 8, 1, kf);
        uint64_t rva = p_vaddr - elf_base;
        if (rva + p_filesz <= map_size) {
            fseek(kf, p_offset, SEEK_SET);
            fread((uint8_t *)KERNEL_BASE + rva, 1, p_filesz, kf);
        }
    }
    g_kernel_mapped_size = map_size;

    // Relocate pointers in non-executable segments only
    if (elf_base != KERNEL_BASE) {
        uint64_t elf_end = elf_base + map_size;
        int relocated = 0;
        for (int i = 0; i < e_phnum; i++) {
            uint32_t pt, pf; uint64_t pv, pfs, pms, dum;
            fseek(kf, e_phoff + i * e_phentsize, SEEK_SET);
            fread(&pt, 4, 1, kf); fread(&pf, 4, 1, kf);
            fread(&dum, 8, 1, kf); fread(&pv, 8, 1, kf);
            fseek(kf, 8, SEEK_CUR); fread(&pfs, 8, 1, kf); fread(&pms, 8, 1, kf);
            if (pt != 1 || (pf & 1)) continue;
            uint64_t s = pv - elf_base, e = s + pms;
            if (e > map_size) e = map_size;
            uint64_t *q = (uint64_t *)((uint8_t *)m + s);
            for (size_t j = 0; j < (e - s) / 8; j++) {
                if (q[j] >= elf_base && q[j] < elf_end) {
                    q[j] = KERNEL_BASE + (q[j] - elf_base);
                    relocated++;
                }
            }
        }
        printf("  Kernel: relocated %d data pointers (code untouched)\n", relocated);
        g_kernel_elf_base = KERNEL_BASE;
    }
    fclose(kf);

    printf("  Kernel: mapped %zuMB ELF data at 0x%llx (base RVA 0, %d segments)\n",
           map_size >> 20, (unsigned long long)KERNEL_BASE, e_phnum);
    return 1;
}

int apply_kernel_protections(const char *fw_dir) {
    char kpath[512];
    snprintf(kpath, sizeof(kpath), "%s/x86_kernel.elf", fw_dir);
    FILE *kf = fopen(kpath, "rb");
    if (!kf) return 0;

    uint64_t e_phoff; uint16_t e_phentsize, e_phnum;
    fseek(kf, 32, SEEK_SET); fread(&e_phoff, 8, 1, kf);
    fseek(kf, 54, SEEK_SET); fread(&e_phentsize, 2, 1, kf);
    fread(&e_phnum, 2, 1, kf);

    uint64_t elf_base = 0;
    int n_protected = 0;
    for (int i = 0; i < e_phnum; i++) {
        uint32_t pt, pf; uint64_t pv, pfs, pms, dum;
        fseek(kf, e_phoff + i * e_phentsize, SEEK_SET);
        fread(&pt, 4, 1, kf); fread(&pf, 4, 1, kf);
        fread(&dum, 8, 1, kf); fread(&pv, 8, 1, kf);
        fseek(kf, 8, SEEK_CUR); fread(&pfs, 8, 1, kf); fread(&pms, 8, 1, kf);
        if (pt != 1) continue;
        if (!elf_base) elf_base = pv;
        uint64_t seg_rva = pv - elf_base;
        uint64_t seg_start = KERNEL_BASE + (seg_rva & ~0xFFFUL);
        uint64_t seg_end = KERNEL_BASE + ((seg_rva + pms + 0xFFF) & ~0xFFFUL);
        if (seg_end > KERNEL_BASE + g_kernel_mapped_size)
            seg_end = KERNEL_BASE + g_kernel_mapped_size;
        int prot = PROT_READ;
        if (pf & 1) prot |= PROT_EXEC;
        if (pf & 2) prot |= PROT_WRITE;
        if (seg_end > seg_start) {
            mprotect((void *)seg_start, seg_end - seg_start, prot);
            n_protected++;
        }
    }
    fclose(kf);
    if (n_protected)
        printf("  Kernel: applied real segment protections (%d segments)\n", n_protected);
    return n_protected;
}

// ── SPRX loader ───────────────────────────────────────────────

static uint8_t *s_raw;
static size_t   s_raw_sz;

int load_sprx_at(const char *path, uint64_t base, size_t *out_size) {
    FILE *f = fopen(path, "rb");
    if (!f) { perror(path); return -1; }
    fseek(f, 0, SEEK_END);
    s_raw_sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    s_raw = (uint8_t *)malloc(s_raw_sz);
    fread(s_raw, 1, s_raw_sz, f);
    fclose(f);

    Elf64_Ehdr *ehdr = (Elf64_Ehdr *)s_raw;
    if (ehdr->e_ident[0] != 0x7f || memcmp(ehdr->e_ident+1, "ELF", 3) != 0) {
        fprintf(stderr, "%s: not an ELF\n", path);
        return -1;
    }

    size_t max_addr = 0;
    Elf64_Phdr *phdrs = (Elf64_Phdr *)(s_raw + ehdr->e_phoff);
    for (int i = 0; i < ehdr->e_phnum; i++) {
        Elf64_Phdr *p = &phdrs[i];
        if (p->p_type == 0x6fffff00 || p->p_type == 0x6fffff01)
            continue;
        if (p->p_type == PT_LOAD || (p->p_type & 0x60000000)) {
            size_t end = p->p_vaddr + p->p_memsz;
            if (end > max_addr) max_addr = end;
        }
        if (base == N_BASE) {
            if (p->p_type == PT_LOAD && (p->p_flags & PF_X))
                g_code_end = p->p_vaddr + p->p_filesz;
            if (p->p_type == PT_GNU_RELRO) {
                g_relro_start = p->p_vaddr;
                g_relro_end = p->p_vaddr + p->p_memsz;
            }
            if (p->p_type == PT_LOAD && (p->p_flags & PF_W) && !(p->p_flags & PF_X)) {
                uint64_t end = p->p_vaddr + p->p_memsz;
                if (end > g_bss_end) g_bss_end = end;
            }
        }
    }
    max_addr = (max_addr + 0xFFF) & ~0xFFFULL;
    if (base == N_BASE) g_mapped_size = max_addr;

    void *mem = mmap((void *)base, max_addr,
                     PROT_READ | PROT_WRITE | PROT_EXEC,
                     MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    if (mem == MAP_FAILED) { perror("mmap sprx"); return -1; }
    memset(mem, 0, max_addr);

    for (int i = 0; i < ehdr->e_phnum; i++) {
        Elf64_Phdr *p = &phdrs[i];
        if (p->p_type == 0x6fffff00 || p->p_type == 0x6fffff01)
            continue;
        if (p->p_type == PT_LOAD || (p->p_type & 0x60000000)) {
            if (p->p_filesz > 0 && p->p_offset + p->p_filesz <= s_raw_sz)
                memcpy((uint8_t *)base + p->p_vaddr,
                       s_raw + p->p_offset, p->p_filesz);
        }
    }

    if (base == N_BASE) g_base = (uint8_t *)N_BASE;
    printf("  Mapped %s at 0x%llx (%zu bytes)\n",
           path, (unsigned long long)base, max_addr);
    if (base == N_BASE)
        printf("  code_end=0x%lx relro=0x%lx-0x%lx bss_end=0x%lx\n",
               g_code_end, g_relro_start, g_relro_end, g_bss_end);
    return 0;
}

int load_sprx(const char *path) {
    return load_sprx_at(path, N_BASE, nullptr);
}
