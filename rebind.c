#include "rebind.h"
#include "arm64hook.h"

#include <stdint.h>
#include <string.h>
#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mach-o/nlist.h>

typedef uint32_t (*acg_dyld_count_t)(void);
typedef const char *(*acg_dyld_name_t)(uint32_t);
typedef const struct mach_header *(*acg_dyld_header_t)(uint32_t);
typedef intptr_t (*acg_dyld_slide_t)(uint32_t);

static acg_dyld_count_t  acg_real_count_fn(void)
{
    static acg_dyld_count_t f;
    if (!f) f = (acg_dyld_count_t)dlsym(RTLD_DEFAULT, "_dyld_image_count");
    return f;
}
static acg_dyld_header_t acg_real_header_fn(void)
{
    static acg_dyld_header_t f;
    if (!f) f = (acg_dyld_header_t)dlsym(RTLD_DEFAULT, "_dyld_get_image_header");
    return f;
}
static acg_dyld_slide_t acg_real_slide_fn(void)
{
    static acg_dyld_slide_t f;
    if (!f) f = (acg_dyld_slide_t)dlsym(RTLD_DEFAULT, "_dyld_get_image_vmaddr_slide");
    return f;
}

static int acg_rebind_in_image(const struct mach_header_64 *hdr,
                               const char *name, void *repl, void **orig_out)
{
    const struct load_command *lc = (const struct load_command *)(hdr + 1);
    const struct symtab_command *symtab = 0;
    const struct dysymtab_command *dysym = 0;
    uint64_t text_vmaddr = 0;
    int have_text = 0;

    for (uint32_t i = 0; i < hdr->ncmds; i++) {
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
            if (!strcmp(seg->segname, "__TEXT")) { text_vmaddr = seg->vmaddr; have_text = 1; }
        } else if (lc->cmd == LC_SYMTAB) {
            symtab = (const struct symtab_command *)lc;
        } else if (lc->cmd == LC_DYSYMTAB) {
            dysym = (const struct dysymtab_command *)lc;
        }
        lc = (const struct load_command *)((const char *)lc + lc->cmdsize);
    }

    if (!symtab || !dysym || symtab->nsyms == 0) return 0;

    /* Runtime address that corresponds to vmaddr 0 for this image. */
    uintptr_t base = (uintptr_t)hdr - (have_text ? (uintptr_t)text_vmaddr : (uintptr_t)0);

    const uint32_t *indirect = (const uint32_t *)(base + dysym->indirectsymoff);
    const struct nlist_64 *syms = (const struct nlist_64 *)(base + symtab->symoff);
    const char *strtab = (const char *)(base + symtab->stroff);

    int hits = 0;
    lc = (const struct load_command *)(hdr + 1);

    for (uint32_t i = 0; i < hdr->ncmds; i++) {
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
            const struct section_64 *sec = (const struct section_64 *)(seg + 1);

            for (uint32_t s = 0; s < seg->nsects; s++, sec++) {
                uint32_t type = sec->flags & SECTION_TYPE;
                if (type != S_LAZY_SYMBOL_POINTERS && type != S_NON_LAZY_SYMBOL_POINTERS)
                    continue;
                if (sec->size < sizeof(void *)) continue;

                uint32_t nslots = (uint32_t)(sec->size / sizeof(void *));
                uint32_t first = sec->reserved1;
                void **slots = (void **)(base + (uintptr_t)sec->addr);

                for (uint32_t k = 0; k < nslots; k++) {
                    uint32_t sidx = indirect[first + k];
                    if (sidx & (INDIRECT_SYMBOL_LOCAL | INDIRECT_SYMBOL_ABS)) continue;
                    if (sidx >= symtab->nsyms) continue;

                    const char *sname = strtab + syms[sidx].n_un.n_strx;
                    if (strcmp(sname, name) != 0) continue;

                    void *cur = slots[k];
                    if (!cur || cur == repl) continue;

                    if (orig_out && !*orig_out) *orig_out = cur;

                    acg_make_writable(&slots[k], sizeof(void *));
                    slots[k] = repl;
                    hits++;
                }
            }
        }
        lc = (const struct load_command *)((const char *)lc + lc->cmdsize);
    }

    return hits;
}

int acg_rebind(const char *name, void *repl, void **orig_out)
{
    if (!name || !repl) return 0;

    acg_dyld_count_t count = acg_real_count_fn();
    acg_dyld_header_t header = acg_real_header_fn();
    acg_dyld_slide_t slide = acg_real_slide_fn();
    if (!count || !header) return 0;

    int total = 0;
    uint32_t n = count();
    for (uint32_t i = 0; i < n; i++) {
        const struct mach_header_64 *mh = (const struct mach_header_64 *)header(i);
        if (!mh || mh->magic != MH_MAGIC_64) continue;
        (void)slide;
        total += acg_rebind_in_image(mh, name, repl, orig_out);
    }
    return total;
}
