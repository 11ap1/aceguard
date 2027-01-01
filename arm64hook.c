#include "arm64hook.h"

#include <string.h>
#include <sys/types.h>
#include <unistd.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>

void acg_make_writable(void *addr, size_t len)
{
    if (!addr || !len) return;

    long pg = sysconf(_SC_PAGESIZE);
    if (pg <= 0) pg = 0x4000;

    uintptr_t start = ((uintptr_t)addr) & ~((uintptr_t)pg - 1);
    uintptr_t end   = (((uintptr_t)addr) + len + (uintptr_t)pg - 1) & ~((uintptr_t)pg - 1);

    /* VM_PROT_COPY forces a private copy of a shared-cache page so we never
     * scribble on pages other processes (or the shared cache) can see. */
    vm_protect(mach_task_self(), (vm_address_t)start, (vm_size_t)(end - start),
               0, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY | VM_PROT_EXECUTE);
}

uint32_t acg_read_u32(const void *addr)
{
    if (!addr) return 0;
    return *(const uint32_t *)addr;
}

int acg_patch_jump(void *target, void *dest)
{
    if (!target || !dest) return 0;

    uint32_t *p = (uint32_t *)target;

    /* ldr x16, #8 ; br x16 ; <8 byte target> */
    if (p[0] == 0x58000050u && p[1] == 0xD61F0200u) {
        uint64_t cur = ((uint64_t)p[3] << 32) | (uint64_t)p[2];
        return cur == (uint64_t)(uintptr_t)dest ? -1 : 0;
    }

    /* Refuse to touch something that does not look like a function entry. */
    if (p[0] == 0 || p[0] == 0xFFFFFFFFu) return 0;

    acg_make_writable(target, 16);

    uint32_t code[4];
    code[0] = 0x58000050u;                                   /* ldr x16, #8 */
    code[1] = 0xD61F0200u;                                   /* br  x16      */
    code[2] = (uint32_t)((uint64_t)(uintptr_t)dest & 0xFFFFFFFFu);
    code[3] = (uint32_t)((uint64_t)(uintptr_t)dest >> 32);

    memcpy(target, code, sizeof(code));
    __builtin___clear_cache((char *)target, (char *)target + 16);

    return 1;
}
