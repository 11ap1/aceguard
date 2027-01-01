#ifndef ACEGUARD_ARM64HOOK_H
#define ACEGUARD_ARM64HOOK_H

#include <stddef.h>
#include <stdint.h>

/* Make a code page writable (private COW copy) so we can patch it. */
void acg_make_writable(void *addr, size_t len);

/* Overwrite the first 16 bytes of `target` with an absolute branch to `dest`.
 * Returns 1 on success, 0 if the site looks wrong, -1 if already patched to
 * the same destination. No trampoline: the original body is never called. */
int acg_patch_jump(void *target, void *dest);

/* Read a 32-bit little-endian word at addr (defensive helper). */
uint32_t acg_read_u32(const void *addr);

#endif
