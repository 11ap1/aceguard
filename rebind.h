#ifndef ACEGUARD_REBIND_H
#define ACEGUARD_REBIND_H

/* fishhook-style rebinding of an imported symbol inside every loaded image.
 * name: exact C symbol name (with leading underscore as it appears in nlist,
 *       e.g. "_dyld_image_count", "_stat", "_ptrace").
 * repl: our replacement.
 * orig_out: optional, receives the first original pointer we saw.
 * Returns number of GOT slots rewritten. */
int acg_rebind(const char *name, void *repl, void **orig_out);

#endif
