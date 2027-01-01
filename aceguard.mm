/*
 * aceguard — in-process cleanup for Tencent ACE / anogs environment checks.
 * Built as a plain dylib, injected into the app bundle.
 */

#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <errno.h>
#include <unistd.h>
#include <dlfcn.h>
#include <pthread.h>
#include <dirent.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>

#include "arm64hook.h"
#include "rebind.h"
#include "offsets.h"

/* ------------------------------------------------------------------ */
/*  saved real dyld entry points (must be read before we rebind)       */
/* ------------------------------------------------------------------ */

typedef uint32_t (*acg_dyld_count_t)(void);
typedef const char *(*acg_dyld_name_t)(uint32_t);
typedef const struct mach_header *(*acg_dyld_header_t)(uint32_t);
typedef intptr_t (*acg_dyld_slide_t)(uint32_t);

static acg_dyld_count_t  g_real_count;
static acg_dyld_name_t   g_real_name;
static acg_dyld_header_t g_real_header;
static acg_dyld_slide_t  g_real_slide;

static int g_self_index = -1;
static int g_patched = 0;
static uintptr_t g_anogs_base = 0;

/* ------------------------------------------------------------------ */
/*  dyld image list hiding                                             */
/* ------------------------------------------------------------------ */

static uint32_t acg_dyld_image_count(void)
{
    uint32_t c = g_real_count ? g_real_count() : 0;
    if (g_self_index >= 0 && (uint32_t)g_self_index < c) return c - 1;
    return c;
}

static const char *acg_dyld_get_image_name(uint32_t index)
{
    if (!g_real_name) return NULL;
    if (g_self_index >= 0 && (int)index >= g_self_index) index++;
    return g_real_name(index);
}

static const struct mach_header *acg_dyld_get_image_header(uint32_t index)
{
    if (!g_real_header) return NULL;
    if (g_self_index >= 0 && (int)index >= g_self_index) index++;
    return g_real_header(index);
}

static intptr_t acg_dyld_get_image_vmaddr_slide(uint32_t index)
{
    if (!g_real_slide) return 0;
    if (g_self_index >= 0 && (int)index >= g_self_index) index++;
    return g_real_slide(index);
}

/* ------------------------------------------------------------------ */
/*  path hiding (jailbreak artifacts listed in the anogs check)        */
/* ------------------------------------------------------------------ */

static const char *kHiddenExact[] = {
    "/Applications/Cydia.app",
    "/Applications/limera1n.app",
    "/Applications/greenpois0n.app",
    "/Applications/blackra1n.app",
    "/Applications/blacksn0w.app",
    "/Applications/redsn0w.app",
    "/Applications/Absinthe.app",
    "/Applications",
    "/Library/MobileSubstrate/MobileSubstrate.dylib",
    "/Library/MobileSubstrate/DynamicLibraries",
    "/usr/sbin/sshd",
    "/usr/include",
    "/System/Library/Caches/com.apple.factorydata/",
};
static const char *kHiddenPrefix[] = {
    "/var/jb",
    "/private/preboot",
    "/.procursus",
    "/usr/lib/frida",
    "/usr/lib/TweakInject",
    "/Library/TweakInject",
    "/var/mobile/Library/Sileo",
    "/etc/apt",
};

static int acg_is_hidden_path(const char *path)
{
    if (!path) return 0;

    for (unsigned i = 0; i < sizeof(kHiddenExact) / sizeof(kHiddenExact[0]); i++)
        if (!strcmp(path, kHiddenExact[i])) return 1;

    for (unsigned i = 0; i < sizeof(kHiddenPrefix) / sizeof(kHiddenPrefix[0]); i++) {
        size_t n = strlen(kHiddenPrefix[i]);
        if (!strncmp(path, kHiddenPrefix[i], n) &&
            (path[n] == '\0' || path[n] == '/')) return 1;
    }
    return 0;
}

typedef int (*acg_access_t)(const char *, int);
typedef int (*acg_stat_t)(const char *, struct stat *);
typedef FILE *(*acg_fopen_t)(const char *, const char *);
typedef DIR *(*acg_opendir_t)(const char *);
typedef char *(*acg_getenv_t)(const char *);

static acg_access_t  g_real_access;
static acg_stat_t    g_real_stat;
static acg_stat_t    g_real_lstat;
static acg_fopen_t   g_real_fopen;
static acg_opendir_t g_real_opendir;
static acg_getenv_t  g_real_getenv;

static int acg_access(const char *path, int mode)
{
    if (acg_is_hidden_path(path)) { errno = ENOENT; return -1; }
    if (!g_real_access) { errno = ENOENT; return -1; }
    return g_real_access(path, mode);
}

static int acg_stat(const char *path, struct stat *buf)
{
    if (acg_is_hidden_path(path)) { errno = ENOENT; return -1; }
    if (!g_real_stat) { errno = ENOENT; return -1; }
    return g_real_stat(path, buf);
}

static int acg_lstat(const char *path, struct stat *buf)
{
    if (acg_is_hidden_path(path)) { errno = ENOENT; return -1; }
    if (!g_real_lstat) { errno = ENOENT; return -1; }
    return g_real_lstat(path, buf);
}

static FILE *acg_fopen(const char *path, const char *mode)
{
    if (acg_is_hidden_path(path)) { errno = ENOENT; return NULL; }
    if (!g_real_fopen) { errno = ENOENT; return NULL; }
    return g_real_fopen(path, mode);
}

static DIR *acg_opendir(const char *path)
{
    if (acg_is_hidden_path(path)) { errno = ENOENT; return NULL; }
    if (!g_real_opendir) { errno = ENOENT; return NULL; }
    return g_real_opendir(path);
}

static int acg_env_name_hidden(const char *name)
{
    if (!name) return 0;
    if (!strncmp(name, "DYLD_", 5)) return 1;
    if (!strcmp(name, "JBROOT") || !strcmp(name, "JB_PROCESS") || !strcmp(name, "JBSWATCH")) return 1;
    if (strstr(name, "JAILBREAK") || strstr(name, "SUBSTRATE")) return 1;
    return 0;
}

static char *acg_getenv(const char *name)
{
    if (acg_env_name_hidden(name)) return NULL;
    if (!g_real_getenv) return NULL;
    return g_real_getenv(name);
}

/* ------------------------------------------------------------------ */
/*  ptrace / sysctl scrubbing                                          */
/* ------------------------------------------------------------------ */

typedef int (*acg_sysctl_t)(int *, u_int, void *, size_t *, void *, size_t);
typedef int (*acg_sysctlbyname_t)(const char *, void *, size_t *, void *, size_t);
typedef int (*acg_ptrace_t)(int, int, void *, void *);

static acg_sysctl_t       g_real_sysctl;
static acg_sysctlbyname_t g_real_sysctlbyname;
static acg_ptrace_t       g_real_ptrace;

static void acg_scrub_kinfo(void *buf, size_t *lenp)
{
    if (!buf) return;
    size_t len = lenp ? *lenp : 0;
    if (len < 0x40) return;                 /* kinfo_proc is 648 bytes */
    int *flag = (int *)((char *)buf + 0x20); /* kp_proc.p_flag */
    *flag &= ~0x800;                        /* clear P_LTRACED */
}

static int acg_sysctl(int *name, u_int namelen, void *oldp, size_t *oldlenp,
                      void *newp, size_t newlen)
{
    if (!g_real_sysctl) return -1;
    int r = g_real_sysctl(name, namelen, oldp, oldlenp, newp, newlen);
    if (r == 0 && oldp && namelen >= 3 && name[0] == CTL_KERN && name[1] == KERN_PROC)
        acg_scrub_kinfo(oldp, oldlenp);
    return r;
}

static int acg_sysctlbyname(const char *name, void *oldp, size_t *oldlenp,
                            void *newp, size_t newlen)
{
    if (!g_real_sysctlbyname) return -1;
    int r = g_real_sysctlbyname(name, oldp, oldlenp, newp, newlen);
    if (r == 0 && oldp && name && !strncmp(name, "kern.proc", 9))
        acg_scrub_kinfo(oldp, oldlenp);
    return r;
}

static int acg_ptrace(int request, int pid, void *addr, void *data)
{
    (void)request; (void)pid; (void)addr; (void)data;
    return 0;   /* pretend PT_DENY_ATTACH succeeded, never actually attach */
}

/* ------------------------------------------------------------------ */
/*  anogs direct patches (absolute jump, no trampoline needed)         */
/* ------------------------------------------------------------------ */

static uint64_t acg_stub_zero(void) { return 0; }
static uint64_t acg_stub_one(void)  { return 1; }

typedef struct {
    const char *name;
    uint32_t    off;
    void       *fn;
} acg_patch_t;

static const acg_patch_t kPatches[] = {
    { "jailbreak_dialog",   ANOGS_OFF_JAILBREAK_DIALOG,    (void *)acg_stub_zero },
    { "jailbreak_trigger",  ANOGS_OFF_JAILBREAK_TRIGGER,   (void *)acg_stub_zero },
    { "jb_path_scan",       ANOGS_OFF_JB_PATH_SCAN,        (void *)acg_stub_zero },
    { "jb_path_statfs",     ANOGS_OFF_JB_PATH_STATFS,      (void *)acg_stub_zero },
    { "ptrace_deny_attach", ANOGS_OFF_PTRACE_DENY_ATTACH,  (void *)acg_stub_zero },
    { "ptrace_sysctl",      ANOGS_OFF_PTRACE_SYSCTL,       (void *)acg_stub_zero },
    { "report_dispatch",    ANOGS_OFF_REPORT_DISPATCH,     (void *)acg_stub_zero },
    { "report_emit",        ANOGS_OFF_REPORT_EMIT,         (void *)acg_stub_zero },
    { "check_gate",         ANOGS_OFF_CHECK_GATE,          (void *)acg_stub_zero },
    { "mvm_scan",           ANOGS_OFF_MVM_SCAN,            (void *)acg_stub_zero },
    { "mvm_bk_proc",        ANOGS_OFF_MVM_BKPROC,          (void *)acg_stub_zero },
    { "mvm_checkenv",       ANOGS_OFF_MVM_CHECKENV,        (void *)acg_stub_one  },
    { "hidden_image_scan",  ANOGS_OFF_HIDDEN_IMAGE_SCAN,   (void *)acg_stub_one  },
    { "env_scan",           ANOGS_OFF_ENV_SCAN,            (void *)acg_stub_zero },
};

static uintptr_t acg_find_anogs(void)
{
    if (!g_real_count || !g_real_name || !g_real_header) return 0;

    uint32_t n = g_real_count();
    for (uint32_t i = 0; i < n; i++) {
        const char *nm = g_real_name(i);
        if (!nm) continue;
        if (strstr(nm, "anogs") || strstr(nm, "tersafe") || strstr(nm, "tsssdk"))
            return (uintptr_t)g_real_header(i);
    }
    return 0;
}

static void acg_apply_patches(uintptr_t base)
{
    int done = 0;
    for (unsigned i = 0; i < sizeof(kPatches) / sizeof(kPatches[0]); i++) {
        void *site = (void *)(base + (uintptr_t)kPatches[i].off);
        int r = acg_patch_jump(site, kPatches[i].fn);
        if (r != 0) done++;
    }
    if (done > 0) g_patched = 1;
}

static void acg_try_patch(void)
{
    if (g_patched) return;
    uintptr_t base = acg_find_anogs();
    if (!base) return;
    g_anogs_base = base;
    acg_apply_patches(base);
}

static void acg_on_image(const struct mach_header *mh, intptr_t slide)
{
    (void)mh; (void)slide;
    acg_try_patch();
}

/* ------------------------------------------------------------------ */
/*  init                                                               */
/* ------------------------------------------------------------------ */

static void acg_init(void)
{
    /* 1. grab the real dyld functions before anything is rebound */
    g_real_count  = (acg_dyld_count_t)dlsym(RTLD_DEFAULT, "_dyld_image_count");
    g_real_name   = (acg_dyld_name_t)dlsym(RTLD_DEFAULT, "_dyld_get_image_name");
    g_real_header = (acg_dyld_header_t)dlsym(RTLD_DEFAULT, "_dyld_get_image_header");
    g_real_slide  = (acg_dyld_slide_t)dlsym(RTLD_DEFAULT, "_dyld_get_image_vmaddr_slide");

    g_real_access   = (acg_access_t)dlsym(RTLD_DEFAULT, "_access");
    g_real_stat     = (acg_stat_t)dlsym(RTLD_DEFAULT, "_stat");
    g_real_lstat    = (acg_stat_t)dlsym(RTLD_DEFAULT, "_lstat");
    g_real_fopen    = (acg_fopen_t)dlsym(RTLD_DEFAULT, "_fopen");
    g_real_opendir  = (acg_opendir_t)dlsym(RTLD_DEFAULT, "_opendir");
    g_real_getenv   = (acg_getenv_t)dlsym(RTLD_DEFAULT, "_getenv");
    g_real_sysctl   = (acg_sysctl_t)dlsym(RTLD_DEFAULT, "_sysctl");
    g_real_sysctlbyname = (acg_sysctlbyname_t)dlsym(RTLD_DEFAULT, "_sysctlbyname");
    g_real_ptrace   = (acg_ptrace_t)dlsym(RTLD_DEFAULT, "_ptrace");

    /* 2. remember where we are in the image list */
    if (g_real_count && g_real_name) {
        uint32_t n = g_real_count();
        for (uint32_t i = 0; i < n; i++) {
            const char *nm = g_real_name(i);
            if (nm && (strstr(nm, "aceguard") || strstr(nm, "acg"))) { g_self_index = (int)i; break; }
        }
    }

    /* 3. rebind libc / dyld imports across all loaded images */
    acg_rebind("_dyld_image_count",           (void *)acg_dyld_image_count, NULL);
    acg_rebind("_dyld_get_image_name",        (void *)acg_dyld_get_image_name, NULL);
    acg_rebind("_dyld_get_image_header",      (void *)acg_dyld_get_image_header, NULL);
    acg_rebind("_dyld_get_image_vmaddr_slide",(void *)acg_dyld_get_image_vmaddr_slide, NULL);

    acg_rebind("_access",   (void *)acg_access, NULL);
    acg_rebind("_stat",     (void *)acg_stat, NULL);
    acg_rebind("_stat64",   (void *)acg_stat, NULL);
    acg_rebind("_lstat",    (void *)acg_lstat, NULL);
    acg_rebind("_lstat64",  (void *)acg_lstat, NULL);
    acg_rebind("_fopen",    (void *)acg_fopen, NULL);
    acg_rebind("_opendir",  (void *)acg_opendir, NULL);
    acg_rebind("_getenv",   (void *)acg_getenv, NULL);

    acg_rebind("_sysctl",        (void *)acg_sysctl, NULL);
    acg_rebind("_sysctlbyname",  (void *)acg_sysctlbyname, NULL);
    acg_rebind("_ptrace",        (void *)acg_ptrace, NULL);

    /* 4. patch anogs now if it is already mapped, and on every later image add */
    acg_try_patch();
    _dyld_register_func_for_add_image(acg_on_image);
}

static void *acg_watchdog(void *arg)
{
    (void)arg;
    for (int i = 0; i < 3000 && !g_patched; i++) {
        acg_try_patch();
        usleep(100 * 1000);
    }
    return NULL;
}

__attribute__((constructor)) static void aceguard_ctor(void)
{
    acg_init();

    pthread_t th;
    if (pthread_create(&th, NULL, acg_watchdog, NULL) == 0) {
        pthread_detach(th);
    }
}
