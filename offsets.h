#ifndef ACEGUARD_OFFSETS_H
#define ACEGUARD_OFFSETS_H

/* Function offsets inside anogs.dylib, read out of the IDA (Hex-Rays) dump.
 * Addresses are relative to the image base (sub_XXXXX == offset XXXXX).
 * These match the anogs build the dump came from. */

#define ANOGS_OFF_JAILBREAK_DIALOG      0x000C1C90u  /* pops "device has been jailbroken" UI */
#define ANOGS_OFF_JAILBREAK_TRIGGER     0x000C1C30u  /* decides to show that UI */
#define ANOGS_OFF_JB_PATH_SCAN          0x0014AA60u  /* stat/lstat of Cydia/sshd/MobileSubstrate... */
#define ANOGS_OFF_JB_PATH_STATFS        0x0014AD58u  /* access() + statfs() helper (returns 1 = found) */
#define ANOGS_OFF_PTRACE_DENY_ATTACH    0x0003D2B8u  /* ptrace(PT_DENY_ATTACH) probe */
#define ANOGS_OFF_PTRACE_SYSCTL         0x0003D20Cu  /* sysctl KERN_PROC -> kp_proc.p_flag & P_LTRACED */
#define ANOGS_OFF_REPORT_DISPATCH       0x0011327Cu  /* maps scan error codes -> "ms_*" report events */
#define ANOGS_OFF_REPORT_EMIT           0x001130B8u  /* emits one report record */
#define ANOGS_OFF_CHECK_GATE            0x0020F2D4u  /* sub_20F2D4: named check enable gate */
#define ANOGS_OFF_MVM_SCAN              0x00217F74u  /* memory (vm) scanner */
#define ANOGS_OFF_MVM_BKPROC            0x0021301Cu  /* "mvm_bk_proc" check */
#define ANOGS_OFF_MVM_CHECKENV          0x00218814u  /* "mvm_checkenv" check */
#define ANOGS_OFF_HIDDEN_IMAGE_SCAN     0x00091CE8u  /* vm_region walk for Mach-O headers (bypasses dyld API) */
#define ANOGS_OFF_ENV_SCAN              0x00008EE0u  /* env/jailbreak path/process scan, returns 1 = hit */
#define ANOGS_OFF_IMAGE_NAME_WRAP       0x00091AB0u  /* wrapper: _dyld_get_image_name() with hidden-list path */
#define ANOGS_OFF_IMAGE_HEADER_WRAP     0x0009191Cu  /* wrapper: _dyld_get_image_header() */

#endif
