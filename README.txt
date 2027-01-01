aceguard — what it is
=====================

A small dylib that runs inside PUBG Mobile and neutralises the environment
checks of Tencent's ACE / anogs dylib (the one your IDA dump came from).

It does not touch game logic, aim, recoil, ESP — nothing gameplay related.
It only makes the "is this device clean / is something injected" checks
come back negative.

What it hooks
-------------
1. anogs internal functions (patched with an absolute branch at their entry,
   offsets taken from your dump, see offsets.h):

   0xC1C90  jailbreak warning dialog            -> ret 0
   0xC1C30  dialog trigger                       -> ret 0
   0x14AA60 jailbreak path scan (Cydia/sshd...)  -> ret 0
   0x14AD58 access()+statfs() helper             -> ret 0
   0x3D2B8  ptrace(PT_DENY_ATTACH) probe         -> ret 0
   0x3D20C  sysctl KERN_PROC / P_LTRACED check   -> ret 0
   0x11327C "ms_*" report dispatcher             -> ret 0
   0x1130B8 report emitter                       -> ret 0
   0x20F2D4 named-check enable gate              -> ret 0
   0x217F74 memory (vm) scanner                  -> ret 0
   0x21301C "mvm_bk_proc"                        -> ret 0
   0x218814 "mvm_checkenv"                       -> ret 1
   0x91CE8  hidden Mach-O scan (vm_region walk)  -> ret 1  (forces dyld path)
   0x8EE0   env/jailbreak scan                   -> ret 0

2. libc / dyld imports, rebound in every loaded image (GOT rewrite):
   _dyld_image_count / _dyld_get_image_name / _dyld_get_image_header /
   _dyld_get_image_vmaddr_slide  -> the dylib hides itself from the image list
   _access / _stat / _stat64 / _lstat / _lstat64 / _fopen / _opendir
                                 -> the known jailbreak paths return ENOENT
   _getenv                       -> DYLD_* / JBROOT / jailbreak env vars hidden
   _sysctl / _sysctlbyname       -> kp_proc.p_flag P_LTRACED bit cleared
   _ptrace                       -> returns 0, never attaches

How to build it (no computer needed — GitHub does it)
-----------------------------------------------------
1. Create a GitHub account (if you have none) and a new repository, e.g. "aceguard".
2. Upload every file in this folder to the repo root (you can do it from
   Safari on the iPad: github.com -> repo -> Add file -> Upload files).
   Keep the .github/workflows/build.yml path intact.
3. Open the repo on github.com -> Actions tab -> "build-aceguard" ->
   "Run workflow" button.
   (If you uploaded before creating the workflow file, push once more.)
4. Wait ~2-4 minutes. Open the finished run -> Artifacts ->
   download "aceguard-dylib" -> unzip -> you get aceguard.dylib.
5. Save it with the iOS Files app.

How to install it on the iPad (no jailbreak)
--------------------------------------------
You need three things:
  a) a decrypted PUBG Mobile .ipa that matches the anogs build your dump came from
     (version mismatch = hooks land on the wrong code = crash)
  b) a signing app on the iPad (E-Sign / 轻松签 / Scarlet / Feather)
  c) a certificate for signing: a free Apple ID works (7 days), a paid cert lasts longer

Steps in E-Sign (or any similar signer):
  1. Import the PUBG .ipa.
  2. Sign -> "Inject dylib" -> pick aceguard.dylib.
  3. Sign with your certificate.
  4. Install.
  5. After first launch open the game once, then restart it.

If the game crashes at launch right after injecting, the anogs build is almost
certainly not the one the offsets came from — see "Offsets" below.

Offsets
-------
offsets.h is written for exactly the anogs build you sent me (the dump).
If the game updates, re-dump anogs and re-read the function addresses; every
constant in offsets.h is just sub_XXXXX with the 0x prefix.

Safety guard in the code: acg_patch_jump() refuses to write to a site whose
first instruction is 0 or 0xFFFFFFFF, so a wrong offset is far more likely to
be a no-op than a crash — but a wrong offset inside a valid function still can
crash. Do one version at a time.

Note
----
Nothing client-side is a guarantee. PUBG also bans on server-side statistics
(hit ratios, headshot rates, reporting). This dylib only removes the device /
injection checks; it will not protect an account from statistical bans.
