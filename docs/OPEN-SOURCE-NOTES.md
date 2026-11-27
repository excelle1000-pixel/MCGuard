# Open-source anticheat research

Reviewed three public projects to see what transfers to MCGuard (Windows,
Minecraft Java). **No code was copied**; licenses differ and the useful part is
technique/API selection.

| Project | Platform | License | Relevant? |
|---|---|---|---|
| [donnaskiez/ac](https://github.com/donnaskiez/ac) | Windows kernel + user module (C) | **AGPL-3.0** | **High** — same OS/kernel model |
| [TLAC](https://github.com/TuncorReUnion/TLAC-MODERN-LOCAL-ANTI-CHEAT-REUNIONED) | Linux user-space + eBPF + Rust | MIT | Medium — signature/content model |
| [Cortex-AC](https://github.com/NeonFennec94/Cortex-AC-Real-Kernel-Level-Anti-Cheat-for-Linux) | Linux LSM + eBPF | none stated | Low — concepts only |

> AGPL-3.0 means `donnaskiez/ac` code cannot be merged into MCGuard without
> making MCGuard AGPL. Only Windows APIs and architecture were studied.

## donnaskiez/ac (Windows kernel)

Its README lists: attached-thread detection, module `.text` integrity, NMI/APC/DPC
stackwalking, return-address exception hook detection, chained `.data` pointer
detection, handle stripping via object callbacks, process handle-table
enumeration, system-module/device verification, CID-table removal detection,
driver dispatch validation, HWID, EPT-hook and hypervisor detection, dynamic
import resolution/encryption, PCI configuration scanning.

**Already aligned with MCGuard**

- `ObRegisterCallbacks` handle stripping (ours strips VM_WRITE/VM_OPERATION/
  CREATE_THREAD; now also VM_READ).
- Protect-while-suspended timing (ours is stronger: the JVM is suspended when
  the IOCTL is issued).
- User-mode module/integrity reporting.

**Adopted (independently implemented)**

1. **Process exit cleanup** — `PsSetCreateProcessNotifyRoutine` removes a PID
   from the protected set, avoiding PID reuse.
2. **`PROCESS_VM_READ` stripping** — blocks external memory readers/debuggers,
   the Windows analogue of Cortex's ptrace block. Configurable via
   `ProtectionFlags.BlockVmRead`.
3. **Though not kernel-side, `.text` integrity in user mode** — `TextIntegrityCheck`
   compares `jvm.dll`, `glfw.dll`, `lwjgl.dll`, `vulkan-1.dll` `.text` against
   disk every 5 s (disk hashes cached by mtime). Inline hooks/trampolines change
   those bytes. Verified stable on a live Vape-injected JVM.
4. **Existing-handle enumeration** — `IOCTL_QUERY_HANDLES` resolves
   `ZwQuerySystemInformation` dynamically and walks
   `SystemExtendedHandleInformation` for foreign handles to the protected PID.
   Implemented independently (their `ExEnumHandleTable` + EPROCESS offset
   approach was not copied). Report-only for now.
5. **Wildcard byte-signature scanning** (TLAC idea, own implementation) —
   `SignatureCheck` scans private executable memory for `signatures.json` rules
   (`4D 5A 90 00 03 00 00 00`, `??` wildcards). Verified against the live
   manual-mapped Vape image. Ships with an empty pack; operators add patterns.

**Roadmap / not yet adopted**

- Attached-thread detection via `KTHREAD`/`KAPC_STATE` (detects a foreign thread
  that called `KeStackAttachProcess` into the game). Needs version-specific
  offsets; skipped for BSOD risk until it can be tested in a VM.
- `PsSetCreateThreadNotifyRoutine` + CID-table validation for remote threads.
- Driver dispatch/import hardening and dynamic, encrypted import resolution.
- NMI/APC/DPC stackwalking, EPT/hypervisor checks: out of scope (high BSOD risk,
  hypervisor arms race).

## TLAC (Linux, Rust + eBPF + AI)

- **Signature format**: JSON rules with **wildcard byte patterns**
  (`F3 0F 59 ?? ...`), `memory_regions`, `severity`, `min_confidence`.
  Portable idea: add a byte-pattern scanner to MCGuard's private executable
  memory (complements the PE-header check for header-wiped mappings). Not yet
  implemented; the `detections.json` schema is the natural home.
- **Self-integrity (SHA-256)** and **HWID bans**: MCGuard already has a signed
  file manifest and a hashed hardware ID (weaker: no SMBIOS/TPM).
- **AI behavioral model**: features are Linux syscall ratios (`openat`, `execve`,
  `ptrace`, `clone`); not applicable to a Java game on Windows.
- **eBPF**: Linux-only.

## Cortex-AC (Linux LSM + eBPF)

- Blocks `ptrace`, `LD_PRELOAD`/`dlopen` injection, and anonymous `PROT_EXEC`
  mappings, and kills on detection.
- Windows mapping of those ideas:
  - ptrace/gdb → strip `PROCESS_VM_READ` (done).
  - anonymous executable mappings → strip `PROCESS_VM_OPERATION`/`VM_WRITE`
    (done); detection fallback already scans private executable memory.
  - signed kernel component → same signing constraint we documented.
- No license file: concepts only.

## Where MCGuard is already ahead of these references

- **Manual-map detection**: scans private executable memory for `MZ`/`PE` and
  flags threads starting in unbacked executable memory. None of the three does
  this exact check in a portable way (donnaskiez relies on kernel/EPT paths).
- **JNI-aware analysis**: we identified `JNI_GetCreatedJavaVMs` as the cheat's
  gateway; a JNI gate is possible without a driver hook.
- **Anti-targeting**: staged/renamed JVM image and randomized window title.
- **Content packs**: `detections.json` (process/module/argv rules).

## Priority list

1. Attached-thread detection (fills the “kernel attach” gap; needs offsets).
   The Vanguard spec's caller gate and BYOVD blocklist were adopted instead —
   see `docs/VANGUARD-SPEC-NOTES.md`.
2. Driver import hardening (dynamic resolution + encrypted pointers).
3. Stronger HWID (SMBIOS/TPM) if bans matter.
4. Only then consider hypervisor/EPT detection.
