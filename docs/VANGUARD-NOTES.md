# What Vanguard actually does (static observations)

Scope: read-only inspection of the **installed** artifacts in
`C:\Program Files\Riot Vanguard` on this machine. No decompilation, no
disassembly, no execution, no code copied. Everything below is either a
**verified fact** from file/service/PE metadata or an explicitly labelled
**inference**.

Vanguard product version observed: `1.19.3-23+20261124.162209`.

## 1. Facts

### 1.1 Files

| File | Size | Role (from version resource) |
|---|---|---|
| `vgk.sys` | 129.7 MB | Vanguard Kernel-mode Driver |
| `vgc.exe` | 175.2 MB | Vanguard User-mode Service |
| `vgm.exe` | 73.7 MB | Vanguard Module |
| `vgrl.dll` | 11.2 MB | Vanguard Launcher Library |
| `vgtray.exe` | 7.0 MB | Vanguard Tray |
| `log-uploader.exe` | 4.1 MB | log uploader |
| `uninstall.exe` | 0.2 MB | installer |

All core binaries are Authenticode-signed by `CN="Riot Games, Inc."` with an EV
code-signing certificate (verified with `Get-AuthenticodeSignature`: `Valid`).

### 1.2 Services

```
vgk : KERNEL_DRIVER, START_TYPE = SYSTEM_START, \??\C:\Program Files\Riot Vanguard\vgk.sys
vgc : WIN32_OWN_PROCESS, DEMAND_START, LocalSystem, C:\...\vgc.exe
```

`vgk` is a **boot-start** driver; `vgc` is a **LocalSystem** service. Both were
`Stopped` during this inspection.

### 1.3 `vgk.sys` PE facts

- x64, linker 14.44, subsystem Native, image size ~129 MB.
- **Size of code: 0x188000 (~1.6 MB)**. The remaining ~128 MB is data sections.

| Section | Raw size | Entropy (16 MB sample) | Note |
|---|---|---|---|
| `.text` | 1.6 MB | **7.807** | unusually high for plain code |
| `.rdata` | 60 KB | 6.15 | |
| `.data` | 17 KB | 5.98 | |
| `.grfn1` | **98.6 MB** | 6.52 | very large data blob, ~37% printable |
| `.riot0` | 2.8 MB | 7.36 | |
| `.riot1` | **31.6 MB** | 6.59 | ~39% printable |
| `.riot2` | 1.5 KB | 0.0 | |
| `.stub0` | 90 KB | 5.85 | |
| `.pdata` | 13 KB | 7.96 | |
| `.NT` | 24 KB | 0.0 | |
| `_ENTROPY` | 512 B | 0.0 | |

Static imports are **only three modules**:

- `cng.sys` — `BCryptVerifySignature`, `BCryptOpenAlgorithmProvider`, `BCryptHashData`, …
- `ntoskrnl.exe` — ~120 functions (see below)
- `HAL.dll` — `KeQueryPerformanceCounter`

Notable `ntoskrnl` imports:

```
MmGetSystemRoutineAddress   BCryptVerifySignature (via cng)
PsCreateSystemThread        IoQueueWorkItem / IoAllocateWorkItem
KeStackAttachProcess        MmBuildMdlForNonPagedPool / MmMapLockedPagesSpecifyCache
ZwQuerySystemInformation    RtlPcToFileHeader
KeRegisterBugCheckReasonCallback   KeBugCheckEx
IoCreateFileEx              ZwSetValueKey / ZwCreateKey
ObReferenceObjectByHandle   ExGetPreviousMode / ProbeForRead / ProbeForWrite
KeIpiGenericCall            KeQueryActiveProcessorCountEx
```

### 1.4 `vgc.exe` PE facts

Imports: `KERNEL32`, `ntdll`, `ADVAPI32`, `CRYPT32`, `bcrypt`, `WINTRUST`,
`WTSAPI32`, `IPHLPAPI`, `WS2_32`, `WLDAP32`, `USERENV`, `USER32`, `SHELL32`,
`ole32`, `VERSION`.

Notable functions:

```
OpenSCManagerW / CreateServiceW / StartServiceW / ControlService / QueryServiceStatus
WinVerifyTrust / CryptQueryObject / CryptMsgGetParam / CertVerifyTimeValidity
NtDeviceIoControlFile / NtQueryVirtualMemory / NtQueryInformationFile
CreateToolhelp32Snapshot / OpenProcess / NtCreateThreadEx
WTSEnumerateSessionsW / WTSQueryUserToken / WTSGetActiveConsoleSessionId
CreateProcessAsUserW / CreateProcessW / ShellExecuteExW
GetSystemFirmwareTable            AdjustTokenPrivileges / LookupPrivilegeValueW
CryptGenRandom / BCryptGenRandom  GetAdaptersAddresses (IPHLPAPI)
```

### 1.5 Host posture

`Win32_DeviceGuard`: VBS running (`2`), HVCI/Memory Integrity running
(`SecurityServicesRunning = {2}`). On this machine Vanguard coexists with HVCI.

### 1.6 String scan (bounded, ASCII + UTF-16)

Terms **not found** in `vgk.sys`: `ObRegisterCallbacks`,
`PsSetCreateProcessNotifyRoutineEx`, `PsSetLoadImageNotifyRoutine`,
`PsSetCreateThreadNotifyRoutine`, `FltRegisterFilter`, `CmRegisterCallback`.

Found: `MmGetSystemRoutineAddress`, `BCryptVerifySignature`, `KeBugCheckEx`,
`Etw`, plus short tokens `TPM`, `vmx`, `IDT`, `GDT` (low confidence — short
strings match unrelated data in a 136 MB image).
`Vanguard` appears as UTF-16; `vgk`/`Riot` appear both ways.

## 2. Inferences (not proven without decompilation)

| # | Inference | Basis | Confidence |
|---|---|---|---|
| 1 | Boot-start driver + LocalSystem service is a **self-protection and pre-game baseline** design: the driver is loaded before any game, and the service brokers privileged work. | `sc qc`, service types | High |
| 2 | The driver is **obfuscated/protected** and/or resolves sensitive APIs dynamically rather than importing them. | `.text` entropy 7.81; only 3 imported modules; callback APIs absent from imports *and* strings | Medium-high |
| 3 | Module/executable **allowlisting uses CNG signature verification** in-kernel (`BCryptVerifySignature`), and user-mode re-verifies with WinTrust/CRYPT32. | imports in both binaries | High |
| 4 | The driver **reads other processes' memory from kernel** (MDL mapping + `KeStackAttachProcess`) instead of relying on user-mode handles. | imports | High |
| 5 | **Forensic/tamper evidence on crash** via a bugcheck reason callback. | `KeRegisterBugCheckReasonCallback`, `KeBugCheckEx` | High |
| 6 | **Hardware/environment fingerprinting** (firmware tables, adapters, LDAP/domain). | `GetSystemFirmwareTable`, IPHLPAPI, WLDAP32 | Medium-high |
| 7 | **Session bridging**: the LocalSystem service launches/controls work in the interactive user session. | WTS token/session APIs, `CreateProcessAsUserW` | High |
| 8 | A large part of the product is **data/content**, not code (~128 MB of data sections, ~1.6 MB of code). | section sizes | High |
| 9 | Anti-debug is present in user mode (`IsDebuggerPresent`, `DebugBreak`) and likely in kernel (dynamic). | imports | Medium |

What I did **not** determine: the exact detection algorithms, the contents of
`.grfn1`/`.riot1`, whether a hypervisor is used on this build, or how the
network protocol is authenticated. Answering those requires decompilation, which
I am not doing.

## 3. Capability matrix: Vanguard vs MCGuard

| Capability | Vanguard | MCGuard | Notes |
|---|---|---|---|
| Out-of-process agent owns the game | yes | **yes** | Job object + suspended creation |
| Game dies if agent dies | yes | **yes** | `KILL_ON_JOB_CLOSE` |
| Binary signature verification | kernel CNG + user WinTrust | **yes (user WinTrust)** | `ModuleCheck` + `requireSignedModules` |
| Module allowlist by path | yes | **yes** | approved roots |
| Debugger detection | yes | **yes** | 3 probes |
| JVMTI/attach detection | n/a (not Java) | **yes** | `.attach_pid` + tool scan |
| Content-driven rules | yes (large) | **yes (new)** | `detections.json` |
| Tamper-evident session log | yes (crash callbacks) | **yes (new)** | HMAC-chained JSONL |
| Kernel handle stripping | yes | **slot only** | requires signed driver |
| Boot-start self-protection | yes | **no (by design)** | per-session launcher model |
| Hardware fingerprint | yes (firmware tables) | **partial (hashed)** | no SMBIOS read |
| Session bridging | yes (WTS) | **no** | launcher is already user-session |
| Network attestation/telemetry | yes (server-side) | **no** | needs a backend |
| Bugcheck on tamper | yes | **deliberately not** | a BSOD is unacceptable for a game |
| Hypervisor | possibly | **no** | out of scope |

## 4. What MCGuard adopted (implemented in this repo)

1. **Content is separate from code.** `detections.json` holds rules
   (`process` / `module` / `argv`), loaded and merged by `GuardConfig.Load`.
   This mirrors Vanguard's ~128 MB of data sections evaluated by ~1.6 MB of code.
2. **Tamper-evident forensics.** `SessionLedger` writes an HMAC-chained JSONL
   per session (`session-<utc>-<pid>.jsonl`), keyed by the one-time handshake
   token; the chain head is reported on shutdown.
3. **Privacy-preserving machine identity.** `HardwareId` hashes machine name,
   system-volume serial, CPU count, and OS version — the user-mode analogue of
   Vanguard's firmware-table fingerprint, without reading raw firmware.
4. **Signature-gated modules.** Already present via `WinVerifyTrust`; this is the
   same trust primitive Vanguard uses in user mode.
5. **Minimal, explicit interface.** The guardian's static surface is small and
   auditable, in contrast to Vanguard's protected blob.

## 5. What MCGuard deliberately does not copy

- **Boot-start driver**: a per-game launcher does not need to be resident from
  boot; boot persistence increases blast radius and requires signing.
- **Bugcheck-on-tamper**: crashing the whole OS is not an acceptable failure mode
  for a Minecraft launcher.
- **Kernel memory reading / handle stripping without a driver**: cannot be done
  safely from user mode; the contract is documented in `KERNEL-SLOT.md`.
- **Hidden/obfuscated implementation**: MCGuard stays readable and auditable.

## 6. Legal note

This document records interoperability observations for a clean-room design.
No Riot code, data, or binaries are included or redistributed. Do not use this
material to interfere with Vanguard, Valorant, or League of Legends.
