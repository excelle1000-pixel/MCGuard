# Kernel component (implemented)

MCGuard ships an actual WDM driver: `driver/MCGuardKernel/MCGuardKernel.c`.
It is the only component that can **prevent** injection rather than detect it
after the fact. `build.ps1` compiles and packages it into
`dist2\driver\bin\MCGuardKernel.sys`; loading remains an explicit elevated
decision because test signing/HVCI prerequisites apply.

## What it does

- Registers `ObRegisterCallbacks` on `PsProcessType` and `PsThreadType`
  (`OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE`).
- For a protected PID, and any opener that is not the game itself, the guardian,
  an explicitly allowed overlay process, or System, it strips:
  - `PROCESS_VM_WRITE`
  - `PROCESS_VM_OPERATION`
  - `PROCESS_CREATE_THREAD`
  - `PROCESS_SUSPEND_RESUME`
  - `PROCESS_VM_READ` (blocks external memory readers/debuggers; configurable)
- For thread handles into a protected process it strips:
  - `THREAD_SET_CONTEXT`
  - `THREAD_SET_INFORMATION`
  - `THREAD_SUSPEND_RESUME`
  - `THREAD_TERMINATE`
- Records each attempted open (opener PID, target PID, requested access) in a
  ring buffer and reports it through `IOCTL_QUERY_VIOLATIONS`.
- Protects the guardian process itself, not only the game, from new same-user
  suspend/inject opens.
- `IOCTL_ALLOW_PID` lets the guardian enrol a verified Discord/Medal injector
  process. The guardian makes the signer/version/hash decision in user mode, then
  passes only the PID. Entries are removed automatically on process exit.
- `IOCTL_QUERY_HANDLES` walks the system handle table
  (`SystemExtendedHandleInformation`) for existing foreign handles to the
  protected game. Report-only: MCGuard does not close handles in another process.
- **Caller gate**: `PROTECT` requires the caller's image path to end with
  `\MCGuard.Guardian.exe` and `TrustedPid == caller`; all other state-changing
  IOCTLs require the gate PID. Callbacks are registered lazily on the first
  authorised `PROTECT`.

## Timing

The guardian calls `IOCTL_PROTECT` from `GameSupervisor` **while the JVM is still
suspended**, before `ResumeThread`. The game never executes a single instruction
unprotected. Overlay PIDs are enrolled at the same point, before resume.

## Device / IOCTL contract

```
\\.\MCGuard
IOCTL_PROTECT_PID       CTL_CODE(0x8000, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)
IOCTL_UNPROTECT_PID     ... 0x801 ...
IOCTL_QUERY_VIOLATIONS  ... 0x802 ...
IOCTL_QUERY_STATUS      ... 0x803 ...
IOCTL_QUERY_HANDLES     ... 0x804 ...
IOCTL_ALLOW_PID         ... 0x805 ...

ProtectRequest  { int ProcessId; int TrustedPid; uint Flags; }
KernelViolation { uint OpenerPid; uint TargetPid; uint Access; uint Flags; }
KernelStatus    { uint Version; uint State; uint CallbackStatus; uint ProtectedCount; }
```

The device gets a permissive DACL so the non-elevated guardian can open it.
Production should replace the image-name gate with a signature/hash check or an
admin-only device plus a service-owned launch path.

## Build

```powershell
driver\build.ps1
```

`build.ps1` invokes this automatically. Uses the installed WDK (10.0.26100) and
MSVC directly via `cl`/`link`.

## Load

See `driver/README.md`. In short:

1. Elevated: `bcdedit /set testsigning on` (Secure Boot off), reboot.
2. Elevated: `driver\install.ps1`.
3. `sc.exe query MCGuardKernel`.

Production requires an EV code-signing certificate and Microsoft
attestation/WHQL signing. `ObRegisterCallbacks` on process objects is a
privileged facility; if Windows refuses it (signing/ELAM policy) the driver
reports **Degraded** and user-mode detection remains.

## Elevation fallback

When the control device is missing, the launcher offers a UAC **elevated
supervisor fallback** at startup. It runs the guardian and game with the
elevated token. This is not a LocalSystem service and does not replace the
driver; it raises the bar against a same-user medium-integrity injector. Overlay
injection may be blocked by integrity levels.

## States reported by the guardian

| State | Meaning |
|---|---|
| `Active` | Driver loaded, callbacks registered, handle stripping live |
| `Degraded` | Driver loaded, `ObRegisterCallbacks` failed (signing/policy) |
| `Unsupported` | No driver; user-mode detection only |

## Limits

- Signed-driver requirements and HVCI mean this cannot ship unsigned.
- A kernel-mode cheat can fight a kernel-mode anticheat; that is an arms race.
- Kernel bugs are BSODs; test in a VM.
- The caller gate is still name/PID based; a same-user spoof remains possible on
  the world-open control device.
