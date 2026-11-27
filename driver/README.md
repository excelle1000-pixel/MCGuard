# MCGuardKernel

WDM driver that prevents foreign processes from obtaining the handle rights used
to inject into, read, suspend, or hijack a protected game:

**Process handles**
- `PROCESS_VM_WRITE`
- `PROCESS_VM_OPERATION`
- `PROCESS_CREATE_THREAD`
- `PROCESS_SUSPEND_RESUME`
- `PROCESS_VM_READ` (configurable; current default strips it)

**Thread handles**
- `THREAD_SET_CONTEXT`
- `THREAD_SET_INFORMATION`
- `THREAD_SUSPEND_RESUME`
- `THREAD_TERMINATE`

It registers `ObRegisterCallbacks` on both `PsProcessType` and `PsThreadType`
(create + duplicate). The guardian calls `IOCTL_PROTECT` while the JVM is **still
suspended**, and the driver also protects the guardian process itself. Existing
handles held by the launcher are not affected, so the Stop path still works.

## Overlay compatibility

Discord/Medal inject through their own signed processes. The guardian verifies
those processes against the same install-root + version + signer + SHA-256
database as the overlay DLLs, then calls `IOCTL_ALLOW_PID`. Only then does the
driver let that opener through. The allowlist is cleared automatically on process
exit.

## Build

```powershell
./build.ps1
```

`MCGuard.sln`'s `build.ps1` also builds and packages the driver into
`dist2\driver\bin\MCGuardKernel.sys` automatically (use `-SkipDriver` to skip).
If the destination already has a valid signed driver, the build keeps it; use
`-ForceDriver` to replace it with a newly built unsigned binary.

The link step includes `/INTEGRITYCHECK`. That PE flag is required before Windows
will accept `ObRegisterCallbacks` from the image. Test signing can load the
driver but may still refuse callback registration; a Microsoft-attested build is
the production path.

Requires the Windows SDK/WDK (10.0.26100) and MSVC. Direct `cl`/`link` build;
no WDK MSBuild integration required.

## Load (test signing)

A kernel driver must be signed. For local testing:

1. Elevated shell:
   ```cmd
   bcdedit /set testsigning on
   ```
2. Secure Boot must be **off**; Memory Integrity/HVCI may also block test-signed
   drivers — disable it if `sc start` fails.
3. Reboot.
4. Elevated:
   ```powershell
   .\install.ps1                 # demand-start
   .\install.ps1 -SystemStart    # SERVICE_SYSTEM_START (matches Vanguard's Start=1)
   ```

   Both use `ErrorControl=ignore` so a failed load never affects boot.
   `-SystemStart` requires a properly signed driver and a reboot; demand-start is
   the safer default for an unsigned build.

Check:

```powershell
.\status.ps1
sc.exe query MCGuardKernel
```

The guardian reports the driver state at game start:

- `Kernel protection: Active` — driver loaded, callbacks registered.
- `Kernel protection: Degraded` — loaded, but `ObRegisterCallbacks` failed
  (usually signing/ELAM policy). User-mode detection remains.
- `Kernel protection: Unsupported` — no driver; user-mode only.

If the control device is missing, the launcher offers the **UAC elevated
supervisor fallback** at startup. That is not a LocalSystem service and does not
provide kernel-level protection; it simply runs the supervisor/game elevated.

## Gate limitation

`PROTECT` is currently gated by caller image name (`\MCGuard.Guardian.exe`),
caller PID, and the first-caller gate. Before production, replace the name check
with a signed-image / pinned-hash check or an admin-only device ACL plus a
service-owned launch path. The control device is still world-open so the
non-elevated guardian can use it.

## Production

`ObRegisterCallbacks` on process objects is a privileged facility. Plan for an
EV code-signing certificate and Microsoft attestation/WHQL signing, and test on
a VM first. Kernel bugs are BSODs.

## Uninstall

```powershell
./uninstall.ps1
bcdedit /set testsigning off
```
