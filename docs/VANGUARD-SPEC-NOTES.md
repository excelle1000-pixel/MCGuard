# Vanguard spec — what was adopted

Source: `C:\Users\Owner\Documents\vanguard-analysis\VANGUARD-SPEC` (11 documents,
behavioural spec with `[O]` observed / `[D]` derived / `[I]` inferred / `[X]`
external / `[U]` unknown tags, based on two kernel dumps of
`vgk.sys 1.19.3-23`). This file records what changed in MCGuard because of it.

## Adopted

### 1. The gate (highest value)

The spec's central finding is that Vanguard's resistance comes from authorising
the caller **before** touching detection state, not from its obfuscation.

Implemented in `driver/MCGuardKernel`:

- `IOCTL_PROTECT` requires:
  - `request->TrustedPid == current PID`,
  - the caller image path (via `SeLocateProcessImageName`) ends with
    `\MCGuard.Guardian.exe`,
  - the gate PID is unset or already this caller.
- `IOCTL_UNPROTECT`, `IOCTL_QUERY`, `IOCTL_QUERY_HANDLES` are rejected with
  `STATUS_ACCESS_DENIED` unless the caller is the gate PID.
- **`ObRegisterCallbacks` is registered lazily** on the first authorised
  `IOCTL_PROTECT`, not in `DriverEntry`. An idle driver has no callbacks and no
  protected entries.
- `PsSetCreateProcessNotifyRoutine` clears the gate and all entries if the
  guardian exits.

**Limitation:** the gate uses image path + PID, not a cryptographic signature.
A process that names itself `MCGuard.Guardian.exe` and races the real guardian
could win the gate (DoS, not a bypass that survives). Production should sign the
guardian and use `CiCheckSignedFile` (kernel) / WinTrust (user), as the spec
describes. Documented rather than pretended.

### 2. Abusable-driver blocklist

The spec recovered Vanguard's only static policy list: 21 hardware-access
drivers abused for BYOVD (WinRing0, RTCore64, inpout, NTIOLib, ALSysIO, CPU-Z,
ATSZIO, GLCKIO2, EneTechIO, ASUS GIO, WinIo, AIDA64, NVFLASH, …).

Implemented in `DriverBlocklistCheck`:

- `EnumDeviceDrivers` + `GetDeviceDriverBaseNameW` over loaded kernel modules.
- Case-insensitive name match (with variants), deduplicated.
- **Warning**, not a kill: the spec explicitly warns that legitimate
  hardware-monitoring software loads these. Pair with hit accounting before
  acting.

### 3. Already aligned

- Handle gating via `ObRegisterCallbacks` (the spec's "handle gate" B1).
- Pull-based inspection from user mode (no hooks inside the game).
- Unbacked-executable / mapped-image attribution (our `ManualMapCheck`,
  `unbacked-thread`), which the spec calls the A4 prerequisite.
- Memory-vs-disk `.text` integrity for `jvm.dll`/GLFW/LWJGL/Vulkan.

## Not adopted, and why

| Spec item | Decision |
|---|---|
| Griffin VM / 98 MB obfuscation | The spec itself concludes obfuscation is not the resistance; huge cost, no security gain. |
| RC4 + nonce-bound IOCTLs | A same-user attacker can read the guardian's key. Without a signed caller and a real secret, it is theatre. Roadmap after signing. |
| Callback-free detection | Incompatible with *prevention*; the spec softens this claim (`[10.2] #13`). |
| Boot-start driver | Requires signing and increases blast radius. We protect the JVM while suspended, which closes the race without boot residency. |
| Telemetry ring / shared memory | Our HMAC-chained session ledger covers audit; a kernel ring is not needed at this scale. |
| IOMMU/VT-d, LBR, TPM, GDI capture, bugcheck-on-tamper | Out of scope: privacy, BSOD risk, and a hardware arms race. |
| Signed 128 KiB policy blob | We use JSON content packs; signing them is a roadmap item. |

## Caveats about the source

The spec is unusually honest: it retracts its own entropy/"encrypted blob"
claims, marks external claims `[X]`, and lists what was never recovered
(Griffin semantics, rule values, dispatch tables). Treat `[X]` material as
directional, not verified on this build. The 21-name blocklist is `[O]` and was
independently corroborated.

## Verification

- Driver compiles clean with the gate (17.4 KB).
- Blocklist test with a temporary `ntoskrnl` entry produced exactly one warning
  (`Abusable kernel driver loaded: ntoskrnl.exe`).
- Live Vape process still diagnosed as `manual-map` + `unbacked-thread`.
- Gate cannot be exercised without loading the driver (test signing + reboot).

## Next

1. Sign the guardian and switch the gate to a signature check.
2. Add nonce-bound IOCTLs once a secret exists that the caller cannot read.
3. Attached-thread detection (kernel `KAPC_STATE`) — deferred for BSOD risk.
