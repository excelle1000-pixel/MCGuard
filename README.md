# MCGuard

A **clean-room, Vanguard-inspired anticheat stack for Minecraft: Java Edition**.

MCGuard is *not* a port of Riot's Vanguard and contains no Riot code. It borrows
the one architectural property that makes Vanguard effective: **the game is
supervised by a separate process that owns it, and the game cannot run without
that supervisor.** Everything else is built from scratch for a Java game.

```
┌──────────────────────────────────────────────────────────────────┐
│  MCGuard.Launcher.exe  (WinForms UI, user context)               │
│   • verifies its own files against manifest.json                 │
│   • builds the vanilla command line from versions/<id>/<id>.json │
│   • spawns the guardian, authenticates over a named pipe         │
│   • sends LaunchRequest + heartbeats, displays live verdicts     │
└───────────────┬──────────────────────────────────────────────────┘
                │  \\.\pipe\mcguard-<launcherPid>  (newline JSON)
                ▼
┌──────────────────────────────────────────────────────────────────┐
│  MCGuard.Guardian.exe  (out-of-process, owns the game)           │
│   • CreateProcess(CREATE_SUSPENDED) → Job(kill-on-close) → Resume│
│   • monitors modules / debugger / JVMTI attach / cheat processes │
│   • validates classpath hashes + forbidden JVM args              │
│   • heartbeat watchdog: silent launcher ⇒ game is killed         │
│   • guardian death ⇒ job object tears down the JVM               │
└───────────────┬──────────────────────────────────────────────────┘
                │  owns
                ▼
        javaw.exe  (Minecraft)
```

## What this is / isn't

| | |
|---|---|
| ✅ Launcher + external guardian process | ❌ A mod / Fabric / Forge plugin |
| ✅ "No guardian → no game" enforcement | ❌ Riot Vanguard, or a rebrand of it |
| ✅ Module, debugger, attach, tool detection | ❌ A loaded kernel driver (built/packaged, not auto-loaded) |
| ✅ Signed file manifest for the launcher | ❌ Server-side authority (single-player/local policy only) |

## Layout

```
MCGuard.sln
Directory.Build.props
build.ps1                     publish launcher + guardian into dist2/
guard.config.json             guardian policy template
tools/New-Manifest.ps1        build + optionally HMAC-sign manifest.json
tools/Build-OverlayDb.ps1     discover Discord/Medal builds and pin their hashes
src/
  MCGuard.Shared/             wire protocol, config, hashing, manifest, pipe framing
  MCGuard.Guardian/           the out-of-process agent
    Native/                   CreateProcess(suspended), Job objects, Toolhelp,
                              debugger probes, Authenticode
    Checks/                   module / debugger / attach / tool / child checks
  MCGuard.Launcher/           WinForms launcher + vanilla command builder
  MCGuard.Kernel/             IProcessProtection seam + IOCTL contract
driver/                      WDM driver source; not shipped/loaded in dist2
docs/
  ARCHITECTURE.md
  THREAT-MODEL.md
  KERNEL-SLOT.md
  VANGUARD-NOTES.md      static observations + capability matrix
  OPEN-SOURCE-NOTES.md   what was adopted from three public anticheats
  VANGUARD-SPEC-NOTES.md what was adopted from the Vanguard behavioural spec
  OVERLAYS.md            Discord/Medal compatibility + bypass analysis
  MOUSE-POLLING.md       raw-input timing analysis and false-positive policy
```

## Build

Requires the **.NET 8 SDK** (Windows). One command:

```powershell
./build.ps1
```

Then run `dist2\MCGuard.Launcher.exe`, pick your `.minecraft` folder, choose an
installed version, and press **Launch guarded**.

The solution builds clean (`0 warnings, 0 errors`) with SDK 8.0.428, and the
guardian is covered by three automated tests:

```powershell
powershell -ExecutionPolicy Bypass -File tools/Smoke-Test.ps1
powershell -ExecutionPolicy Bypass -File tools/Rejection-Test.ps1
powershell -ExecutionPolicy Bypass -File tools/External-Cheat-Test.ps1
```

- `Smoke-Test` drives the real pipe protocol, starts a real JDK running a
  short-lived Java program, verifies it is running under the guardian, then
  shuts down and asserts the game was terminated.
- `Rejection-Test` launches with a forbidden `-javaagent:` argument and asserts a
  violation is reported, no process is spawned, and the guardian exits.
- `External-Cheat-Test` proves the two external paths: a dropped `vape.jar` is
  flagged as an artifact, and a live JVMTI attach is refused (the JVM runs with
  `-XX:+DisableAttachMechanism`) and detected via a 200 ms `.attach_pid` watch.

`build.ps1` also builds and packages the WDM driver into the output folder's
`driver\` directory (use `-SkipDriver` when the WDK is unavailable), runs
`tools/Build-OverlayDb.ps1` to discover installed Discord/Medal versions from
the uninstall registry, and writes the signed-overlay hash database into the
output folder. Rebuild after an overlay update. If the output folder already
contains a valid signed driver, the build keeps it; use `-ForceDriver` to replace
it with a newly built unsigned one.

It also strips PDBs and regenerates `manifest.json` automatically, so a rebuild
does not leave the launcher blocking on a stale manifest.

Generate (and optionally sign) an integrity manifest for `dist2/`:

```powershell
./tools/New-Manifest.ps1 -Key "your-hmac-key"   # omit -Key for unsigned
```

## How enforcement works

1. When `manifest.json` is present, the launcher verifies its own install and
   refuses to launch on a changed/missing/extra file; it also rejects a bad
   manifest signature instead of silently skipping the hash check. A build
   without a manifest is treated as a development build.
2. It starts `MCGuard.Guardian.exe` with a one-time token passed through the
   child environment (not argv) and its own PID, then authenticates over a
   per-launcher named pipe.
3. The guardian validates the launcher-supplied Java path (signed JDK
   `java.exe`/`javaw.exe`, signed sibling `jvm.dll`, real Java version info),
   the version id, the exact `versions/<id>/natives` path, and that every
   classpath entry stays under the game directory.
4. It creates `javaw.exe` **suspended**, assigns it to a Job Object configured
   with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` (refusing to launch if assignment
   fails), and only then resumes it.
5. The game receives a rebuilt environment that drops `JAVA_TOOL_OPTIONS`,
   `JDK_JAVA_OPTIONS`, `_JAVA_OPTIONS`, `CLASSPATH`, `JAVA_*`/`JDK_*`,
   `MCGUARD_*`, and CLR/.NET profiling/startup-hook variables.
6. Every 2 s the guardian re-checks modules, debugger state, JVMTI attach files,
   known tool processes, and child processes. Module/memory/text/signature
   checks wait for `startupGraceMs`; debugger/attach/tool checks do not.
7. The launcher heartbeats every 3 s and expects a guardian heartbeat every 1 s.
   Silence for 15 s, a dead launcher, a suspended guardian (10 s without a
   guardian heartbeat), a broken pipe, or a guardian crash all end with the JVM
   terminated by the kernel job — not by cooperative code inside the game.

## Configuration

`guard.config.json` (created automatically next to the binaries) and a sibling
`detections.json` content pack:

| Key | Meaning |
|---|---|
| `allowedModuleDirectories` | Extra trusted roots for loaded DLLs |
| `allowedJarHashes` | SHA-256 allowlist for classpath jars (empty = not enforced) |
| `knownCheatProcesses` | Image names treated as violations |
| `forbiddenJvmArgs` | Banned JVM flags (`-javaagent`, JDWP, attach listener, …) |
| `requireSignedModules` | Demand Authenticode on non-system DLLs |
| `requireSignedJava` | Require a trusted, approved JDK `java.exe` + `jvm.dll` (default true) |
| `enablePollingRateDetection` | Analyse raw mouse timing while the game is foreground (warning-only) |
| `allowedJavaSigners` | Signer-subject fragments accepted for the JVM |
| `terminateOnViolation` | Kill on first violation (default true) |
| `heartbeatTimeoutMs` | Launcher silence before the game is killed |
| `scanIntervalMs` | Check sweep cadence |
| `startupGraceMs` | Delay module/memory/text/signature and child checks while the JVM boots |

`detections.json` holds data-driven rules evaluated by `ContentCheck`:

```json
{ "rules": [
  { "id": "injector-generic", "scope": "process", "pattern": "injector",
    "severity": "violation", "description": "Injector process is running" },
  { "id": "overlay-steam", "scope": "module", "pattern": "gameoverlayrenderer",
    "severity": "warn", "description": "Steam overlay injected into the JVM" }
] }
```

Supported `scope` values: `process`, `module`, `argv`. Rules are merged with the
policy at load time, so detection content can ship independently of the binary.

Every session also writes an **HMAC-chained ledger** (`session-*.jsonl`) keyed by
the one-time handshake token; the chain head is reported on shutdown.

`signatures.json` adds wildcard byte patterns for private executable memory:

```json
{ "signatures": [
  { "id": "cheat-prologue", "pattern": "48 89 5C 24 ? 48 89 74 24 ?",
    "severity": "violation", "description": "Known cheat code pattern" }
] }
```

## Overlay compatibility (Discord / Medal)

Discord and Medal inject signed DLLs from user-writable folders. MCGuard
discovers each install and version from the uninstall registry, then requires
the loaded module to be under that install root, validly signed by the expected
vendor (`Discord Inc.` / Medal `B.V.`, covering `Medal B.V.` and older
`Ferox Games B.V.`), at the installed version, and matching the on-machine
`overlays.db.json` SHA-256 built by `tools/Build-OverlayDb.ps1` (run
automatically by `build.ps1`). That database also pins the signed overlay
injector `.exe` files; verified injector PIDs are passed to the driver so
Discord/Medal are not blocked by handle stripping. Unknown versions, a missing
database, wrong signers, and modified files are denied. Inline hooks
on GLFW/Vulkan are tolerated only when each patched branch resolves into the
verified overlay module; overlay binaries are themselves `.text`-verified, while
`jvm.dll`/`lwjgl.dll` remain strict. Details and bypass analysis are in
`docs/OVERLAYS.md`.

## Kernel protection (implemented)

`driver/MCGuardKernel` is a WDM driver, built and packaged into
`dist2\driver\bin\MCGuardKernel.sys` by `build.ps1`. It registers
`ObRegisterCallbacks` on process and thread objects and strips
`PROCESS_VM_WRITE`, `PROCESS_VM_OPERATION`, `PROCESS_CREATE_THREAD`,
`PROCESS_SUSPEND_RESUME`, `PROCESS_VM_READ`, and thread-context/suspend rights
from non-trusted openers. It also protects the guardian process itself. The
guardian protects the JVM **while it is still suspended** and reports blocked
opens as `[kernel]` violations.

Discord/Medal injector processes are verified by the guardian against the same
install-root + version + signer + SHA-256 database, then enrolled through
`IOCTL_ALLOW_PID` so the driver does not break overlays.

The guardian reports `Kernel protection: Active | Degraded | Unsupported`. The
driver is **not auto-loaded**: test signing/HVCI and admin installation are
explicit decisions. Use `dist2\driver\status.ps1` and `install.ps1`; production
needs an EV-signed/attested driver. See `driver/README.md` and
`docs/KERNEL-SLOT.md`.

## Elevated fallback

If `\\.\MCGuard` is absent at launcher startup, the launcher asks whether to
restart itself with UAC and run the guardian/game elevated. This is a
**supervisor fallback**, not a LocalSystem service: it protects against a
medium-integrity same-user injector but does not provide kernel handle
protection, and Discord/Medal overlays may not inject into the elevated game.
Choose No to continue with user-mode checks only.

## What was borrowed from Vanguard's design

Read-only inspection of the installed Vanguard build (services, PE imports,
section layout) is written up in `docs/VANGUARD-NOTES.md`. Three ideas were
portable and are now implemented:

1. **Content is not code** — `detections.json` (Vanguard: ~128 MB of data
   sections vs ~1.6 MB of code).
2. **Tamper-evident forensics** — the HMAC-chained session ledger (Vanguard:
   bugcheck reason callbacks).
3. **Signature-gated modules** — WinTrust/CNG allowlisting.

Deliberately *not* copied: boot-start driver, bugcheck-on-tamper, kernel handle
stripping without a driver, and hidden/obfuscated implementation.

## Blocking external cheats

Minecraft cheats inject from outside the game; the guardian attacks each path:

| Vector | Defense |
|---|---|
| `jcmd` / `jdb` / `VirtualMachine.attach` / `loadAgent` (JVMTI) | launched with `-XX:+DisableAttachMechanism`; `jcmd` fails with `AttachNotSupportedException` |
| Attach attempt | 200 ms watcher on `%TEMP%\.attach_pid<pid>` + `jcmd/jstack/...` process scan |
| Startup agent via environment (`JAVA_TOOL_OPTIONS`, `JDK_JAVA_OPTIONS`, `_JAVA_OPTIONS`, `CLASSPATH`) | `CreateProcessW` receives a rebuilt environment that drops those and other loader-hook variables |
| Launcher-supplied fake Java / outside paths | signed JDK executable + signed `jvm.dll`; version id sanitized; natives must be `versions/<id>/natives`; classpath must stay under the game directory |
| Native DLL dropped in `.minecraft` | only `versions/<id>/natives` is trusted, not the whole game tree |
| **Manual-mapped / reflective DLL** (no loader entry) | driver strips `VM_WRITE`/`VM_OPERATION`/`CREATE_THREAD`/`VM_READ`/`SUSPEND_RESUME` and thread-context rights; user-mode scan backs it up when no driver is loaded |
| Process-name / window-title targeting | staged runtime with a **random image name** per launch (`mcguard-rt-*/bin/mc<rand>.exe`); window title rewritten every second |
| Inline hooks / trampolines | `.text` of `jvm.dll`, `glfw/lwjgl`, `vulkan-1`, `opengl32`, `lwjgl_opengl` compared to disk every 5 s; overlay hooks only to the overlay's verified `.text` |
| Driver blocks Discord/Medal injection | Guardian verifies injector `.exe` against the same registry/version/signer/hash DB and calls `IOCTL_ALLOW_PID` | Only verified PIDs are allowed; driver never decides trust alone |
| Guardian suspended | launcher requires a guardian heartbeat every 1 s; 10 s of silence kills the guardian, closing the job and the game |
| Known cheat code bytes | `signatures.json` wildcard patterns scanned over private executable memory every 5 s |
| Synthetic mouse input (KMBox/Macku-style) | `RawMouseMonitor` reads `WM_INPUT` while the game is foreground, records dx/dy plus source device, and `PollingRateCheck` flags source changes, short-interval rate spikes, impossible bursts, or no-device packets | Warning-only; high polling rates are legitimate, multi-device setups exist, and a sophisticated emulator can add human-like jitter |
| BYOVD / abusable driver loaded | `blockedKernelDrivers` checked against loaded kernel modules every 15 s (warning only) |
| Known cheat files | `forbiddenArtifacts` rules (`vape*.jar`, `%APPDATA%\.vape*`, …) |
| Known cheat processes/modules | `knownCheatProcesses` + `detections.json` (`vape*`) |
| Signed system/AV modules | Windows/Program Files/Defender roots, plus exact `%TEMP%\jna-<digits>` / `jansi-<digits>` extraction folders |

### Why "disable JNI" is not possible

Minecraft's own LWJGL (OpenGL/OpenAL/GLFW) is JNI; turning JNI off breaks the
game. What can be done is deny **foreign** code access to JNI:

- block injection entirely (kernel driver: `ObRegisterCallbacks` on process
  handles / thread creation), or
- load a native **JNI gate** at startup that hooks `JNI_GetCreatedJavaVMs` (and
  optionally the `JNIEnv` lookup functions) and denies callers whose return
  address is not backed by a loader module.

Both are substantial; the kernel driver is the only true prevention. Class and
method names are fixed by the game, so "hiding methods" means denying lookups to
foreign callers, not renaming them.

**Residual risk:** manual mapping is now *detected* (PE image in private executable
memory + unbacked thread start), but it cannot be *prevented* in user mode; the
kernel driver in `docs/KERNEL-SLOT.md` is still required to block handle/thread
creation. Artifact names are configurable, so keep `detections.json` current.

A read-only diagnostic can run the full check set against a live pid without
owning or terminating it:

```powershell
dist2\MCGuard.Guardian.exe --diagnose --pid <pid> `
  --config dist2\guard.config.json `
  --natives "$env:APPDATA\.minecraft\versions\<ver>\natives"
```

## Honest limitations

- **Without the loaded driver, still user-mode only.** The driver is built and
  packaged, not auto-loaded. A same-user attacker can suspend/inject/kill the
  launcher or guardian when the driver is absent; the UAC elevated fallback
  raises that cost but is not a LocalSystem service. External memory read/write,
  input, and capture remain unprevented without the driver or a
  server/elevated broker. See `docs/KERNEL-SLOT.md`.
- **Local authority.** Nothing is attested to a server. For multiplayer you would
  add a signed session report and a server-side policy, exactly like Riot does.
- **Prototype signing.** `manifest.json` uses HMAC in this build; production must
  use RSA/ECDSA with an embedded public key and pin the signing key offline.
- **Detection ≠ prevention.** Module/process/attach checks raise the cost of
  cheating; they are not a proof system.

See `docs/THREAT-MODEL.md` for the full capability/residual-risk breakdown.

## License

MIT. See [LICENSE](LICENSE).
