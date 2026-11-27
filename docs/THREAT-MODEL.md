# Threat model

## Asset
The integrity of a Minecraft: Java Edition session on one Windows machine.

## Adversary
A local user (same Windows account) who wants to run modified client code, inject
a cheat DLL, attach a debugger / JVMTI agent, or otherwise change game behaviour.

## Trust boundary

```
trusted:   MCGuard.Launcher.exe, MCGuard.Guardian.exe, guard.config.json,
           the kernel (Job Objects, handle access checks)
untrusted: javaw.exe and everything it loads, any other process, the network
```

The guardian never executes game code and never trusts data reported by the game.

## Attacks and mitigations

| Attack | Detection / mitigation | Residual risk |
|---|---|---|
| Kill the guardian to play unguarded | Job Object kill-on-close kills the JVM | None for this path — game dies with guardian |
| Kill the launcher, keep playing | Guardian watchdog sees dead parent / stale heartbeat | None for this path |
| Inject a DLL from `%TEMP%` | Module check: any module outside approved roots is a violation; JNA/Jansi trust is limited to exact `%TEMP%\jna-<digits>\*.dll` / `%TEMP%\jansi-<digits>\*.dll` | Attacker with enough privilege can also kill the guardian (kills game) |
| Startup agent via `JAVA_TOOL_OPTIONS` / `JDK_JAVA_OPTIONS` / `_JAVA_OPTIONS` / `CLASSPATH` | `CreateProcessW` receives a rebuilt environment; JVM/CLR loader-hook variables are removed | A vendor that requires an unsupported environment variable would fail; add it deliberately after review |
| Fake Java executable or launcher-supplied paths | Signed JDK `java.exe`/`javaw.exe` + signed `jvm.dll` from an approved vendor signer; version id sanitized; exact `versions/<id>/natives`; classpath must stay under the game directory | `requireSignedJava: false` weakens this to structural checks; unsigned custom JDKs need an explicit allowlist |
| Suspend the guardian | Launcher expects a guardian heartbeat every 1 s and kills it after 10 s of silence; job close kills the JVM | Same-user attacker can still kill/inject the launcher or guardian (DoS), and can read process memory without the driver |
| Manual-map a PE (no loader entry) | Driver strips `VM_WRITE`/`VM_OPERATION`/`CREATE_THREAD`/`VM_READ`/`SUSPEND_RESUME` and thread-context rights before the JVM resumes; `ManualMapCheck` backs it up when no driver is loaded | Prevention only when the driver is `Active`; signing/HVCI required |
| Suspend/inject the guardian | Driver protects the guardian process too; launcher heartbeat kills it after 10 s of silence | Same-user injection of the launcher or guardian remains possible without a service/elevated owner |
| Target the client by process/window name | staged runtime with a random image name; window title rewritten periodically | A scanner can still find `jvm.dll` or the command line |
| Call JNI from foreign code | not blocked in user mode (JNI is required by the game) | Kernel handle/thread blocking or an in-process JNI gate is required |
| Inline-hook `jvm.dll` / GLFW / Vulkan | `.text` compared against disk every 5 s (`TextIntegrityCheck`) | A hook that restores bytes between checks evades it |
| Known cheat code in a mapped image | `signatures.json` wildcard scan of private executable memory every 5 s | Only as good as the signatures supplied |
| Handle opened before protection / via kernel | `IOCTL_QUERY_HANDLES` reports existing foreign handles | Report-only; cannot close another process's handle safely |
| BYOVD (load a vulnerable hardware driver) | `blockedKernelDrivers` against loaded modules | Warning only; legitimate hardware tools trip it |
| Discord/Medal overlay injects a signed DLL | Uninstall-registry install root + version; signer + name allowlist; SHA-256 pin from `overlays.db.json`; overlay and injector `.exe` hashes; overlay `.text` verified; render hooks attributed to the signed module; driver `ALLOW_PID` only after verification | A signed overlay is a trusted code-hosting surface (residual gadget risk); unsigned database is accepted unless `MCGUARD_MANIFEST_KEY` is set |
| Another process calls the driver to unprotect | Driver gate: image path + PID binding on first `PROTECT`; thread/process callbacks, suspend strip, guardian self-protection | Image-name gate and world-open control device are still spoofable; needs signed caller/hash or admin-only ACL + service |
| Kernel driver unavailable | Launcher offers UAC elevated supervisor fallback (`GUARDED (elevated)`) | Not a LocalSystem service; no kernel handle protection; overlays may not inject into the elevated game |
| Attach a debugger | `CheckRemoteDebuggerPresent` + `NtQueryInformationProcess` (DebugPort, DebugObjectHandle) against both the game and the guardian | Kernel debuggers not visible in user mode |
| Dynamic JVMTI attach | `.attach_pid<pid>` watch + `jcmd/jstack/...` process scan | Race: sub-second attach between sweeps |
| `-javaagent` / JDWP flags | Static command-line rejection before spawn | Only covers the launch we built |
| Replace a classpath jar | sha256 allowlist (`allowedJarHashes`) checked at launch | Empty allowlist = not enforced |
| Replace launcher binaries or add a file | `manifest.json` verification now blocks the launch; added files are reported too | Manifest itself is unsigned by default and lives in a user-writable folder; prototype HMAC only |
| Modify config/content packs | Included in `manifest.json`; a mismatch blocks launch | Guardian can still be started directly with another config; no service boundary yet |
| Run a known cheat tool | Process-name scan against `knownCheatProcesses` | Name-based; renames evade |
| Synthetic mouse reports (KMBox/Macku-style) | Raw Input dx/dy + source-device capture while the game is foreground; flags no-device packets, multiple devices, short-interval rate spikes, near-zero jitter, or impossible bursts | Warning-only; high polling rates are valid, multi-device setups exist, and hardware can emulate natural jitter |

## What this does NOT defend against

1. **Same-user process termination.** A user can kill the guardian; the game dies
   too, so this is a denial-of-service, not a bypass.
2. **Kernel-level cheats / hypervisors.** Out of scope for user mode. The driver
   slot exists precisely for this.
3. **Memory editing by a process that is never detected.** Without the kernel
   driver there is no handle-stripping; a novel injector with an unknown image
   name can operate between 2 s sweeps. External read/write, input, and screen
   capture are likewise unprevented without the driver or a server/elevated
   supervisor.
4. **Server-side cheating.** This is a local policy. A modified client could run
   on an unprotected server; only server-side attestation fixes that.
5. **Supply-chain compromise of the launcher build.** Mitigated only by signing.

## Signing

Prototype: HMAC (`tools/New-Manifest.ps1 -Key ...`, `MCGUARD_MANIFEST_KEY`).
This proves integrity only against someone who lacks the key; the launcher holds
the key, so a local attacker can extract it.

Production requirements:
- Asymmetric signature (RSA-2048+/ECDSA P-256) over the canonical payload.
- Public key embedded in the launcher; private key kept offline / in an HSM.
- Signature covers the guardian and shared assemblies, not just loose files.
- Version + rollback protection (signed monotonically increasing build number).

## Elevation note

The launcher runs `asInvoker`. Running just the launcher elevated does not
materially improve user-mode checks and increases the attack surface. The
structural fix is to move the supervisor (guardian/handle owner) to a
LocalSystem service or elevated broker that launches the JVM into the user
session; without that, a same-user attacker can still inject or kill the
supervisor. See `docs/KERNEL-SLOT.md`.
