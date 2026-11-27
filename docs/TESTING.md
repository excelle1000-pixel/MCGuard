# Testing MCGuard

## Safety

- Close Valorant/League (and anything Vanguard protects) before debugger,
  injection, or process-kill tests.
- Use a scratch `.minecraft` copy or a disposable world; the guardian terminates
  `java.exe`/`javaw.exe` on violations by design.
- `dist2/` is unsigned unless you sign it; SmartScreen may warn.

## Automated

```powershell
./build.ps1
powershell -ExecutionPolicy Bypass -File tools/Smoke-Test.ps1
powershell -ExecutionPolicy Bypass -File tools/Rejection-Test.ps1
```

- **Smoke** — real pipe handshake with a real JDK running a 15 s Java program,
  verifies containment and kill-on-shutdown, checks the session ledger.
- **Rejection** — launches with `-javaagent:` and asserts a violation, no spawn,
  guardian exit code 2.
- **External-Cheat** — launches a real JVM and checks two paths:
  (A) a dropped `vape.jar` is detected by the artifact scan and the JVM killed;
  (B) `jcmd` cannot attach (`AttachNotSupportedException`), and creating
  `%TEMP%\.attach_pid<pid>` is caught in ~200 ms and the JVM killed.

The default build is the strict shipping config. For focused injection testing,
run `tools/Enable-Lab.ps1` to disable presence-only Vape artifact/process rules;
the external-cheat test's artifact check then needs the strict config, so
rebuild first or run that check before enabling lab mode. Regenerate the
manifest after changing the config manually.

## Scripted guarded launch

The launcher accepts overrides and can auto-start (the UI still opens and shows
the live log):

```powershell
dist2\MCGuard.Launcher.exe --auto --version 1.21.8 --user Owner --ram 4096 `
  --java "$env:JAVA_HOME\bin\java.exe"
```

Options: `--version`, `--user`, `--java`, `--dir`, `--ram`, `--auto`.
`--allow-attach` and `--no-camouflage` are test-only and are ignored unless
`MCGUARD_DEV=1` is set.

Logs: `dist2\logs\launcher.log`, `dist2\logs\guardian.log`,
`dist2\logs\session-*.jsonl` (HMAC-chained ledger). The full launch command line
is no longer written to disk.

## Driver gate and blocklist

- `build.ps1` compiles and packages the driver at
  `dist2\driver\bin\MCGuardKernel.sys`; it does not load it or change boot
  settings.
- Check prerequisites and installation state with
  `dist2\driver\status.ps1`; install from an elevated shell with
  `dist2\driver\install.ps1` after the test-signing/HVCI steps.
- The driver accepts `PROTECT` only from the process whose image path ends in
  `\MCGuard.Guardian.exe` and whose PID matches `TrustedPid`. `UNPROTECT` /
  `QUERY` / `QUERY_HANDLES` / `ALLOW_PID` are accepted only from that same PID.
- `ObRegisterCallbacks` is registered on the first `PROTECT`; an idle driver has
  no callbacks. It covers process **and thread** handles, strips
  `PROCESS_SUSPEND_RESUME`, and protects the guardian too.
- Verified Discord/Medal injector PIDs are enrolled with `IOCTL_ALLOW_PID`; the
  guardian's signer/version/hash decision happens in user mode.
- `blockedKernelDrivers` is checked against loaded modules every 15 s and logs a
  **warning** (`Abusable kernel driver loaded: …`), never a kill.

Dry run of the blocklist (no game needed):

```powershell
dist2\MCGuard.Guardian.exe --diagnose --pid <any-live-pid> `
  --config dist2\guard.config.json --drivers
```

## Overlay compatibility

Overlay approval is automatic. `build.ps1` runs
`tools/Build-OverlayDb.ps1`, which finds Discord/Medal in the uninstall
registry, reads their installed versions, hashes the signed overlay DLLs, and
writes `overlays.db.json` into the output folder. Launch normally with
Discord/Medal running:

```powershell
dist2\MCGuard.Launcher.exe
```

The guardian log must show discovery and verification, not a module violation:

```
overlay discovery: discord-overlay 1.0.9270 at C:\Users\...\Discord
overlay discovery: medal-overlay 2648.669.1 at C:\Users\...\Medal
overlay database: C:\...\dist2\overlays.db.json
info: [overlay] Verified overlay discord-overlay 1.0.9270
info: [overlay] Verified overlay medal-overlay 2648.669.1
```

Negative checks (no game required) use the optional read-only decision command:

```powershell
dist2\MCGuard.Guardian.exe --diagnose --pid <live-pid> `
  --config dist2\guard.config.json `
  --overlay "<DiscordHook64.dll path>" `
  --overlay "<medal-hook64-v2.dll path>"
```

Output is `overlay  <Verdict>  <rule-id>  <version>  <message>  <path>`.
Use `--overlay-process "<Discord.exe or Medal.exe>"` to check the injector
process image used by the driver allowlist.
Real signed DLLs must be `Allowed`; an unsigned/wrong-signer file, a file outside
the installed root, an unknown version, or a hash mismatch must be `Denied`.

If Discord or Medal updates, rebuild (`./build.ps1`) or run
`tools/Build-OverlayDb.ps1` directly. The old database intentionally denies the
new version until it is enrolled. See `docs/OVERLAYS.md`.

## Mouse polling-rate analysis

When the game is foreground, the guardian opens a hidden Raw Input window and
records only timestamped non-zero mouse deltas. It reports aggregate statistics,
never raw cursor positions.

Normal movement looks like:

```text
info: [polling] Mouse input timing looks natural
      :: ~1000 Hz median=1.002 ms jitter=0.041 ms (4.09%) bursts=0.5% samples=100
```

Anomalously regular timing or a no-device source is a **warning**, not a kill:

```text
warn: [polling] Mouse input stream shows injection indicators
      :: ~1000 Hz short=1000 Hz median=1.000 ms jitter=0.000 ms (0.00%)
         bursts=0.0% devices=0 synthetic=100.0% samples=100
         indicators=synthetic/no-device packets
```

High polling rates are legitimate; the burst threshold adapts to the measured
interval. See `docs/MOUSE-POLLING.md`.

## `.text` integrity

Every 5 s the guardian hashes the `.text` of `jvm.dll`, `glfw.dll`, `lwjgl.dll`
and `vulkan-1.dll` in memory and compares it to the file on disk. Inline hooks
appear as:

```
violation  [text] Module .text modified: glfw.dll
```

`vulkan-1.dll` is skipped when not loaded. If a JVM version self-modifies its
`.text`, remove it from `protectedTextModules`.

## Byte signatures

`signatures.json` rules use hex bytes with `??` wildcards and are scanned over
private executable memory every 5 s:

```json
{ "signatures": [
  { "id": "test-dos-header", "pattern": "4D 5A 90 00 03 00 00 00",
    "severity": "violation", "description": "Mapped PE DOS header" }
] }
```

Read-only dry run against a live process:

```powershell
dist2\MCGuard.Guardian.exe --diagnose --pid <pid> `
  --config <dir>\guard.config.json --natives <natives> --signatures --text
```

## Kernel protection

With `MCGuardKernel.sys` loaded (`sc.exe query MCGuardKernel`), the guardian logs
`Kernel protection: Active`. A blocked handle shows as:

```
violation  [kernel] Blocked injection handle from pid <opener>  target=<game> access=0x...
```

Without the driver it logs `Kernel protection: Unsupported` and continues with
user-mode detection. Loading/signing: `driver/README.md`.

## Elevated supervisor fallback

At launcher startup, if `\\.\MCGuard` cannot be opened, a dialog offers to
restart MCGuard with UAC and run the guardian/game elevated. This is not a
LocalSystem service and does not provide kernel protection; it is a
medium-integrity-injector fallback. If accepted, the launcher status becomes
`GUARDED (elevated)`. Discord/Medal overlays may not attach to the elevated game.
Decline to stay in user-mode-only mode.

## Camouflage

Each launch stages a throw-away runtime (`%TEMP%\mcguard-rt-<rand>`) with a copy
of `bin`, junctions to `lib`/`conf`, and a **random image name**; the game window
title is rewritten every second. Disable for troubleshooting with
`MCGUARD_DEV=1` plus `--no-camouflage`. The staged directory is deleted when the
session ends.

## Manual-map / reflective injection

`ManualMapCheck` scans `MEM_PRIVATE` executable regions for a PE header and flags
threads whose start address is not backed by a module. Read-only verification
against a live (already injected) process:

```powershell
dist2\MCGuard.Guardian.exe --diagnose --pid <game-pid> `
  --config dist2\guard.config.json `
  --natives "$env:APPDATA\.minecraft\versions\<ver>\natives"
```

Expected on a reflective injector: `manual-map` (PE name/base) and
`unbacked-thread` violations. This does not terminate the target.

## Enforcement matrix

| Test | How | Expected |
|---|---|---|
| Guardian dies | Kill `MCGuard.Guardian.exe` | JVM dies with it (job object) |
| Launcher dies | Force-kill the launcher | Guardian sees dead parent, kills JVM |
| Heartbeat lost | Suspend the launcher | JVM killed after ~15 s |
| Guardian suspended | Suspend `MCGuard.Guardian.exe` | Launcher kills it after ~10 s without a guardian heartbeat; job close kills the JVM |
| Debugger | `cdb -p <pid>` / WinDbg attach | `violation: [debugger]` within ~2 s |
| Content rule | Add a `process` rule for `notepad`, open Notepad, launch | `content:<id>` violation |
| Injected DLL | Any unsigned injector (e.g. Windhawk mods) | `violation: [modules]` at the 8 s grace boundary |
| Forbidden arg | `tools/Rejection-Test.ps1` | Rejected before spawn |
| Fake Java path | Launch with `--java C:\Windows\System32\cmd.exe` | `[args] Java executable name...` violation before spawn |
| JVM env injection | Set `JAVA_TOOL_OPTIONS`/`JDK_JAVA_OPTIONS` before launch | Removed from the child; property/agent not applied |
| Self-integrity | `tools/New-Manifest.ps1`, launch, modify or add a DLL, relaunch | Launcher refuses to launch and logs `FAILED`/`unexpected` |

## Environment gotchas found on this machine

1. **`javaw.exe` (JDK 21) is flagged `~ RUNASADMIN`** in
   `HKCU\Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers`.
   `CreateProcess` then fails with **Win32 740** (`ERROR_ELEVATION_REQUIRED`).
   Workarounds: use `java.exe`, use a JDK without the flag, or remove the
   compatibility flag (user decision).
2. **Natives layout** — LWJGL ships `windows/x64/org/lwjgl/*.dll`. The builder
   flattens them into `versions/<id>/natives`, and skips `-x86` / `-arm64`
   native variants (the version JSON's rules only check `os.name`).
3. **Windhawk** injects `minecraft-jvm-discovery` and `minecraft-mace-swap` into
   the JVM. Strict mode correctly flags and blocks it; the injected mods can also
   crash the JVM on their own. Disable the Windhawk Minecraft mods for a clean
   guarded session.
4. **Expected false positives handled in code** — Windows Defender's scanning
   DLLs and JNA/Jansi's exact `%TEMP%\jna-<digits>\*.dll` /
   `%TEMP%\jansi-<digits>\*.dll` extraction folders are allowed. Lookalike
   folders such as `%TEMP%\jna-cheat\cheat.dll` are not.

## Jar allowlist caveat

`AllowedJarHashes` is all-or-nothing: if non-empty, **every** classpath jar must
be listed or the launch is a violation. Leave it empty for baseline testing.
