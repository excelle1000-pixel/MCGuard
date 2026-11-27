# Architecture

## Components

### MCGuard.Shared
Transport and policy types used by both executables.

- `Protocol` — pipe naming (`mcguard-<launcherPid>`), protocol version, severity labels.
- `GuardMessage` + derived `Hello/HelloAck/Launch/Heartbeat/GuardianHeartbeat/GuardEvent/Shutdown`
  — polymorphic JSON (`"type"` discriminator).
- `LineChannel` — newline-delimited JSON over any duplex `Stream`.
- `GuardConfig` — the guardian policy, loaded from `guard.config.json`.
- `FileManifest` / `ManifestTooling` — sha256 file inventory, canonical payload,
  HMAC signing (prototype), directory verification.
- `CheckResult` — one check outcome (check, severity, message, detail).

### MCGuard.Launcher (WinForms)
- Builds a modern vanilla command line from `versions/<id>/<id>.json`
  (mainClass, libraries with Windows rules, natives extraction, assets).
- Verifies its own install against `manifest.json`.
- Starts the guardian with a 24-byte random token (via the child environment,
  not argv) and its own PID.
- Connects to the guardian pipe, sends `Hello` → `HelloAck` → `LaunchRequest`,
  then heartbeats every 3 s, requires a guardian heartbeat every 1 s, and
  renders `GuardEvent`s live.

### MCGuard.Guardian (console / hidden process)
- Blocks on the named pipe until the launcher connects.
- Validates the token (constant-time) and that the claimed parent PID is alive.
- Validates the requested Java path/JDK signature, version id, natives path,
  and classpath scope.
- Starts the JVM via `CreateProcessW(CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT)`
  with a rebuilt environment that drops JVM/CLR injection variables.
- Creates a kill-on-close Job Object and assigns the suspended process to it;
  if assignment fails, the process is killed and the launch is refused.
- Resumes the process only after containment is in place.
- Runs the watchdog (parent alive + heartbeat freshness) and the check sweep.

### MCGuard.Kernel (client library)
- `IProcessProtection` seam + `UserModeProcessProtection` (returns Unsupported).
- `DriverProcessProtection` — opens `\\.\MCGuard`, `PROTECT`, `ALLOW_PID`,
  `QUERY_HANDLES`, and violation polling.
- `DriverContract` — IOCTL codes and request structs matching
  `driver/MCGuardKernel`.

### MCGuardKernel.sys (built and packaged, not auto-loaded)
- `ObRegisterCallbacks` on process + thread objects.
- Protects the game and guardian; strips VM read/write/operation,
  create-thread, suspend/resume, and thread-context rights.
- `IOCTL_ALLOW_PID` for signed Discord/Medal injector processes verified by the
  guardian.

### Mouse-input monitor
- `RawMouseMonitor` uses Raw Input (`RIDEV_INPUTSINK`, `WM_INPUT`) on a hidden
  window and only records while the game PID is foreground.
- `PollingRateCheck` reports interval jitter/burst statistics as a warning.
  High polling rates are not treated as cheating.

## Startup sequence

```
launcher                                   guardian
   |  spawn (--pipe, --parent + token env)   |
   |------------------------------------------>|
   |                                            | create pipe, wait
   |  connect pipe                              |
   |------------------------------------------>|
   |  Hello{token,pid}                          |
   |------------------------------------------>| constant-time compare
   |  HelloAck{accepted}                        |
   |<------------------------------------------|
   |  LaunchRequest{javaPath,args,dir}          |
   |------------------------------------------>|
   |                                            | build cmdline
   |                                            | CreateProcess(SUSPENDED)
   |                                            | CreateJob(KILL_ON_CLOSE)
   |                                            | AssignProcessToJobObject
   |                                            | ResumeThread
   |  Heartbeat (every 3s)                      | start Monitor+Watchdog
   |------------------------------------------>|
   |  GuardEvent{severity,check,message}        |
   |<------------------------------------------|
   |  GuardianHeartbeat (every 1s)              |
   |<------------------------------------------|
   |  launcher kills guardian if 10s silent     |
   |  (job close kills the JVM)                 |
```

## Termination paths (all end the JVM)

| Trigger | Mechanism |
|---|---|
| Violation + `terminateOnViolation` | `Process.Kill(entireProcessTree)` then job close |
| Launcher heartbeat missing > timeout | guardian kill path |
| Guardian heartbeat missing > 10 s (suspended/frozen) | launcher kills guardian; job close kills the JVM |
| Driver missing at launcher startup | optional UAC elevated supervisor fallback |
| Launcher process disappears | guardian kill path |
| Pipe closed / malformed message | guardian kill path |
| Guardian crashes or is killed | Job Object kill-on-close (kernel) |
| User presses Stop / closes launcher | `Shutdown`, then kill path |

The kill-on-close job is the important guarantee: it does not depend on any code
inside the guardian running, because the kernel closes the last job handle when
the guardian process object is destroyed.

## Deliberate design choices

- **The launcher never holds the game handle.** Only the guardian does, so a
  compromised launcher cannot "release" a game into an unguarded state.
- **The guardian is not a mod.** No Minecraft-side code is loaded, so the JVM's
  plugin/agent surface is irrelevant to the guardian's authority.
- **Static command-line policy is checked before spawn.** Forbidden JVM flags and
  missing Java are rejected before any process exists.
- **Checks are additive and independent.** A crash in one check emits a `warn`
  and the sweep continues.
