using System.Diagnostics;
using System.IO.Pipes;
using MCGuard.Guardian.Checks;
using MCGuard.Guardian.Native;
using MCGuard.Kernel;
using MCGuard.Shared;

namespace MCGuard.Guardian;

/// <summary>
/// Out-of-process guardian. Owns the game process from creation to termination,
/// enforces the policy, and guarantees "no guardian = no game": every exit path
/// kills the JVM through a kill-on-close Job Object.
/// </summary>
public sealed class GuardianServer
{
    private readonly GuardianOptions _options;
    private readonly GuardConfig _config;
    private readonly GuardianLog _log;
    private readonly GameSupervisor _supervisor = new();
    private readonly IProcessProtection _protection;
    private string _protectionDetail = "";
    private readonly CancellationTokenSource _cts = new();
    private readonly TaskCompletionSource _finished = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly HashSet<string> _reported = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<int> _allowedOverlayPids = new();
    private readonly HashSet<int> _deniedOverlayPids = new();
    private RawMouseMonitor? _mouseMonitor;
    private PollingRateVerdict _lastPollingVerdict = PollingRateVerdict.InsufficientData;

    private LineChannel? _channel;
    private DateTime _lastHeartbeatUtc = DateTime.UtcNow;
    private DateTime _gameStartedUtc = DateTime.MinValue;
    private string? _gameWorkingDirectory;
    private string? _nativesDirectory;
    private string? _launchArguments;
    private SessionLedger? _ledger;
    private string _hardwareId = "";
    private int _violations;

    public GuardianServer(GuardianOptions options, GuardConfig config, GuardianLog log)
    {
        _options = options;
        _config = config;
        _log = log;

        _protection = config.UseKernelProtection
            ? new DriverProcessProtection()
            : new UserModeProcessProtection();

        _log.Write($"kernel protection: {_protection.State} ({_protection.Description})");

        if (OperatingSystem.IsWindows())
        {
            foreach (var rule in _config.Overlays.Where(r => r.Enabled))
            {
                var install = OverlayDiscovery.ForRule(rule);
                if (install is null)
                {
                    _log.Write($"overlay discovery: {rule.Id} not installed");
                    continue;
                }

                _log.Write($"overlay discovery: {rule.Id} {install.Version} at {install.Location}");
            }
        }

        _log.Write(File.Exists(_config.OverlayDatabasePath)
            ? $"overlay database: {_config.OverlayDatabasePath}"
            : "overlay database: missing (overlays will be denied)");
    }

    public async Task<int> RunAsync()
    {
        NamedPipeServerStream? pipe = null;
        try
        {
            pipe = new NamedPipeServerStream(
                _options.PipeName,
                PipeDirection.InOut,
                maxNumberOfServerInstances: 1,
                PipeTransmissionMode.Byte,
                PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly,
                inBufferSize: 64 * 1024,
                outBufferSize: 64 * 1024);

            _log.Write("waiting for launcher connection");
            await pipe.WaitForConnectionAsync(_cts.Token).ConfigureAwait(false);

            _channel = new LineChannel(pipe);
            var hello = await _channel.ReceiveAsync(_cts.Token).ConfigureAwait(false) as HelloMessage;
            if (!ValidateHello(hello))
            {
                await TrySendAsync(new HelloAckMessage { Accepted = false, Reason = "handshake rejected" });
                _log.Write("handshake rejected");
                return 3;
            }

            await _channel.SendAsync(new HelloAckMessage { Accepted = true }).ConfigureAwait(false);
            _log.Write("launcher authenticated");

            // The launcher uses these to distinguish "guardian alive" from
            // "guardian suspended/frozen with the pipe still open".
            _ = GuardianHeartbeatLoopAsync();

            _hardwareId = HardwareId.Compute();
            try
            {
                _ledger = new SessionLedger(LedgerDirectory(), _options.Token, new
                {
                    hardwareId = _hardwareId,
                    launcherPid = _options.ParentPid,
                    guardianPid = Environment.ProcessId,
                    protocol = Protocol.Version,
                    startedUtc = DateTime.UtcNow.ToString("O"),
                });
                _log.Write($"session ledger: {_ledger.FilePath}");
            }
            catch (Exception ex)
            {
                _log.Write("ledger unavailable: " + ex.Message);
            }

            await Task.WhenAny(
                ReadLoopAsync(),
                WatchdogLoopAsync(),
                _finished.Task).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            // normal shutdown
        }
        catch (Exception ex)
        {
            _log.Write("fatal: " + ex);
        }
        finally
        {
            _cts.Cancel();
            _supervisor.Kill();
            try { _mouseMonitor?.Dispose(); } catch { /* ignore */ }
            _mouseMonitor = null;
            try { _protection.Release(); } catch { /* ignore */ }
            try { _ledger?.Dispose(); } catch { /* ignore */ }

            // Pipe disposal can block until the peer closes its handle. Do it on a
            // background thread so an angry/violating client cannot delay our exit
            // (and therefore cannot delay the launcher being told we are gone).
            var channel = _channel;
            var serverPipe = pipe;
            if (channel is not null)
            {
                _ = Task.Run(async () =>
                {
                    try { await channel.DisposeAsync().ConfigureAwait(false); } catch { }
                });
            }
            else if (serverPipe is not null)
            {
                _ = Task.Run(() =>
                {
                    try { serverPipe.Dispose(); } catch { }
                });
            }

            _log.Write("guardian stopped");
        }

        return _violations > 0 ? 2 : 0;
    }

    private bool ValidateHello(HelloMessage? hello)
    {
        if (hello is null)
            return false;
        if (!Hashing.FixedTimeEquals(hello.Token, _options.Token))
            return false;
        if (hello.Pid != _options.ParentPid)
            return false;
        return IsProcessAlive(_options.ParentPid);
    }

    private async Task ReadLoopAsync()
    {
        while (!_cts.IsCancellationRequested)
        {
            GuardMessage? message;
            try
            {
                message = await _channel!.ReceiveAsync(_cts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (IOException)
            {
                await TerminateAsync("pipe closed").ConfigureAwait(false);
                break;
            }

            if (message is null)
            {
                await TerminateAsync("launcher disconnected").ConfigureAwait(false);
                break;
            }

            switch (message)
            {
                case HeartbeatMessage:
                    _lastHeartbeatUtc = DateTime.UtcNow;
                    break;
                case LaunchRequestMessage launch:
                    await HandleLaunchAsync(launch).ConfigureAwait(false);
                    break;
                case ShutdownMessage shutdown:
                    await TerminateAsync(shutdown.Reason ?? "shutdown requested").ConfigureAwait(false);
                    break;
            }
        }
    }

    private async Task HandleLaunchAsync(LaunchRequestMessage launch)
    {
        if (_supervisor.IsRunning)
        {
            await EmitAsync(new CheckResult("process", Severity.Warn, "Duplicate launch request ignored")).ConfigureAwait(false);
            return;
        }

        // Static command-line policy is evaluated before anything is spawned.
        var staticResults = CommandLineCheck.Validate(launch, _config)
            .Concat(ClasspathCheck.Validate(launch.Arguments, _config, launch.WorkingDirectory))
            .ToList();

        foreach (var result in staticResults)
            await EmitAsync(result).ConfigureAwait(false);

        if (_config.Detections.Count > 0)
        {
            await EmitAsync(new CheckResult("content", Severity.Info,
                $"{_config.Detections.Count} detection rule(s) loaded from detections.json")).ConfigureAwait(false);
        }

        if (staticResults.Any(r => r.IsViolation) && _config.TerminateOnViolation)
        {
            await TerminateAsync("forbidden launch arguments").ConfigureAwait(false);
            return;
        }

        try
        {
            _gameWorkingDirectory = launch.WorkingDirectory;
            _nativesDirectory = launch.NativesDirectory;
            _launchArguments = launch.Arguments;
            _supervisor.Start(launch, process =>
            {
                var protectedOk = _protection.Protect(process.Id, Environment.ProcessId, out var detail);
                _protectionDetail = detail;
                _log.Write($"kernel protection: pid={process.Id} ok={protectedOk} {detail}");

                // The driver strips overlay injector handles too. Enrol signed
                // Discord/Medal processes before the game resumes; the driver
                // only sees a PID, while the signer/version/hash decision is
                // made here in user mode from the version database.
                if (protectedOk)
                    AllowOverlayProcesses();
            });
        }
        catch (Exception ex)
        {
            await EmitAsync(new CheckResult("process", Severity.Violation, "Failed to start game", ex.Message)).ConfigureAwait(false);
            await TerminateAsync("game failed to start").ConfigureAwait(false);
            return;
        }

        _gameStartedUtc = DateTime.UtcNow;
        _lastHeartbeatUtc = DateTime.UtcNow;
        var pid = _supervisor.Game?.Id ?? -1;
        if (SafeEnvironment.LastBlocked.Count > 0)
        {
            _log.Write("game environment sanitized; removed " +
                       string.Join(",", SafeEnvironment.LastBlocked));
        }
        _log.Write($"game started pid={pid}");
        await EmitAsync(new CheckResult("process", Severity.Info, $"Game started (pid {pid})")).ConfigureAwait(false);
        await EmitAsync(new CheckResult("kernel",
            _protection.State == ProtectionState.Active ? Severity.Info : Severity.Warn,
            $"Kernel protection: {_protection.State}",
            _protection.Description + " | " + _protectionDetail)).ConfigureAwait(false);

        StartPollingRateMonitor();
        _ = MonitorLoopAsync();
        _ = AttachWatchLoopAsync();
        if (_config.CamouflageWindowTitle)
            _ = WindowCamouflageLoopAsync();
        if (_config.ProtectedTextModules.Count > 0)
            _ = TextIntegrityLoopAsync();
        if (_config.UseKernelProtection && _protection.State == ProtectionState.Active)
        {
            _ = ForeignHandleLoopAsync();
            if (_config.Overlays.Count > 0)
                _ = OverlayProcessLoopAsync();
        }
        if (_config.Signatures.Count > 0)
            _ = SignatureLoopAsync();
        if (_config.BlockedKernelDrivers.Count > 0)
            _ = DriverBlocklistLoopAsync();
    }

    private async Task OverlayProcessLoopAsync()
    {
        while (!_cts.IsCancellationRequested && _supervisor.IsRunning)
        {
            try
            {
                await Task.Delay(5_000, _cts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }

            if (_protection.State == ProtectionState.Active)
                AllowOverlayProcesses();
        }
    }

    private void AllowOverlayProcesses()
    {
        var current = new HashSet<int>();
        foreach (var process in Process.GetProcesses())
        {
            try
            {
                var imageName = process.ProcessName + ".exe";
                if (!OverlayAllowlist.IsProcessNameCandidate(imageName, _config))
                    continue;

                current.Add(process.Id);
                if (_allowedOverlayPids.Contains(process.Id))
                    continue;

                string? path;
                try { path = process.MainModule?.FileName; }
                catch { continue; }
                if (string.IsNullOrWhiteSpace(path))
                    continue;

                var decision = OverlayAllowlist.EvaluateProcess(path, _config);
                if (decision.Verdict == OverlayVerdict.Allowed)
                {
                    if (_protection.AllowPid(process.Id, out var detail))
                    {
                        _allowedOverlayPids.Add(process.Id);
                        _deniedOverlayPids.Remove(process.Id);
                        _log.Write($"driver allow overlay process: pid={process.Id} {imageName} ({decision.Version})");
                    }
                    else
                    {
                        _log.Write($"driver allow overlay process failed: pid={process.Id} {detail}");
                    }
                }
                else if (decision.Verdict == OverlayVerdict.Denied &&
                         _deniedOverlayPids.Add(process.Id))
                {
                    _log.Write($"driver overlay process denied: pid={process.Id} {imageName} :: {decision.Message}");
                }
            }
            catch
            {
                // process exited or image is inaccessible
            }
            finally
            {
                process.Dispose();
            }
        }

        _allowedOverlayPids.IntersectWith(current);
        _deniedOverlayPids.IntersectWith(current);
    }

    private void StartPollingRateMonitor()
    {
        if (!OperatingSystem.IsWindows() || !_config.EnablePollingRateDetection)
            return;

        var pid = _supervisor.Game?.Id ?? 0;
        if (pid <= 0)
            return;

        var monitor = new RawMouseMonitor(pid);
        if (!monitor.Start(out var error))
        {
            monitor.Dispose();
            _log.Write("polling monitor unavailable: " + (error ?? "unknown error"));
            return;
        }

        _mouseMonitor = monitor;
        _log.Write($"polling monitor started for pid {pid} (warning-only)");
        _ = PollingRateLoopAsync();
    }

    private async Task PollingRateLoopAsync()
    {
        while (!_cts.IsCancellationRequested && _supervisor.IsRunning)
        {
            try
            {
                await Task.Delay(2_000, _cts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }

            var packets = _mouseMonitor?.Drain();
            if (packets is null || packets.Count == 0)
                continue;

            var decision = PollingRateCheck.Analyze(packets);
            if (decision.Verdict == PollingRateVerdict.InsufficientData ||
                decision.Verdict == _lastPollingVerdict)
                continue;

            _lastPollingVerdict = decision.Verdict;
            await EmitAsync(PollingRateCheck.ToCheckResult(decision)).ConfigureAwait(false);
        }
    }

    private async Task WaitForStartupGraceAsync()
    {
        var elapsed = DateTime.UtcNow - _gameStartedUtc;
        var remaining = TimeSpan.FromMilliseconds(_config.StartupGraceMs) - elapsed;
        if (remaining <= TimeSpan.Zero)
            return;

        try
        {
            await Task.Delay(remaining, _cts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            // shutting down
        }
    }

    private async Task GuardianHeartbeatLoopAsync()
    {
        while (!_cts.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(1_000, _cts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }

            await TrySendAsync(new GuardianHeartbeatMessage
            {
                GamePid = _supervisor.Game?.Id ?? 0,
            }).ConfigureAwait(false);
        }
    }

    private async Task DriverBlocklistLoopAsync()
    {
        while (!_cts.IsCancellationRequested && _supervisor.IsRunning)
        {
            foreach (var result in DriverBlocklistCheck.Run(_config))
                await EmitAsync(result).ConfigureAwait(false);

            try
            {
                await Task.Delay(15_000, _cts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    private async Task SignatureLoopAsync()
    {
        await WaitForStartupGraceAsync().ConfigureAwait(false);
        while (!_cts.IsCancellationRequested && _supervisor.IsRunning)
        {
            try
            {
                await Task.Delay(5_000, _cts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }

            var game = _supervisor.Game;
            if (game is null || game.HasExited)
                break;

            var violated = false;
            foreach (var result in SignatureCheck.Run(game, _config))
            {
                await EmitAsync(result).ConfigureAwait(false);
                if (result.IsViolation)
                    violated = true;
            }

            if (violated && _config.TerminateOnViolation)
            {
                await TerminateAsync("byte signature matched").ConfigureAwait(false);
                break;
            }
        }
    }

    private async Task ForeignHandleLoopAsync()
    {
        while (!_cts.IsCancellationRequested && _supervisor.IsRunning)
        {
            try
            {
                await Task.Delay(10_000, _cts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }

            var violated = false;
            foreach (var handle in _protection.PollForeignHandles())
            {
                await EmitAsync(new CheckResult("kernel", Severity.Violation,
                    $"Foreign handle to game from pid {handle.OpenerPid}",
                    $"target={handle.TargetPid} access=0x{handle.Access:X}")).ConfigureAwait(false);
                violated = true;
            }

            if (violated && _config.TerminateOnViolation)
            {
                await TerminateAsync("foreign handle to game").ConfigureAwait(false);
                break;
            }
        }
    }

    private async Task TextIntegrityLoopAsync()
    {
        await WaitForStartupGraceAsync().ConfigureAwait(false);
        while (!_cts.IsCancellationRequested && _supervisor.IsRunning)
        {
            try
            {
                await Task.Delay(5_000, _cts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }

            var game = _supervisor.Game;
            if (game is null || game.HasExited)
                break;

            var violated = false;
            foreach (var result in TextIntegrityCheck.Run(game, _config))
            {
                await EmitAsync(result).ConfigureAwait(false);
                if (result.IsViolation)
                    violated = true;
            }

            if (violated && _config.TerminateOnViolation)
            {
                await TerminateAsync("module .text modified").ConfigureAwait(false);
                break;
            }
        }
    }

    private async Task WindowCamouflageLoopAsync()
    {
        var pid = _supervisor.Game?.Id ?? 0;
        if (pid <= 0)
            return;

        var title = "GLFW " + Guid.NewGuid().ToString("N")[..8];
        _log.Write($"window camouflage: pid={pid} title={title}");
        while (!_cts.IsCancellationRequested && _supervisor.IsRunning)
        {
            try { WindowCamouflage.SetWindowTitle(pid, title); } catch { /* window state */ }
            try
            {
                await Task.Delay(1_000, _cts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    private async Task MonitorLoopAsync()
    {
        _log.Write($"monitor loop started (pid={_supervisor.Game?.Id})");
        var grace = TimeSpan.FromMilliseconds(_config.StartupGraceMs);
        var sweeps = 0;
        try
        {
            while (!_cts.IsCancellationRequested && _supervisor.IsRunning)
            {
            try
            {
                await Task.Delay(_config.ScanIntervalMs, _cts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }

            var game = _supervisor.Game;
            if (game is null || game.HasExited)
            {
                await EmitAsync(new CheckResult("process", Severity.Info, "Game exited")).ConfigureAwait(false);
                break;
            }

            var bootComplete = DateTime.UtcNow - _gameStartedUtc >= grace;
            var violated = false;
            var results = CheckRunner.Run(game, _config, _gameWorkingDirectory,
                _nativesDirectory, _launchArguments, bootComplete, bootComplete).ToList();

            sweeps++;
            if (sweeps % 15 == 0)
                _log.Write($"monitor heartbeat: sweep {sweeps}, {results.Count} result(s)");

            foreach (var result in results)
            {
                await EmitAsync(result).ConfigureAwait(false);
                if (result.IsViolation)
                    violated = true;
            }

            foreach (var violation in _protection.PollViolations())
            {
                await EmitAsync(new CheckResult("kernel", Severity.Violation,
                    $"Blocked injection handle from pid {violation.OpenerPid}",
                    $"target={violation.TargetPid} access=0x{violation.Access:X}")).ConfigureAwait(false);
                violated = true;
            }

            if (violated && _config.TerminateOnViolation)
            {
                await TerminateAsync("violation detected").ConfigureAwait(false);
                break;
            }
            }
        }
        catch (Exception ex)
        {
            _log.Write("monitor loop faulted: " + ex);
        }
    }

    /// <summary>
    /// Watches for the transient <c>%TEMP%\.attach_pid&lt;pid&gt;</c> file that
    /// every Attach-API client creates. A FileSystemWatcher catches short-lived
    /// files that polling can miss; a 100 ms poll is the fallback.
    /// </summary>
    private async Task AttachWatchLoopAsync()
    {
        var pid = _supervisor.Game?.Id ?? 0;
        if (pid <= 0)
            return;

        var temp = Path.GetTempPath();
        var target = $".attach_pid{pid}";
        var hit = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);

        FileSystemWatcher? watcher = null;
        try
        {
            watcher = new FileSystemWatcher(temp, "*.attach_pid*")
            {
                NotifyFilter = NotifyFilters.FileName,
                IncludeSubdirectories = false,
                EnableRaisingEvents = true,
            };
            watcher.Created += (_, e) => OnCandidate(e.FullPath);
            watcher.Renamed += (_, e) => OnCandidate(e.FullPath);
        }
        catch
        {
            watcher = null;
        }

        void OnCandidate(string path)
        {
            try
            {
                if (string.Equals(Path.GetFileName(path), target, StringComparison.OrdinalIgnoreCase))
                    hit.TrySetResult(path);
            }
            catch { /* ignore */ }
        }

        try
        {
            while (!_cts.IsCancellationRequested && _supervisor.IsRunning)
            {
                if (hit.Task.IsCompleted)
                {
                    await ReportAttachAsync(hit.Task.Result).ConfigureAwait(false);
                    break;
                }

                var probe = Path.Combine(temp, target);
                if (File.Exists(probe))
                {
                    await ReportAttachAsync(probe).ConfigureAwait(false);
                    break;
                }

                try
                {
                    await Task.Delay(100, _cts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
            }
        }
        finally
        {
            watcher?.Dispose();
        }
    }

    private async Task ReportAttachAsync(string file)
    {
        await EmitAsync(new CheckResult("attach", Severity.Violation,
            "JVMTI dynamic attach detected", file)).ConfigureAwait(false);
        await TerminateAsync("dynamic attach attempt").ConfigureAwait(false);
    }

    private async Task WatchdogLoopAsync()
    {
        while (!_cts.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(1_000, _cts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }

            try
            {
                using var self = Process.GetCurrentProcess();
                if (DebuggerProbe.IsBeingDebugged(self.Handle))
                {
                    await EmitAsync(new CheckResult("debugger", Severity.Violation,
                        "A debugger is attached to the guardian")).ConfigureAwait(false);
                    await TerminateAsync("guardian debugger attached").ConfigureAwait(false);
                    break;
                }
            }
            catch
            {
                // probe is best-effort; other loops still run
            }

            if (!_supervisor.IsRunning)
                continue;

            if (!IsProcessAlive(_options.ParentPid))
            {
                await EmitAsync(new CheckResult("heartbeat", Severity.Violation, "Launcher process disappeared; stopping game")).ConfigureAwait(false);
                await TerminateAsync("launcher died").ConfigureAwait(false);
                break;
            }

            var silentMs = (DateTime.UtcNow - _lastHeartbeatUtc).TotalMilliseconds;
            if (silentMs > _config.HeartbeatTimeoutMs)
            {
                await EmitAsync(new CheckResult("heartbeat", Severity.Violation, "Launcher heartbeat lost; stopping game")).ConfigureAwait(false);
                await TerminateAsync("heartbeat timeout").ConfigureAwait(false);
                break;
            }
        }
    }

    private async Task EmitAsync(CheckResult result)
    {
        if (result.IsViolation)
            Interlocked.Increment(ref _violations);

        var key = $"{result.Check}|{result.Severity}|{result.Message}";
        if (!_reported.Add(key))
            return;

        _ledger?.Append(new
        {
            severity = result.Severity,
            check = result.Check,
            message = result.Message,
            detail = result.Detail,
        });

        _log.Write($"{result.Severity}: [{result.Check}] {result.Message}" +
                   (result.Detail is null ? "" : $" :: {result.Detail}"));

        await TrySendAsync(new GuardEventMessage
        {
            Severity = result.Severity,
            Check = result.Check,
            Message = result.Message,
            Detail = result.Detail,
            GamePid = _supervisor.Game?.Id ?? 0,
        }).ConfigureAwait(false);
    }

    private async Task TrySendAsync(GuardMessage message)
    {
        if (_channel is null)
            return;
        try
        {
            await _channel.SendAsync(message, _cts.Token).ConfigureAwait(false);
        }
        catch
        {
            // The read loop will observe the broken pipe and terminate.
        }
    }

    private Task TerminateAsync(string reason)
    {
        if (_finished.Task.IsCompleted)
            return Task.CompletedTask;

        _log.Write("terminating: " + reason);

        try { _ledger?.Append(new { type = "shutdown", reason }); } catch { }

        // Signal termination before touching the pipe. A stalled or malicious
        // launcher must never be able to keep the guardian (and therefore its
        // exit report) alive by refusing to read.
        _finished.TrySetResult();
        _cts.Cancel();

        if (_channel is not null)
        {
            var channel = _channel;
            var ledgerHead = _ledger is null
                ? null
                : $"ledger={Path.GetFileName(_ledger.FilePath)} head={_ledger.HeadHash}";
            _ = Task.Run(async () =>
            {
                try
                {
                    await channel.SendAsync(new GuardEventMessage
                    {
                        Severity = Severity.Info,
                        Check = "lifecycle",
                        Message = "Guardian shutting down: " + reason,
                        Detail = ledgerHead,
                    }).ConfigureAwait(false);
                }
                catch { /* best effort */ }
            });
        }

        _supervisor.Kill();
        return Task.CompletedTask;
    }

    private string LedgerDirectory()
    {
        if (!string.IsNullOrWhiteSpace(_options.LogPath))
        {
            try { return Path.GetDirectoryName(Path.GetFullPath(_options.LogPath))!; }
            catch { /* fall through */ }
        }
        return Path.Combine(AppContext.BaseDirectory, "logs");
    }

    private static bool IsProcessAlive(int pid)
    {
        try
        {
            using var p = Process.GetProcessById(pid);
            return !p.HasExited;
        }
        catch
        {
            return false;
        }
    }
}
