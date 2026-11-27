using System.Diagnostics;
using System.IO.Pipes;
using System.Security.Cryptography;
using MCGuard.Shared;

namespace MCGuard.Launcher;

/// <summary>
/// Owns the guardian child process and the named-pipe session. The launcher never
/// touches the game directly: it hands a fully-built command line to the guardian,
/// which spawns and supervises the JVM.
/// </summary>
public sealed class GuardianClient : IAsyncDisposable
{
    private readonly Action<string> _log;
    private readonly CancellationTokenSource _cts = new();

    private static readonly TimeSpan GuardianSilenceLimit = TimeSpan.FromSeconds(10);

    private Process? _guardian;
    private NamedPipeClientStream? _pipe;
    private LineChannel? _channel;
    private Task? _reader;
    private Task? _heartbeat;
    private int _stopped;
    private DateTime _lastGuardianMessageUtc = DateTime.UtcNow;

    public GuardianClient(Action<string> log) => _log = log;

    public event Action<GuardEventMessage>? EventReceived;
    public event Action<int>? GuardianExited;

    public bool IsConnected => _channel is not null;

    public async Task StartAsync(LaunchPlan plan)
    {
        var guardianPath = LocateGuardian()
            ?? throw new FileNotFoundException(
                "MCGuard.Guardian.exe was not found. Build/publish the guardian next to the launcher (see build.ps1).");

        var token = Convert.ToHexString(RandomNumberGenerator.GetBytes(24)).ToLowerInvariant();
        // Unique per session: a second concurrent launch must not collide with
        // the first guardian's pipe (max-instances = 1).
        var pipeName = $"{Protocol.PipeName(Environment.ProcessId)}-{Guid.NewGuid():N}";

        var startInfo = new ProcessStartInfo(guardianPath)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            WorkingDirectory = AppContext.BaseDirectory,
        };
        startInfo.ArgumentList.Add("--pipe");
        startInfo.ArgumentList.Add(pipeName);
        // Do not put the session token in argv where any same-user process can
        // read it from the process list. The guardian reads this environment
        // variable, then the game gets a sanitized environment that drops it.
        startInfo.Environment["MCGUARD_SESSION_TOKEN"] = token;
        startInfo.ArgumentList.Add("--parent");
        startInfo.ArgumentList.Add(Environment.ProcessId.ToString());
        startInfo.ArgumentList.Add("--config");
        startInfo.ArgumentList.Add(Path.Combine(AppContext.BaseDirectory, "guard.config.json"));
        startInfo.ArgumentList.Add("--log");
        startInfo.ArgumentList.Add(Path.Combine(AppContext.BaseDirectory, "logs", "guardian.log"));

        _guardian = Process.Start(startInfo)
            ?? throw new InvalidOperationException("Failed to start the guardian process.");

        _guardian.EnableRaisingEvents = true;
        _guardian.Exited += (_, _) =>
        {
            var code = -1;
            try { code = _guardian?.ExitCode ?? -1; } catch { }
            _log("Guardian process exited.");
            GuardianExited?.Invoke(code);
        };

        _pipe = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut,
            PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);

        using (var connectTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(10)))
        {
            await _pipe.ConnectAsync(connectTimeout.Token).ConfigureAwait(false);
        }

        _channel = new LineChannel(_pipe);

        await _channel.SendAsync(new HelloMessage { Token = token, Pid = Environment.ProcessId }).ConfigureAwait(false);
        var ack = await _channel.ReceiveAsync(_cts.Token).ConfigureAwait(false) as HelloAckMessage;
        if (ack is null || !ack.Accepted)
            throw new InvalidOperationException("Guardian rejected the handshake: " + (ack?.Reason ?? "no response"));

        await _channel.SendAsync(new LaunchRequestMessage
        {
            JavaPath = plan.JavaPath,
            Arguments = plan.Arguments,
            WorkingDirectory = plan.WorkingDirectory,
            VersionId = plan.VersionId,
            PlayerName = plan.PlayerName,
            NativesDirectory = plan.NativesDirectory,
        }).ConfigureAwait(false);

        _reader = Task.Run(ReaderLoopAsync);
        _heartbeat = Task.Run(HeartbeatLoopAsync);
    }

    private async Task ReaderLoopAsync()
    {
        try
        {
            while (!_cts.IsCancellationRequested && _channel is not null)
            {
                var message = await _channel.ReceiveAsync(_cts.Token).ConfigureAwait(false);
                if (message is null)
                    break;
                _lastGuardianMessageUtc = DateTime.UtcNow;
                if (message is GuardEventMessage guardEvent)
                    EventReceived?.Invoke(guardEvent);
            }
        }
        catch (OperationCanceledException) { }
        catch (Exception ex)
        {
            _log("Guardian pipe closed: " + ex.Message);
        }
    }

    private async Task HeartbeatLoopAsync()
    {
        try
        {
            while (!_cts.IsCancellationRequested && _channel is not null)
            {
                await Task.Delay(3_000, _cts.Token).ConfigureAwait(false);

                if (DateTime.UtcNow - _lastGuardianMessageUtc > GuardianSilenceLimit)
                {
                    // A suspended guardian keeps its job handle open, so the game
                    // would otherwise keep running with every check frozen.
                    _log("Guardian stopped responding; killing it to close the job object.");
                    try { _guardian?.Kill(); } catch (Exception ex) { _log("guardian kill failed: " + ex.Message); }
                    break;
                }

                await _channel.SendAsync(new HeartbeatMessage { LauncherPid = Environment.ProcessId }, _cts.Token)
                    .ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) { }
        catch (Exception ex)
        {
            _log("Heartbeat failed: " + ex.Message);
        }
    }

    public async Task StopAsync()
    {
        if (Interlocked.Exchange(ref _stopped, 1) == 1)
            return;

        try
        {
            if (_channel is not null)
                await _channel.SendAsync(new ShutdownMessage { Reason = "launcher requested" }).ConfigureAwait(false);
        }
        catch { /* pipe may already be gone */ }

        _cts.Cancel();

        if (_channel is not null)
        {
            try { await _channel.DisposeAsync().ConfigureAwait(false); } catch { }
            _channel = null;
        }

        try
        {
            if (_guardian is { HasExited: false } && !_guardian.WaitForExit(3_000))
                _guardian.Kill(entireProcessTree: true);
        }
        catch { }
    }

    public async ValueTask DisposeAsync()
    {
        await StopAsync().ConfigureAwait(false);
        _cts.Dispose();
        _guardian?.Dispose();
    }

    private static string? LocateGuardian()
    {
        var candidates = new[]
        {
            Path.Combine(AppContext.BaseDirectory, "MCGuard.Guardian.exe"),
            Path.Combine(AppContext.BaseDirectory, "guardian", "MCGuard.Guardian.exe"),
        };

        // Release builds only look next to the launcher. Searching source-tree
        // bin folders would let a planted debug guardian be selected.
        return candidates.FirstOrDefault(File.Exists);
    }
}
