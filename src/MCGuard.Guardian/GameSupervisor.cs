using System.Diagnostics;
using MCGuard.Guardian.Native;
using MCGuard.Shared;

namespace MCGuard.Guardian;

/// <summary>
/// Owns the game process. Creation is suspended, assigned to a kill-on-close job,
/// then resumed — so even a fast escape attempt cannot outlive the guardian.
/// </summary>
public sealed class GameSupervisor : IDisposable
{
    private JobObject? _job;

    public Process? Game { get; private set; }

    public bool IsRunning
    {
        get
        {
            try { return Game is { HasExited: false }; }
            catch { return false; }
        }
    }

    public void Start(LaunchRequestMessage request, Action<Process>? onSuspended = null)
    {
        if (IsRunning)
            throw new InvalidOperationException("game is already running");

        var commandLine = $"\"{request.JavaPath}\" {request.Arguments}";
        using var suspended = SuspendedLauncher.Start(request.JavaPath, commandLine, request.WorkingDirectory);

        _job = JobObject.CreateKillOnClose();
        try
        {
            _job.Assign(suspended.Process);
        }
        catch (Exception ex)
        {
            // Containment is the whole point of the guardian. If the game cannot
            // be placed in the job, do not resume it: a guardian crash would
            // otherwise leave the JVM running unsupervised.
            try { suspended.Process.Kill(); } catch { /* still suspended */ }
            _job.Dispose();
            _job = null;
            throw new InvalidOperationException(
                "Could not assign the game to the kill-on-close job object; refusing to launch.", ex);
        }

        // Protect the process while it is still suspended, before any game code runs.
        try
        {
            onSuspended?.Invoke(suspended.Process);
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine("protection hook failed: " + ex.Message);
        }

        suspended.Resume();
        Game = suspended.Process;
    }

    public void Kill()
    {
        try
        {
            if (Game is { } process && !process.HasExited)
                process.Kill();
        }
        catch { /* already gone */ }

        // Closing the last job handle terminates any surviving descendants
        // (KILL_ON_JOB_CLOSE) without the blocking tree walk of Kill(true).
        _job?.Dispose();
        _job = null;
    }

    public void Dispose() => Kill();
}
