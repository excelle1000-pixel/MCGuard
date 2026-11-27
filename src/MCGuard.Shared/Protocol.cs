namespace MCGuard.Shared;

/// <summary>
/// Wire + handshake constants shared by the launcher and the guardian agent.
/// Everything is framed as one JSON object per line over a local named pipe.
/// </summary>
public static class Protocol
{
    /// <summary>Bumped on any breaking change to the message contracts.</summary>
    public const int Version = 1;

    /// <summary>
    /// Pipe name is namespaced by the launcher PID so two launchers cannot
    /// accidentally talk to the same guardian instance.
    /// </summary>
    public static string PipeName(int launcherPid) => $"mcguard-{launcherPid}";

    public static string PipePath(int launcherPid) => $@"\\.\pipe\{PipeName(launcherPid)}";

    /// <summary>Default guardian&rarr;launcher event pipe (guardian initiated).</summary>
    public const string EventPipeSuffix = "-events";
}

/// <summary>Severity labels used on the wire. Kept as strings so the protocol
/// stays readable in logs and does not depend on enum serialisation rules.</summary>
public static class Severity
{
    public const string Info = "info";
    public const string Warn = "warn";
    public const string Violation = "violation";

    public static bool IsViolation(string? s) =>
        string.Equals(s, Violation, StringComparison.OrdinalIgnoreCase);
}
