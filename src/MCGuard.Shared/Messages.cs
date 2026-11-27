using System.Text.Json.Serialization;

namespace MCGuard.Shared;

[JsonPolymorphic(TypeDiscriminatorPropertyName = "type")]
[JsonDerivedType(typeof(HelloMessage), "hello")]
[JsonDerivedType(typeof(HelloAckMessage), "helloAck")]
[JsonDerivedType(typeof(LaunchRequestMessage), "launch")]
[JsonDerivedType(typeof(HeartbeatMessage), "heartbeat")]
[JsonDerivedType(typeof(GuardianHeartbeatMessage), "guardianHeartbeat")]
[JsonDerivedType(typeof(GuardEventMessage), "event")]
[JsonDerivedType(typeof(ShutdownMessage), "shutdown")]
public abstract class GuardMessage
{
    public int ProtocolVersion { get; set; } = Protocol.Version;
    public long SentAtUnixMs { get; set; } = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();

    public string ToJson() => System.Text.Json.JsonSerializer.Serialize(this, typeof(GuardMessage), Json.Options);

    public static GuardMessage? FromJson(string line) =>
        System.Text.Json.JsonSerializer.Deserialize<GuardMessage>(line, Json.Options);
}

/// <summary>Launcher &rarr; guardian. Proves the caller is the launcher we were
/// started by (token) and pins the expected parent PID.</summary>
public sealed class HelloMessage : GuardMessage
{
    public string Token { get; set; } = "";
    public int Pid { get; set; }
}

public sealed class HelloAckMessage : GuardMessage
{
    public bool Accepted { get; set; }
    public string? Reason { get; set; }
}

/// <summary>Launcher &rarr; guardian. Hand the guardian the fully-built command
/// line so the guardian, not the launcher, owns the game process.</summary>
public sealed class LaunchRequestMessage : GuardMessage
{
    public string JavaPath { get; set; } = "";
    public string Arguments { get; set; } = "";
    public string WorkingDirectory { get; set; } = "";
    public string VersionId { get; set; } = "";
    public string? PlayerName { get; set; }

    /// <summary>Directory holding extracted JNI natives. This (not the whole
    /// .minecraft tree) is the only game-relative module root we trust.</summary>
    public string? NativesDirectory { get; set; }
}

public sealed class HeartbeatMessage : GuardMessage
{
    public int LauncherPid { get; set; }
}

/// <summary>Guardian &rarr; launcher liveness signal. The launcher kills the
/// guardian (which closes the job handle and therefore the game) if these stop.</summary>
public sealed class GuardianHeartbeatMessage : GuardMessage
{
    public int GamePid { get; set; }
}

/// <summary>Guardian &rarr; launcher. One line per check result / state change.</summary>
public sealed class GuardEventMessage : GuardMessage
{
    public string Severity { get; set; } = MCGuard.Shared.Severity.Info;
    public string Check { get; set; } = "";
    public string Message { get; set; } = "";
    public string? Detail { get; set; }
    public long GamePid { get; set; }
}

public sealed class ShutdownMessage : GuardMessage
{
    public string? Reason { get; set; }
    public bool KillGame { get; set; } = true;
}
