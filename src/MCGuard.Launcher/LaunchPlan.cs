namespace MCGuard.Launcher;

public sealed record LaunchPlan(
    string JavaPath,
    string Arguments,
    string WorkingDirectory,
    string VersionId,
    string PlayerName,
    string NativesDirectory,
    string? RuntimeStagingDirectory,
    IReadOnlyList<string> Warnings);
