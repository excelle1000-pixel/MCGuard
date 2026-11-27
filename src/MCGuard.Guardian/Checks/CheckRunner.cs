using System.Diagnostics;
using MCGuard.Shared;

namespace MCGuard.Guardian.Checks;

internal static class CheckRunner
{
    public static IEnumerable<CheckResult> Run(
        Process game,
        GuardConfig config,
        string? gameDirectory,
        string? nativesDirectory,
        string? launchArguments,
        bool includeChildChecks,
        bool includeModuleChecks = true)
    {
        var results = new List<CheckResult>();

        if (includeModuleChecks)
        {
            Safe(results, () => ModuleCheck.Run(game, config, nativesDirectory));
            if (config.DetectManualMappedImages)
                Safe(results, () => ManualMapCheck.Run(game, config));
        }

        Safe(results, () => DebuggerCheck.Run(game));
        Safe(results, () => AttachCheck.Run(game, config));
        Safe(results, () => CheatProcessCheck.Run(config));
        Safe(results, () => ContentCheck.Run(game, config, launchArguments));
        Safe(results, () => ArtifactCheck.Run(gameDirectory, config));

        if (includeChildChecks)
            Safe(results, () => ChildProcessCheck.Run(game));

        return results;
    }

    private static void Safe(List<CheckResult> sink, Func<IEnumerable<CheckResult>> check)
    {
        try
        {
            sink.AddRange(check());
        }
        catch (Exception ex)
        {
            sink.Add(new CheckResult("engine", Severity.Warn, "Check threw an exception", ex.Message));
        }
    }
}
