using System.Diagnostics;
using MCGuard.Guardian.Native;
using MCGuard.Shared;

namespace MCGuard.Guardian.Checks;

/// <summary>
/// Evaluates the data-driven <c>detections.json</c> pack. Kept deliberately
/// dumb: rules are matched against process names, loaded module names, or the
/// guarded command line.
/// </summary>
internal static class ContentCheck
{
    public static IEnumerable<CheckResult> Run(Process game, GuardConfig config, string? launchArguments)
    {
        var rules = config.Detections
            .Where(r => r.Enabled && !string.IsNullOrWhiteSpace(r.Pattern) && !string.IsNullOrWhiteSpace(r.Id))
            .ToList();

        foreach (var rule in rules)
        {
            switch (rule.Scope.ToLowerInvariant())
            {
                case "process":
                {
                    foreach (var process in ProcessSnapshot.Capture())
                    {
                        if (Matches(process.NameWithoutExtension, rule))
                            yield return Result(rule, process.Name, $"pid {process.Pid}");
                    }
                    break;
                }

                case "module":
                {
                    foreach (var module in LoadedModules(game))
                    {
                        var name = Path.GetFileName(module);
                        if (Matches(name, rule))
                            yield return Result(rule, name, module);
                    }
                    break;
                }

                case "argv":
                {
                    if (!string.IsNullOrEmpty(launchArguments) && Matches(launchArguments, rule))
                        yield return Result(rule, rule.Pattern, null);
                    break;
                }
            }
        }
    }

    private static CheckResult Result(DetectionRule rule, string matched, string? detail)
    {
        var message = string.IsNullOrWhiteSpace(rule.Description)
            ? $"Detection rule matched: {rule.Id}"
            : rule.Description;
        return new CheckResult($"content:{rule.Id}", rule.Severity, message, detail ?? matched);
    }

    private static bool Matches(string value, DetectionRule rule)
    {
        if (rule.MatchExact)
            return string.Equals(value, rule.Pattern, StringComparison.OrdinalIgnoreCase);
        return value.Contains(rule.Pattern, StringComparison.OrdinalIgnoreCase);
    }

    private static IEnumerable<string> LoadedModules(Process game)
    {
        var paths = new List<string>();
        try
        {
            game.Refresh();
            foreach (ProcessModule module in game.Modules)
            {
                string? path = null;
                try { path = module.FileName; } catch { }
                if (!string.IsNullOrEmpty(path))
                    paths.Add(path);
            }
        }
        catch
        {
            // process exiting / access denied: no module evidence this sweep
        }
        return paths;
    }
}
