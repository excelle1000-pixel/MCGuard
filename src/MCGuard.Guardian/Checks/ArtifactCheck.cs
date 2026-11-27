using MCGuard.Shared;

namespace MCGuard.Guardian.Checks;

/// <summary>
/// Looks for on-disk cheat artifacts (a dropped jar/dll/config). Detection
/// content is operator-configurable via <c>ForbiddenArtifacts</c>.
/// </summary>
internal static class ArtifactCheck
{
    public static IEnumerable<CheckResult> Run(string? gameDirectory, GuardConfig config)
    {
        var results = new List<CheckResult>();
        if (string.IsNullOrWhiteSpace(gameDirectory) || config.ForbiddenArtifacts.Count == 0)
            return results;

        foreach (var raw in config.ForbiddenArtifacts)
        {
            if (string.IsNullOrWhiteSpace(raw))
                continue;

            try
            {
                var spec = Environment.ExpandEnvironmentVariables(raw);
                var full = Path.IsPathRooted(spec)
                    ? spec
                    : Path.Combine(gameDirectory, spec.Replace('/', '\\'));

                var directory = Path.GetDirectoryName(full);
                var pattern = Path.GetFileName(full);
                if (string.IsNullOrEmpty(directory) || string.IsNullOrEmpty(pattern))
                    continue;
                if (!Directory.Exists(directory))
                    continue;

                foreach (var hit in Directory.EnumerateFileSystemEntries(directory, pattern))
                {
                    results.Add(new CheckResult("artifacts", Severity.Violation,
                        $"Cheat artifact present: {Path.GetFileName(hit)}", hit));
                }
            }
            catch
            {
                // unreadable path: skip this pattern, keep scanning others
            }
        }

        return results;
    }
}
