using System.Diagnostics;
using System.Text.RegularExpressions;
using MCGuard.Guardian.Native;
using MCGuard.Shared;

namespace MCGuard.Guardian.Checks;

/// <summary>
/// Every DLL in the JVM must come from an approved root: Windows, Program Files,
/// the Minecraft installation, the Java home, or an operator allowlist. Anything
/// else is a violation (e.g. an injected cheat DLL from %TEMP%).
/// </summary>
internal static class ModuleCheck
{
    private const int MaxReported = 20;

    private static readonly Regex JavaHomePattern = new(
        @"^(?<home>.+?)[\\/]bin[\\/][^\\/]+$",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);

    private static readonly Regex SelfExtractorFolder = new(
        @"^j(?:na|ansi)[-_]?\d+$",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);

    public static IEnumerable<CheckResult> Run(Process game, GuardConfig config, string? nativesDirectory)
    {
        var results = new List<CheckResult>();

        ProcessModuleCollection modules;
        try
        {
            // Process.Modules caches its snapshot per Process instance. Without
            // Refresh() a DLL injected after the first sweep is never seen.
            game.Refresh();
            modules = game.Modules;
        }
        catch (Exception ex)
        {
            results.Add(new CheckResult("modules", Severity.Warn,
                "Could not enumerate loaded modules", ex.Message));
            return results;
        }

        var roots = BuildAllowedRoots(game, config, nativesDirectory);
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var reported = 0;

        foreach (ProcessModule module in modules)
        {
            string path;
            try { path = module.FileName; }
            catch { continue; }

            if (string.IsNullOrWhiteSpace(path) || !seen.Add(path))
                continue;
            if (IsUnderAnyRoot(path, roots) || IsKnownSelfExtractor(path))
                continue;

            // Signed overlays (Discord/Medal) must match signer + vendor path +
            // module name, the installed version, and the version database hash.
            var decision = OverlayAllowlist.Evaluate(path, config);
            if (decision.Verdict != OverlayVerdict.NotCandidate)
            {
                var severity = decision.Verdict switch
                {
                    OverlayVerdict.Allowed => Severity.Info,
                    OverlayVerdict.Warn => Severity.Warn,
                    _ => Severity.Violation,
                };

                if (reported++ < MaxReported)
                    results.Add(new CheckResult("overlay", severity, decision.Message, decision.Detail));
                continue;
            }

            if (config.RequireSignedModules)
            {
                var trust = Authenticode.Verify(path);
                if (trust == TrustStatus.Untrusted)
                {
                    if (reported++ < MaxReported)
                        results.Add(new CheckResult("modules", Severity.Violation,
                            $"Unsigned/invalid module loaded: {Path.GetFileName(path)}", path));
                    continue;
                }

                if (trust == TrustStatus.Unknown)
                {
                    if (reported++ < MaxReported)
                        results.Add(new CheckResult("modules", Severity.Warn,
                            $"Module signature could not be verified: {Path.GetFileName(path)}", path));
                    continue;
                }
            }

            if (reported++ < MaxReported)
                results.Add(new CheckResult("modules", Severity.Violation,
                    $"Module loaded from unapproved location: {Path.GetFileName(path)}", path));
        }

        if (reported > MaxReported)
            results.Add(new CheckResult("modules", Severity.Violation,
                $"{reported} suspicious modules total ({MaxReported} shown)"));

        return results;
    }

    private static List<string> BuildAllowedRoots(Process game, GuardConfig config, string? nativesDirectory)
    {
        var roots = new List<string>();

        void Add(string? dir)
        {
            if (string.IsNullOrWhiteSpace(dir))
                return;
            try { roots.Add(Path.GetFullPath(dir).TrimEnd('\\') + "\\"); }
            catch { /* ignore malformed */ }
        }

        Add(Environment.GetFolderPath(Environment.SpecialFolder.Windows));
        Add(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles));
        Add(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86));

        // Windows Defender injects its own signed scanning DLLs into processes.
        var programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        Add(Path.Combine(programData, "Microsoft", "Windows Defender"));

        // Only the extracted natives directory is trusted inside the game tree.
        // Trusting all of .minecraft lets a cheat drop vape.dll next to the game.
        Add(nativesDirectory);

        try
        {
            var main = game.MainModule?.FileName;
            if (!string.IsNullOrWhiteSpace(main))
            {
                Add(Path.GetDirectoryName(main));
                var match = JavaHomePattern.Match(main);
                if (match.Success)
                    Add(match.Groups["home"].Value);
            }
        }
        catch { /* ignore */ }

        foreach (var dir in config.AllowedModuleDirectories)
            Add(dir);

        return roots;
    }

    /// <summary>Known libraries that unpack a DLL into a per-process temp folder
    /// (JNA and friends). Restricting to the jna-* folder keeps this narrow.</summary>
    private static bool IsKnownSelfExtractor(string path)
    {
        try
        {
            var temp = Path.GetFullPath(Path.GetTempPath()).TrimEnd('\\') + "\\";
            if (!path.StartsWith(temp, StringComparison.OrdinalIgnoreCase))
                return false;

            var relative = path.Substring(temp.Length);
            var parts = relative.Split('\\');
            if (parts.Length != 2 || !parts[1].EndsWith(".dll", StringComparison.OrdinalIgnoreCase))
                return false;

            // JNA/Jansi extract into exactly %TEMP%\jna-<digits>\name.dll or
            // %TEMP%\jansi-<digits>\name.dll. A prefix match would also trust
            // attacker-chosen folders such as %TEMP%\jna-cheat\cheat.dll.
            return SelfExtractorFolder.IsMatch(parts[0]);
        }
        catch
        {
            return false;
        }
    }

    private static bool IsUnderAnyRoot(string path, List<string> roots)
    {
        string full;
        try { full = Path.GetFullPath(path); }
        catch { return false; }

        foreach (var root in roots)
        {
            if (full.StartsWith(root, StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }
}
