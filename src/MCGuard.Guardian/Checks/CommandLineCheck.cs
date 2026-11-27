using System.Diagnostics;
using System.Text.RegularExpressions;
using MCGuard.Guardian.Native;
using MCGuard.Shared;

namespace MCGuard.Guardian.Checks;

internal static class CommandLineCheck
{
    private static readonly Regex StagedImage = new(
        @"^mc[0-9a-f]{8}\.exe$", RegexOptions.IgnoreCase | RegexOptions.Compiled);

    public static IEnumerable<CheckResult> Validate(LaunchRequestMessage request, GuardConfig config)
    {
        var results = new List<CheckResult>();
        var args = request.Arguments ?? "";

        foreach (var forbidden in config.ForbiddenJvmArgs)
        {
            if (args.Contains(forbidden, StringComparison.OrdinalIgnoreCase))
                results.Add(new CheckResult("args", Severity.Violation,
                    $"Forbidden JVM argument present: {forbidden}"));
        }

        if (string.IsNullOrWhiteSpace(request.WorkingDirectory) ||
            !Directory.Exists(request.WorkingDirectory))
        {
            results.Add(new CheckResult("args", Severity.Violation,
                "Game working directory is missing", request.WorkingDirectory));
        }

        if (string.IsNullOrWhiteSpace(request.VersionId) ||
            request.VersionId is "." or ".." ||
            request.VersionId.IndexOfAny(new[] { '\\', '/' }) >= 0)
        {
            results.Add(new CheckResult("args", Severity.Violation,
                "Invalid version id on launch request", request.VersionId));
        }

        var java = request.JavaPath ?? "";
        if (string.IsNullOrWhiteSpace(java) || !File.Exists(java))
        {
            results.Add(new CheckResult("args", Severity.Violation,
                "Java executable does not exist", java));
        }
        else
        {
            ValidateJavaPath(java, config, results);
        }

        if (!string.IsNullOrWhiteSpace(request.NativesDirectory) &&
            !string.IsNullOrWhiteSpace(request.WorkingDirectory) &&
            !string.IsNullOrWhiteSpace(request.VersionId))
        {
            try
            {
                var expected = Path.GetFullPath(Path.Combine(
                    request.WorkingDirectory, "versions", request.VersionId, "natives"));
                var actual = Path.GetFullPath(request.NativesDirectory);
                if (!actual.Equals(expected, StringComparison.OrdinalIgnoreCase))
                {
                    results.Add(new CheckResult("args", Severity.Violation,
                        "Natives directory is not the version's natives folder", actual));
                }
            }
            catch (Exception ex)
            {
                results.Add(new CheckResult("args", Severity.Violation,
                    "Invalid natives directory", ex.Message));
            }
        }

        return results;
    }

    private static void ValidateJavaPath(string java, GuardConfig config, List<CheckResult> results)
    {
        string full;
        try { full = Path.GetFullPath(java); }
        catch (Exception ex)
        {
            results.Add(new CheckResult("args", Severity.Violation,
                "Invalid Java path", ex.Message));
            return;
        }

        var name = Path.GetFileName(full);
        var binDir = Path.GetDirectoryName(full);
        var staged = IsStagedRuntime(full);

        var expectedName = name.Equals("java.exe", StringComparison.OrdinalIgnoreCase) ||
                           name.Equals("javaw.exe", StringComparison.OrdinalIgnoreCase) ||
                           staged;
        if (!expectedName)
        {
            results.Add(new CheckResult("args", Severity.Violation,
                "Java executable name is not java.exe/javaw.exe", full));
            return;
        }

        var jvm = FindJvm(binDir);
        if (jvm is null)
        {
            results.Add(new CheckResult("args", Severity.Violation,
                "Java executable is not next to a server/client jvm.dll", full));
            return;
        }

        if (!config.RequireSignedJava)
            return;

        var javaSigner = Authenticode.GetSignerSubject(full);
        if (javaSigner is null)
        {
            results.Add(new CheckResult("args", Severity.Violation,
                "Java executable is unsigned or has an invalid signature", full));
            return;
        }

        if (!SignerAllowed(javaSigner, config))
        {
            results.Add(new CheckResult("args", Severity.Violation,
                "Java executable signer is not an approved JDK vendor", javaSigner));
            return;
        }

        var jvmSigner = Authenticode.GetSignerSubject(jvm);
        if (jvmSigner is null)
        {
            results.Add(new CheckResult("args", Severity.Violation,
                "jvm.dll is unsigned or has an invalid signature", jvm));
            return;
        }

        if (!SignerAllowed(jvmSigner, config))
        {
            results.Add(new CheckResult("args", Severity.Violation,
                "jvm.dll signer is not an approved JDK vendor", jvmSigner));
            return;
        }

        // The staged runtime is a writable copy of the JDK's bin directory. A
        // cheat can replace a loader DLL that the JVM will import before our
        // module checks run, so verify the whole bin tree while it is still a
        // launch-supplied path.
        var badDlls = 0;
        var firstBad = "";
        try
        {
            foreach (var dll in Directory.EnumerateFiles(binDir!, "*.dll", SearchOption.AllDirectories))
            {
                var signer = Authenticode.GetSignerSubject(dll);
                if (signer is not null && SignerAllowed(signer, config))
                    continue;

                badDlls++;
                if (firstBad.Length == 0)
                    firstBad = dll;
            }
        }
        catch (Exception ex)
        {
            results.Add(new CheckResult("args", Severity.Violation,
                "Could not verify the Java runtime DLL set", ex.Message));
            return;
        }

        if (badDlls > 0)
        {
            results.Add(new CheckResult("args", Severity.Violation,
                $"{badDlls} JVM runtime DLL(s) are not signed by an approved JDK vendor",
                firstBad));
            return;
        }

        try
        {
            var info = FileVersionInfo.GetVersionInfo(full);
            var product = (info.ProductName ?? "") + " " + (info.FileDescription ?? "");
            if (!product.Contains("java", StringComparison.OrdinalIgnoreCase) &&
                !product.Contains("openjdk", StringComparison.OrdinalIgnoreCase) &&
                !product.Contains("jdk", StringComparison.OrdinalIgnoreCase) &&
                !product.Contains("jre", StringComparison.OrdinalIgnoreCase) &&
                !product.Contains("graal", StringComparison.OrdinalIgnoreCase))
            {
                results.Add(new CheckResult("args", Severity.Violation,
                    "Java executable does not identify as a Java runtime", product.Trim()));
            }
        }
        catch (Exception ex)
        {
            results.Add(new CheckResult("args", Severity.Violation,
                "Could not read Java executable version information", ex.Message));
        }
    }

    private static bool SignerAllowed(string signer, GuardConfig config)
    {
        if (config.AllowedJavaSigners.Count == 0)
            return true;
        return config.AllowedJavaSigners.Any(s =>
            signer.Contains(s, StringComparison.OrdinalIgnoreCase));
    }

    private static string? FindJvm(string? binDir)
    {
        if (string.IsNullOrWhiteSpace(binDir))
            return null;

        foreach (var sub in new[] { "server", "client" })
        {
            var candidate = Path.Combine(binDir, sub, "jvm.dll");
            if (File.Exists(candidate))
                return candidate;
        }
        return null;
    }

    private static bool IsStagedRuntime(string full)
    {
        try
        {
            var bin = Path.GetDirectoryName(full);
            if (bin is null || !Path.GetFileName(bin).Equals("bin", StringComparison.OrdinalIgnoreCase))
                return false;

            var stage = Path.GetDirectoryName(bin);
            if (stage is null ||
                !Path.GetFileName(stage).StartsWith("mcguard-rt-", StringComparison.OrdinalIgnoreCase))
                return false;

            var temp = Path.GetFullPath(Path.GetTempPath()).TrimEnd('\\') + "\\";
            var stageFull = Path.GetFullPath(stage).TrimEnd('\\') + "\\";
            return stageFull.StartsWith(temp, StringComparison.OrdinalIgnoreCase) &&
                   StagedImage.IsMatch(Path.GetFileName(full));
        }
        catch
        {
            return false;
        }
    }
}

internal static class ClasspathCheck
{
    private static readonly Regex CpPattern = new(
        @"(?:^|\s)-cp\s+""([^""]+)""|(?:^|\s)-cp\s+(\S+)",
        RegexOptions.Compiled);

    public static List<CheckResult> Validate(
        string arguments, GuardConfig config, string? gameDirectory = null)
    {
        var results = new List<CheckResult>();
        var match = CpPattern.Match(arguments ?? "");
        if (!match.Success)
        {
            results.Add(new CheckResult("classpath",
                config.AllowedJarHashes.Count == 0 ? Severity.Info : Severity.Warn,
                config.AllowedJarHashes.Count == 0
                    ? "Jar integrity not enforced (guard.config.json AllowedJarHashes is empty)"
                    : "No -cp entry found on launch command line"));
            return results;
        }

        var value = match.Groups[1].Success ? match.Groups[1].Value : match.Groups[2].Value;
        var entries = value.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries);
        var bad = 0;

        string? gameRoot = null;
        if (!string.IsNullOrWhiteSpace(gameDirectory))
        {
            try { gameRoot = Path.GetFullPath(gameDirectory).TrimEnd('\\') + "\\"; }
            catch { gameRoot = null; }
        }

        foreach (var entry in entries)
        {
            string full;
            try
            {
                full = Path.IsPathRooted(entry)
                    ? Path.GetFullPath(entry)
                    : Path.GetFullPath(Path.Combine(gameDirectory ?? ".", entry));
            }
            catch
            {
                results.Add(new CheckResult("classpath", Severity.Violation,
                    "Malformed classpath entry", entry));
                bad++;
                continue;
            }

            if (gameRoot is not null &&
                !full.Equals(gameRoot.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase) &&
                !full.StartsWith(gameRoot, StringComparison.OrdinalIgnoreCase))
            {
                results.Add(new CheckResult("classpath", Severity.Violation,
                    "Classpath entry is outside the game directory", full));
                bad++;
                continue;
            }

            if (!File.Exists(full) && !Directory.Exists(full))
            {
                results.Add(new CheckResult("classpath", Severity.Warn, "Classpath entry missing", full));
                continue;
            }

            if (Directory.Exists(full))
            {
                if (config.AllowedJarHashes.Count > 0)
                {
                    results.Add(new CheckResult("classpath", Severity.Violation,
                        "Classpath directory cannot be verified against AllowedJarHashes", full));
                    bad++;
                }
                continue;
            }

            if (config.AllowedJarHashes.Count == 0)
                continue;

            var hash = Hashing.Sha256File(full);
            if (!config.AllowedJarHashes.Contains(hash, StringComparer.OrdinalIgnoreCase))
            {
                bad++;
                if (bad <= 10)
                {
                    results.Add(new CheckResult("classpath", Severity.Violation,
                        $"Unapproved classpath jar: {Path.GetFileName(full)}", hash));
                }
            }
        }

        if (bad > 0)
            results.Add(new CheckResult("classpath", Severity.Violation,
                $"{bad} classpath entr{(bad == 1 ? "y" : "ies")} rejected"));

        if (config.AllowedJarHashes.Count == 0)
        {
            results.Add(new CheckResult("classpath", Severity.Info,
                "Jar hashes not enforced (AllowedJarHashes is empty); paths were still checked"));
        }

        return results;
    }
}
