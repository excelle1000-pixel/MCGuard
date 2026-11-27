using System.Collections.Concurrent;
using System.IO.Enumeration;
using System.Text.RegularExpressions;
using MCGuard.Guardian.Native;
using MCGuard.Shared;

namespace MCGuard.Guardian.Checks;

internal enum OverlayVerdict
{
    NotCandidate,
    Allowed,
    Warn,
    Denied,
}

internal sealed record OverlayDecision(
    OverlayVerdict Verdict, string Message, string Detail, string? RuleId, string? Version);

/// <summary>
/// Evaluates a module against the overlay policy:
///   1. vendor path + module name match a rule;
///   2. the install root and version come from the uninstall registry;
///   3. the module lies under that root, is validly signed by the expected
///      vendor, and any <c>app-</c>/<c>recorder-</c> path version matches;
///   4. the file's SHA-256 matches the on-machine version database
///      (<c>overlays.db.json</c>) for that id + version.
/// Anything else is denied. There is no path-only or name-only fallback.
/// </summary>
internal static class OverlayAllowlist
{
    private static readonly ConcurrentDictionary<string, SignerCacheEntry> SignerCache = new(StringComparer.OrdinalIgnoreCase);
    private static readonly object DbGate = new();
    private static string _dbPath = "";
    private static DateTime _dbMtime = DateTime.MinValue;
    private static OverlayDb? _db;
    private static bool _dbTrusted = true;
    private static string _dbError = "";

    private static readonly Regex AppVersion = new(
        @"\\app-([0-9][0-9.]*)\\", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex RecorderVersion = new(
        @"\\recorder-([0-9][0-9.]*)\\", RegexOptions.IgnoreCase | RegexOptions.Compiled);

    public static OverlayDecision Evaluate(string modulePath, GuardConfig config) =>
        EvaluateCore(modulePath, config, process: false);

    /// <summary>Evaluates a signed Discord/Medal overlay injector/helper
    /// executable. Allowed PIDs are then enrolled in the driver so their
    /// handle opens are not stripped.</summary>
    public static OverlayDecision EvaluateProcess(string imagePath, GuardConfig config) =>
        EvaluateCore(imagePath, config, process: true);

    private static OverlayDecision EvaluateCore(
        string modulePath, GuardConfig config, bool process)
    {
        var notCandidate = new OverlayDecision(OverlayVerdict.NotCandidate, "", "", null, null);
        if (!OperatingSystem.IsWindows() ||
            config.Overlays.Count == 0 ||
            string.IsNullOrWhiteSpace(modulePath))
            return notCandidate;

        string full;
        try { full = Path.GetFullPath(modulePath); }
        catch { return notCandidate; }

        var name = Path.GetFileName(full);
        var rule = MatchRule(full, name, config, process);
        if (rule is null)
            return notCandidate;

        var install = OverlayDiscovery.ForRule(rule, full);
        if (install is null || string.IsNullOrWhiteSpace(install.Location))
        {
            return new OverlayDecision(OverlayVerdict.Denied,
                "Overlay install not found in the uninstall registry", full, rule.Id, null);
        }

        // The module must live under the registry-discovered install root, not
        // merely in any directory whose name contains "\Discord\" or "\Medal\".
        try
        {
            var installRoot = Path.GetFullPath(install.Location).TrimEnd('\\') + "\\";
            if (!full.StartsWith(installRoot, StringComparison.OrdinalIgnoreCase))
            {
                return new OverlayDecision(OverlayVerdict.Denied,
                    "Overlay is outside the installed application root", full, rule.Id, null);
            }
        }
        catch
        {
            return new OverlayDecision(OverlayVerdict.Denied,
                "Overlay install path is invalid", full, rule.Id, null);
        }

        var signer = GetSigner(full);
        if (signer is null)
        {
            return new OverlayDecision(OverlayVerdict.Denied,
                "Overlay signature invalid or unsigned", full, rule.Id, null);
        }
        if (!signer.Contains(rule.SignerContains, StringComparison.OrdinalIgnoreCase))
        {
            return new OverlayDecision(OverlayVerdict.Denied,
                process ? "Overlay process signer does not match the rule"
                        : "Overlay signer does not match the rule",
                full, rule.Id, null);
        }

        var registryVersion = install.Version;
        var pathVersion = VersionFromPath(full);

        if (!string.IsNullOrEmpty(pathVersion) &&
            !string.IsNullOrEmpty(registryVersion) &&
            !string.Equals(pathVersion, registryVersion, StringComparison.OrdinalIgnoreCase))
        {
            return new OverlayDecision(OverlayVerdict.Denied,
                $"Overlay path version {pathVersion} does not match installed {registryVersion}",
                full, rule.Id, pathVersion);
        }

        var version = !string.IsNullOrEmpty(pathVersion) ? pathVersion : registryVersion;
        if (string.IsNullOrEmpty(version))
        {
            return new OverlayDecision(OverlayVerdict.Denied,
                "Overlay version could not be determined", full, rule.Id, null);
        }

        var (db, trusted, error) = GetDatabase(config);
        if (!trusted)
        {
            return new OverlayDecision(OverlayVerdict.Denied,
                "Overlay database rejected: " + error, full, rule.Id, version);
        }
        if (db is null)
        {
            return new OverlayDecision(OverlayVerdict.Denied,
                "Overlay database missing; run tools/Build-OverlayDb.ps1", full, rule.Id, version);
        }

        var entry = db.Overlays.FirstOrDefault(e =>
            e is not null &&
            string.Equals(e.Id, rule.Id, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(e.Version, version, StringComparison.OrdinalIgnoreCase));
        if (entry is null)
        {
            return new OverlayDecision(OverlayVerdict.Denied,
                $"Overlay version {version} is not in the database", full, rule.Id, version);
        }

        if (!string.IsNullOrWhiteSpace(entry.SignerContains) &&
            !signer.Contains(entry.SignerContains, StringComparison.OrdinalIgnoreCase))
        {
            return new OverlayDecision(OverlayVerdict.Denied,
                "Overlay signer does not match the database", full, rule.Id, version);
        }

        var expected = entry.Files
            .FirstOrDefault(kv => kv.Key.Equals(name, StringComparison.OrdinalIgnoreCase))
            .Value;
        if (expected is null)
        {
            return new OverlayDecision(OverlayVerdict.Denied,
                $"Overlay file {name} is not in the database", full, rule.Id, version);
        }

        var hash = Hashing.Sha256File(full);
        if (!Hashing.FixedTimeEquals(hash, expected))
        {
            return new OverlayDecision(OverlayVerdict.Denied,
                $"Overlay file hash mismatch (modified): {name}", full, rule.Id, version);
        }

        return new OverlayDecision(OverlayVerdict.Allowed,
            process
                ? $"Verified overlay process {rule.Id} {version}"
                : $"Verified overlay {rule.Id} {version}",
            full, rule.Id, version);
    }

    public static bool IsProcessNameCandidate(string imageName, GuardConfig config)
    {
        if (string.IsNullOrWhiteSpace(imageName))
            return false;

        return config.Overlays.Any(rule =>
            rule.Enabled &&
            rule.ProcessPatterns.Any(p =>
                FileSystemName.MatchesSimpleExpression(p, imageName, ignoreCase: true)));
    }

    private static OverlayRule? MatchRule(
        string full, string name, GuardConfig config, bool process)
    {
        foreach (var rule in config.Overlays)
        {
            if (!rule.Enabled ||
                string.IsNullOrWhiteSpace(rule.SignerContains) ||
                rule.PathContains.Count == 0)
                continue;

            var patterns = process ? rule.ProcessPatterns : rule.ModulePatterns;
            if (patterns.Count == 0)
                continue;

            if (!rule.PathContains.Any(p => full.Contains(p, StringComparison.OrdinalIgnoreCase)))
                continue;
            if (!patterns.Any(p =>
                    FileSystemName.MatchesSimpleExpression(p, name, ignoreCase: true)))
                continue;

            return rule;
        }
        return null;
    }

    private static string? VersionFromPath(string full)
    {
        var match = AppVersion.Match(full);
        if (match.Success)
            return match.Groups[1].Value;

        match = RecorderVersion.Match(full);
        return match.Success ? match.Groups[1].Value : null;
    }

    private static string? GetSigner(string path)
    {
        try
        {
            var mtime = File.GetLastWriteTimeUtc(path);
            if (SignerCache.TryGetValue(path, out var cached) && cached.Mtime == mtime)
                return cached.Subject;

            var subject = Authenticode.GetSignerSubject(path);
            SignerCache[path] = new SignerCacheEntry(mtime, subject);
            return subject;
        }
        catch
        {
            return null;
        }
    }

    private static (OverlayDb? Database, bool Trusted, string Error) GetDatabase(GuardConfig config)
    {
        var path = config.OverlayDatabasePath;
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
            return (null, true, "missing");

        lock (DbGate)
        {
            try
            {
                var mtime = File.GetLastWriteTimeUtc(path);
                if (_dbPath.Equals(path, StringComparison.OrdinalIgnoreCase) && _dbMtime == mtime)
                    return (_db, _dbTrusted, _dbError);

                var db = Json.Deserialize<OverlayDb>(File.ReadAllText(path));
                if (db is null)
                    return (null, false, "unreadable");

                // A malformed-but-valid JSON database must not fault the monitor
                // loop; normalize it and let the normal checks deny entries.
                db.Overlays ??= new();
                foreach (var entry in db.Overlays)
                {
                    if (entry is null)
                        continue;
                    entry.Id ??= "";
                    entry.Version ??= "";
                    entry.SignerContains ??= "";
                    entry.Files ??= new();
                }

                var trusted = true;
                var error = "";
                var key = Environment.GetEnvironmentVariable("MCGUARD_MANIFEST_KEY");
                if (!string.IsNullOrEmpty(key))
                {
                    // When a manifest key is configured, an unsigned overlay DB
                    // is not trusted: it would let a local edit re-pin a modified
                    // overlay hash.
                    if (string.IsNullOrEmpty(db.Signature))
                    {
                        trusted = false;
                        error = "database is unsigned but MCGUARD_MANIFEST_KEY is set";
                    }
                    else if (!db.VerifySignature(key))
                    {
                        trusted = false;
                        error = "signature invalid";
                    }
                }
                else if (!string.IsNullOrEmpty(db.Signature))
                {
                    trusted = false;
                    error = "signed database requires MCGUARD_MANIFEST_KEY";
                }

                _dbPath = path;
                _dbMtime = mtime;
                _db = db;
                _dbTrusted = trusted;
                _dbError = error;
                return (db, trusted, error);
            }
            catch (Exception ex)
            {
                return (null, false, ex.Message);
            }
        }
    }

    private sealed record SignerCacheEntry(DateTime Mtime, string? Subject);
}
